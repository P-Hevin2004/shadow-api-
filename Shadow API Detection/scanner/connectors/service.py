"""
ShadowHunter — Evidence Ingestion Service
==========================================
Coordinates transactional ingestion of normalized evidence records, enforces
multi-tenant authorization, deduplicates observations, updates endpoint
lifecycles, and maintains audit-grade provenance.
"""

from typing import List, Optional
from django.db import transaction, OperationalError, DatabaseError
from django.utils import timezone

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanSourceRun,
    ScanLog,
)
from scanner.modules.evidence_quality import evaluate_evidence_quality

from .schemas import EvidenceRecord, IngestionSummary
from .exceptions import AuthorizationError, SchemaValidationError
from .normalizers import normalize_hostname, normalize_url_path, normalize_http_method, normalize_status_code, derive_verification_status


class EvidenceIngestionService:
    """
    Core transactional service for ingesting normalized evidence records.
    """

    @classmethod
    def ingest_records(
        cls,
        scan_id: int,
        records: List[EvidenceRecord],
        user=None,
        connector_id: Optional[str] = None
    ) -> IngestionSummary:
        """
        Ingest a batch of normalized EvidenceRecords within an atomic transaction.
        
        Guarantees:
        - Scoped user authorization (mitigates IDOR).
        - Idempotent deduplication via deterministic SHA-256 fingerprints.
        - Non-destructive updates to DiscoveredEndpoint first_seen / last_seen.
        - Provenance preservation in EndpointEvidence.
        - ScanSourceRun execution tracking.
        """
        started_at = timezone.now()
        cid = connector_id or 'generic_ingestor'
        summary = IngestionSummary(
            scan_id=scan_id,
            connector_id=cid,
            total_received=len(records),
            started_at=started_at
        )

        # 1. Authorize User and Retrieve ScanTarget even for empty batches
        try:
            if user:
                scan = ScanTarget.objects.get(id=scan_id, user=user)
            else:
                scan = ScanTarget.objects.get(id=scan_id)
        except ScanTarget.DoesNotExist:
            raise AuthorizationError(f"Unauthorized or non-existent scan target ID: {scan_id}")

        if not records:
            summary.completed_at = timezone.now()
            return summary

        source_type_counts = {}

        # 2. Transactional Processing Block
        with transaction.atomic():
            # Acquire exclusive row lock on ScanTarget to serialize concurrent ingestions on the same scan
            scan = ScanTarget.objects.select_for_update().get(id=scan_id)
            for rec in records:
                try:
                    # Enforce schema validity
                    rec.validate()

                    # Standardize normalized fields
                    norm_host = normalize_hostname(rec.hostname) or scan.domain
                    norm_path = normalize_url_path(rec.normalized_path or rec.path)
                    norm_method = normalize_http_method(rec.http_method)
                    norm_code = normalize_status_code(rec.status_code)
                    verif_status = rec.verification_status
                    if verif_status == 'UNCHECKED' and norm_code is not None:
                        verif_status = derive_verification_status(norm_code)

                    # Formulate canonical URL identifying (protocol, host, normalized_path)
                    proto = 'https'
                    if rec.url and rec.url.startswith('http://'):
                        proto = 'http'
                    canonical_url = f"{proto}://{norm_host}{norm_path}"
                    full_url = rec.url or canonical_url

                    # A. Upsert DiscoveredEndpoint
                    # Canonical identity within scan is (canonical_url, http_method)
                    ep = DiscoveredEndpoint.objects.filter(
                        scan=scan,
                        url=canonical_url[:2000],
                        http_method=norm_method
                    ).first()

                    # Fallback 1: check alternate scheme (http vs https)
                    if not ep:
                        alt_proto = 'http' if proto == 'https' else 'https'
                        alt_url = f"{alt_proto}://{norm_host}{norm_path}"
                        ep = DiscoveredEndpoint.objects.filter(
                            scan=scan,
                            url=alt_url[:2000],
                            http_method=norm_method
                        ).first()

                    # Fallback 2: legacy endpoints with empty url matching scan domain
                    if not ep and norm_host == scan.domain:
                        ep = DiscoveredEndpoint.objects.filter(
                            scan=scan,
                            path=norm_path[:500],
                            http_method=norm_method,
                            url=''
                        ).first()
                        if ep:
                            ep.url = canonical_url[:2000]
                            ep.save(update_fields=['url'])

                    created = False
                    if not ep:
                        ep = DiscoveredEndpoint.objects.create(
                            scan=scan,
                            url=canonical_url[:2000],
                            path=norm_path[:500],
                            http_method=norm_method,
                            source=rec.source_type[:50],
                            first_seen=rec.first_observed_at or rec.observed_at,
                            last_seen=rec.last_observed_at or rec.observed_at,
                            response_code=norm_code,
                            is_active=rec.is_active,
                            verification_status=verif_status,
                        )
                        created = True

                    if created:
                        summary.endpoints_created += 1
                    else:
                        # Existing endpoint: expand observation timeline without fabricating missing timestamps
                        updates = []
                        obs_time = rec.observed_at
                        first_time = rec.first_observed_at or obs_time
                        last_time = rec.last_observed_at or obs_time

                        if first_time is not None and (not ep.first_seen or first_time < ep.first_seen):
                            ep.first_seen = first_time
                            updates.append('first_seen')
                        if last_time is not None and (not ep.last_seen or last_time > ep.last_seen):
                            ep.last_seen = last_time
                            updates.append('last_seen')
                        if norm_code and not ep.response_code:
                            ep.response_code = norm_code
                            updates.append('response_code')
                        if (
                            verif_status in ('ACTIVE_2XX', 'ACTIVE_4XX', 'SAFE_VERIFIED')
                            and ep.verification_status in ('UNCHECKED', 'UNVERIFIED', 'INACTIVE_TIMEOUT')
                        ):
                            ep.verification_status = verif_status
                            updates.append('verification_status')
                        if rec.is_active is not None and (ep.is_active is None or (rec.is_active is True and not ep.is_active)):
                            ep.is_active = rec.is_active
                            updates.append('is_active')

                        if updates:
                            ep.save(update_fields=updates)
                            summary.endpoints_updated += 1

                    # B. Upsert EndpointEvidence Observation
                    # Deduplication key is deterministic fingerprint
                    fp = rec.fingerprint

                    # Quality Score Evaluation
                    meta = dict(rec.raw_metadata or {})
                    meta.update({
                        'auth_metadata': rec.auth_metadata,
                        'data_sensitivity': rec.data_sensitivity,
                        'provenance': rec.provenance,
                    })

                    q_data = {}
                    try:
                        q_data = evaluate_evidence_quality({
                            'source_type': rec.source_type,
                            'observed_at': rec.observed_at,
                            'query_status': rec.query_status,
                            'source_url': full_url[:2000],
                            'source_record_id': rec.source_identifier,
                            'raw_metadata': meta,
                            'fingerprint': fp,
                            'verification_status': verif_status,
                            'response_code': norm_code,
                        }, assessment_target='active_shadow')
                    except Exception:
                        q_data = {'reliability': rec.source_reliability, 'overall_q': rec.source_reliability}

                    evidence_item, ev_created = EndpointEvidence.objects.get_or_create(
                        scan=scan,
                        fingerprint=fp,
                        defaults={
                            'endpoint': ep,
                            'host': norm_host[:255],
                            'source_type': rec.source_type[:50],
                            'evidence_type': rec.evidence_type[:50],
                            'evidence_value': norm_path,
                            'source_url': full_url[:2000],
                            'source_record_id': rec.source_identifier[:255],
                            'observed_at': rec.observed_at,
                            'collected_at': timezone.now(),
                            'verification_status': verif_status[:40],
                            'query_status': rec.query_status[:40],
                            'raw_metadata': meta,
                            'quality_scores': q_data,
                            'notes': f"Ingested via {cid} from {rec.source_identifier}",
                        }
                    )

                    if ev_created:
                        summary.evidence_records_created += 1
                        source_type_counts[rec.source_type] = source_type_counts.get(rec.source_type, 0) + 1
                    else:
                        summary.duplicate_evidence_skipped += 1

                except SchemaValidationError as s_err:
                    summary.invalid_records_rejected += 1
                    summary.errors.append(f"Schema Validation Error: {str(s_err)}")
                except (OperationalError, DatabaseError):
                    raise
                except Exception as ex:
                    summary.invalid_records_rejected += 1
                    summary.errors.append(f"Ingestion Error: {str(ex)}")

            # C. Update ScanSourceRun Records
            for src, count in source_type_counts.items():
                run_obj, _ = ScanSourceRun.objects.get_or_create(
                    scan=scan,
                    source_name=src[:50],
                    defaults={
                        'status': 'SUCCESS_WITH_RESULTS' if count > 0 else 'SUCCESS_NO_RESULTS',
                        'items_found': count,
                        'executed_at': timezone.now(),
                    }
                )
                if not _:
                    run_obj.items_found += count
                    run_obj.status = 'SUCCESS_WITH_RESULTS' if run_obj.items_found > 0 else 'SUCCESS_NO_RESULTS'
                    run_obj.save(update_fields=['items_found', 'status'])

            # D. Record Audit Log
            ScanLog.objects.create(
                scan=scan,
                module=cid,
                level='INFO',
                message=(
                    f"Evidence Ingestion completed: {summary.endpoints_created} new endpoints, "
                    f"{summary.evidence_records_created} evidence records created, "
                    f"{summary.duplicate_evidence_skipped} duplicates skipped."
                )
            )

        summary.completed_at = timezone.now()
        return summary
