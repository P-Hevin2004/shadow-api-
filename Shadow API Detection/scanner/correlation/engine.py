"""
ShadowHunter — Cross-Source Evidence Correlation Engine (Phase 2.3-A)
====================================================================
Unified cross-source evidence correlation engine that connects observations from:
1. HTTP Archive (HAR).
2. PCAP/PCAPNG network captures.
3. Historical DNS.
4. Certificate Transparency (CT).
5. Approved API Inventories (OpenAPI / manual catalog).

Establishes explainable, audit-grade relationships without fabricating routes,
without modifying frozen Phase 1 fusion engines, and without lifecycle classification.
"""

from collections import defaultdict
import datetime
import re
import time
from typing import Dict, List, Optional, Any, Set, Tuple
from urllib.parse import urlparse

from django.utils import timezone
from django.db import transaction

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanSourceRun,
    ScanLog,
)
from scanner.connectors.exceptions import AuthorizationError
from scanner.modules.endpoint_classifier import normalize_api_route

from .types import (
    RelationshipType,
    MatchMethod,
    DependencyType,
    EvidenceDependency,
    CorrelationRelationship,
    InventoryMatchResult,
    CorrelationGroup,
    EvidenceCorrelationResult,
    make_relationship_id,
)
from .normalizer import (
    normalize_correlation_hostname,
    extract_pure_hostname,
    is_wildcard_host,
    wildcard_covers_hostname,
    is_valid_ip,
    sanitize_metadata,
    normalize_utc_datetime,
    normalize_iso_timestamp,
)
from .inventory_matcher import InventoryCorrelationMatcher


class CrossSourceEvidenceCorrelator:
    """
    Coordinates multi-source evidence correlation across DNS, CT, HAR, PCAP,
    and approved API inventories.
    """

    MAX_EVIDENCE_PER_CORRELATION = 50000
    CT_SOURCE_TYPES = ('ct', 'ct_logs')

    @staticmethod
    def _is_ct_source(source_type: Optional[str]) -> bool:
        return (source_type or '').strip().lower() in CrossSourceEvidenceCorrelator.CT_SOURCE_TYPES

    @staticmethod
    def _canonical_source_family(source_type: Optional[str]) -> str:
        st = (source_type or '').strip().lower()
        if st in CrossSourceEvidenceCorrelator.CT_SOURCE_TYPES:
            return 'ct_logs'
        return st

    @staticmethod
    def _min_max_utc_iso(ev_list: List[EndpointEvidence]) -> Tuple[Optional[str], Optional[str]]:
        obs_times = []
        for ev in ev_list:
            dt = normalize_utc_datetime(getattr(ev, 'observed_at', None))
            if dt is not None:
                obs_times.append(dt)
        if not obs_times:
            return None, None
        return min(obs_times).isoformat(), max(obs_times).isoformat()

    @classmethod
    def persist_correlation_result(
        cls,
        scan_id: int,
        correlation_result: EvidenceCorrelationResult,
        user=None,
        task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Atomically persist namespaced cross-source correlation results into
        ScanTarget.correlation_data['cross_source_correlation'] while preserving
        all sibling keys (path_groups, confidence_map, Celery lease metadata).
        """
        persisted_payload = correlation_result.to_persisted_dict(task_id=task_id)

        with transaction.atomic():
            try:
                if user is not None:
                    locked_scan = ScanTarget.objects.select_for_update().get(id=scan_id, user=user)
                else:
                    locked_scan = ScanTarget.objects.select_for_update().get(id=scan_id)
            except ScanTarget.DoesNotExist:
                raise AuthorizationError(f"Unauthorized or non-existent scan target ID: {scan_id}")

            merged = dict(locked_scan.correlation_data or {})
            merged['cross_source_correlation'] = persisted_payload
            locked_scan.correlation_data = merged
            locked_scan.save(update_fields=['correlation_data'])

        return persisted_payload

    @classmethod
    def correlate_scan(
        cls,
        scan_id: int,
        user=None,
        max_records: int = MAX_EVIDENCE_PER_CORRELATION,
        persist: bool = True,
        task_id: Optional[str] = None,
        record_run: bool = True,
    ) -> EvidenceCorrelationResult:
        """
        Executes cross-source evidence correlation for a specific scan.
        Guarantees strict tenant isolation, passive operation, and idempotency.
        """
        t_start = time.perf_counter()

        # 1. Scoped User Authorization Check
        try:
            if user:
                scan = ScanTarget.objects.get(id=scan_id, user=user)
            else:
                scan = ScanTarget.objects.get(id=scan_id)
        except ScanTarget.DoesNotExist:
            raise AuthorizationError(f"Unauthorized or non-existent scan target ID: {scan_id}")

        # 2. Retrieve Scan Target Assets (Strict Scan Isolation)
        evidences = list(
            EndpointEvidence.objects.filter(scan=scan)
            .select_related('endpoint')
            .order_by('id')[:max_records]
        )
        endpoints = list(DiscoveredEndpoint.objects.filter(scan=scan).order_by('id'))

        # 3. Initialize Results and Helpers
        correlator = cls(scan=scan, evidences=evidences, endpoints=endpoints, user=user)
        result = correlator.run()

        t_elapsed = (time.perf_counter() - t_start) * 1000.0
        result.processing_time_ms = round(t_elapsed, 2)

        # 4. Safe Namespaced Persistence (let transient DB errors propagate for retries)
        if persist:
            cls.persist_correlation_result(
                scan_id=scan.id,
                correlation_result=result,
                user=user,
                task_id=task_id,
            )

        # 5. Record Execution in ScanSourceRun (Idempotent update)
        if record_run:
            try:
                with transaction.atomic():
                    run_obj, _ = ScanSourceRun.objects.get_or_create(
                        scan=scan,
                        source_name='correlation_engine',
                        defaults={
                            'status': 'SUCCESS_WITH_RESULTS' if result.total_relationships_identified > 0 else 'SUCCESS_NO_RESULTS',
                            'items_found': result.total_relationships_identified,
                        }
                    )
                    run_obj.items_found = result.total_relationships_identified
                    run_obj.status = 'SUCCESS_WITH_RESULTS' if result.total_relationships_identified > 0 else 'SUCCESS_NO_RESULTS'
                    run_obj.save(update_fields=['items_found', 'status'])
            except Exception:
                pass  # Non-blocking telemetry

        return result

    def __init__(
        self,
        scan: ScanTarget,
        evidences: List[EndpointEvidence],
        endpoints: List[DiscoveredEndpoint],
        user=None
    ):
        self.scan = scan
        self.evidences = evidences
        self.endpoints = endpoints
        self.user = user
        self.scan_domain = normalize_correlation_hostname(getattr(scan, 'domain', ''))

        # Primary Result Containers
        self.relationships: List[CorrelationRelationship] = []
        self.relationships_by_id: Dict[str, CorrelationRelationship] = {}
        self.groups: Dict[str, CorrelationGroup] = {}
        self.inventory_matches: List[InventoryMatchResult] = []
        self.dependencies: List[EvidenceDependency] = []
        self.conflicts: List[str] = []

        # In-Memory Index Tables
        self.evidences_by_host: Dict[str, List[EndpointEvidence]] = defaultdict(list)
        self.evidences_by_cert_fp: Dict[str, List[EndpointEvidence]] = defaultdict(list)
        self.evidences_by_dns_record: Dict[Tuple[str, str, str], List[EndpointEvidence]] = defaultdict(list)
        self.ip_to_hosts: Dict[str, Set[str]] = defaultdict(set)
        self.ip_to_evidences: Dict[str, List[EndpointEvidence]] = defaultdict(list)
        self.wildcard_evidences: List[EndpointEvidence] = []
        self.endpoints_by_host: Dict[str, List[DiscoveredEndpoint]] = defaultdict(list)
        self.host_by_ev_id: Dict[int, str] = {}
        self.cert_fps_by_host: Dict[str, Set[str]] = defaultdict(set)

    def run(self) -> EvidenceCorrelationResult:
        """Execute full correlation pipeline."""
        self._build_indexes()
        self._correlate_dns_resolutions()
        self._correlate_infrastructure_sharing()
        self._correlate_certificate_coverage()
        self._correlate_traffic_observations()
        self._correlate_hostname_clusters()
        self._correlate_canonical_endpoints()
        self._detect_evidence_dependencies()
        self._correlate_inventories()
        self._assemble_groups()

        return EvidenceCorrelationResult(
            scan_id=self.scan.id,
            scan_domain=self.scan_domain,
            correlated_at=timezone.now().isoformat(),
            total_evidence_evaluated=len(self.evidences),
            total_endpoints_evaluated=len(self.endpoints),
            total_relationships_identified=len(self.relationships),
            groups=self.groups,
            relationships=self.relationships,
            inventory_matches=self.inventory_matches,
            dependencies=self.dependencies,
            conflicts=self.conflicts,
        )

    def _add_relationship(self, rel: CorrelationRelationship):
        """Add relationship ensuring deterministic deduplication."""
        if rel.relationship_id not in self.relationships_by_id:
            self.relationships_by_id[rel.relationship_id] = rel
            self.relationships.append(rel)
        else:
            # Merge evidence references and update timestamps
            existing = self.relationships_by_id[rel.relationship_id]
            for eid in rel.evidence_ids:
                if eid not in existing.evidence_ids:
                    existing.evidence_ids.append(eid)
            for fp in rel.evidence_fingerprints:
                if fp not in existing.evidence_fingerprints:
                    existing.evidence_fingerprints.append(fp)
            for st in rel.source_types:
                if st not in existing.source_types:
                    existing.source_types.append(st)
            existing.observation_count += rel.observation_count

            # Expand observation timeline using UTC chronology
            rel_first_dt = normalize_iso_timestamp(rel.first_observed_at)
            ex_first_dt = normalize_iso_timestamp(existing.first_observed_at)
            if rel_first_dt is not None:
                if ex_first_dt is None or rel_first_dt < ex_first_dt:
                    existing.first_observed_at = rel_first_dt.isoformat()
            elif rel.first_observed_at and not existing.first_observed_at:
                existing.first_observed_at = rel.first_observed_at

            rel_last_dt = normalize_iso_timestamp(rel.last_observed_at)
            ex_last_dt = normalize_iso_timestamp(existing.last_observed_at)
            if rel_last_dt is not None:
                if ex_last_dt is None or rel_last_dt > ex_last_dt:
                    existing.last_observed_at = rel_last_dt.isoformat()
            elif rel.last_observed_at and not existing.last_observed_at:
                existing.last_observed_at = rel.last_observed_at

            existing.evidence_ids.sort()
            existing.evidence_fingerprints.sort()
            existing.source_types.sort()

    def _resolve_evidence_host(self, ev: EndpointEvidence) -> str:
        """Resolve normalized hostname for an evidence record."""
        raw_host = ev.host or (ev.endpoint.hostname if ev.endpoint else '') or self.scan_domain
        return normalize_correlation_hostname(raw_host)

    def _build_indexes(self):
        """Build in-memory hash indexes for $O(N)$ correlation."""
        for ep in self.endpoints:
            h = normalize_correlation_hostname(ep.hostname or self.scan_domain)
            self.endpoints_by_host[h].append(ep)

        for ev in self.evidences:
            h = self._resolve_evidence_host(ev)
            self.evidences_by_host[h].append(ev)
            if ev.id is not None and h:
                self.host_by_ev_id[ev.id] = h

            meta = ev.raw_metadata or {}

            # Missing timestamp check
            if not ev.observed_at:
                self.conflicts.append(
                    f"MISSING_TIMESTAMP: Evidence ID {ev.id} ({ev.source_type}) lacks upstream observation timestamp."
                )

            # Wildcard SAN tracking
            if is_wildcard_host(h) or meta.get('is_wildcard'):
                self.wildcard_evidences.append(ev)

            # Certificate Fingerprint index (handles both 'ct' and 'ct_logs')
            is_ct = self._is_ct_source(ev.source_type)
            cert_fp = meta.get('fingerprint_sha256') or (ev.evidence_value if is_ct else None)
            if cert_fp and is_ct:
                self.evidences_by_cert_fp[cert_fp].append(ev)
                if h:
                    self.cert_fps_by_host[h].add(cert_fp)
                for san in (meta.get('san_entries') or []):
                    san_h = normalize_correlation_hostname(san)
                    if san_h and not is_wildcard_host(san_h):
                        self.cert_fps_by_host[san_h].add(cert_fp)

            # DNS Record index
            if (ev.source_type or '').strip().lower() == 'dns':
                rec_type = meta.get('record_type') or 'A'
                rec_val = meta.get('record_value') or ev.evidence_value
                if rec_val:
                    rec_val_clean = rec_val.strip()
                    self.evidences_by_dns_record[(h, rec_type.upper(), rec_val_clean)].append(ev)
                    if rec_type.upper() in ('A', 'AAAA') and is_valid_ip(rec_val_clean):
                        self.ip_to_hosts[rec_val_clean].add(h)
                        self.ip_to_evidences[rec_val_clean].append(ev)

    def _correlate_dns_resolutions(self):
        """Correlate DNS hostname observations to IP addresses and CNAME aliases."""
        for (host, rec_type, rec_val), ev_list in sorted(self.evidences_by_dns_record.items()):
            if not host or not rec_val:
                continue

            first_obs, last_obs = self._min_max_utc_iso(ev_list)

            if rec_type in ('A', 'AAAA'):
                method = MatchMethod.DNS_A_RECORD.value if rec_type == 'A' else MatchMethod.DNS_AAAA_RECORD.value
                rel_id = make_relationship_id(host, RelationshipType.DNS_RESOLVES_TO.value, rec_val)
                self._add_relationship(CorrelationRelationship(
                    relationship_id=rel_id,
                    primary_identity=host,
                    target_identity=rec_val,
                    relationship_type=RelationshipType.DNS_RESOLVES_TO.value,
                    matching_method=method,
                    source_types=['dns'],
                    evidence_ids=sorted([ev.id for ev in ev_list]),
                    evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                    matching_attributes={'record_type': rec_type, 'ip_address': rec_val},
                    confidence_explanation=f"Passive DNS {rec_type} resolution mapping '{host}' to '{rec_val}'.",
                    first_observed_at=first_obs,
                    last_observed_at=last_obs,
                    observation_count=len(ev_list),
                    provenance_summary={
                        'providers': sorted({ev.raw_metadata.get('provider') for ev in ev_list if ev.raw_metadata.get('provider')})
                    }
                ))

            elif rec_type == 'CNAME':
                target_alias = normalize_correlation_hostname(rec_val)
                rel_id = make_relationship_id(host, RelationshipType.DNS_RESOLVES_TO.value, target_alias)
                self._add_relationship(CorrelationRelationship(
                    relationship_id=rel_id,
                    primary_identity=host,
                    target_identity=target_alias,
                    relationship_type=RelationshipType.DNS_RESOLVES_TO.value,
                    matching_method=MatchMethod.DNS_CNAME_RECORD.value,
                    source_types=['dns'],
                    evidence_ids=sorted([ev.id for ev in ev_list]),
                    evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                    matching_attributes={'record_type': 'CNAME', 'cname_target': target_alias},
                    confidence_explanation=f"Passive DNS canonical name (CNAME) alias mapping '{host}' to '{target_alias}'.",
                    first_observed_at=first_obs,
                    last_observed_at=last_obs,
                    observation_count=len(ev_list),
                ))

    def _correlate_infrastructure_sharing(self):
        """
        Identify shared IP addresses across distinct hostnames.
        CRITICAL: Creates POSSIBLE_INFRASTRUCTURE_RELATION; does NOT merge API routes!
        """
        for ip, host_set in sorted(self.ip_to_hosts.items()):
            if len(host_set) > 1:
                sorted_hosts = sorted(host_set)
                ip_evs = self.ip_to_evidences.get(ip, [])
                ev_ids = sorted([ev.id for ev in ip_evs])
                ev_fps = sorted([ev.fingerprint for ev in ip_evs])

                for i in range(len(sorted_hosts)):
                    for j in range(i + 1, len(sorted_hosts)):
                        h1 = sorted_hosts[i]
                        h2 = sorted_hosts[j]
                        rel_id = make_relationship_id(h1, RelationshipType.POSSIBLE_INFRASTRUCTURE_RELATION.value, h2)
                        self._add_relationship(CorrelationRelationship(
                            relationship_id=rel_id,
                            primary_identity=h1,
                            target_identity=h2,
                            relationship_type=RelationshipType.POSSIBLE_INFRASTRUCTURE_RELATION.value,
                            matching_method=MatchMethod.SHARED_INFRASTRUCTURE_IP.value,
                            source_types=['dns'],
                            evidence_ids=ev_ids,
                            evidence_fingerprints=ev_fps,
                            matching_attributes={'shared_ip': ip, 'host_a': h1, 'host_b': h2},
                            confidence_explanation=(
                                f"Shared IP infrastructure '{ip}' observed in DNS across distinct hostnames '{h1}' and '{h2}'. "
                                "Indicates co-hosted or shared network infrastructure; does NOT imply identical API or shared routing."
                            ),
                            observation_count=len(ev_ids),
                        ))

    def _correlate_certificate_coverage(self):
        """
        Correlate X.509 Certificate SAN entries to hostnames and wildcard domains.
        Guarantees:
        - Cryptographic SAN coverage != active HTTP API route.
        - Preserves wildcard coverage (*.example.com).
        - Flags expired certificates in conflicts.
        """
        for cert_fp, ev_list in sorted(self.evidences_by_cert_fp.items()):
            primary_ev = ev_list[0]
            meta = primary_ev.raw_metadata or {}
            issuer = meta.get('issuer_name') or meta.get('issuer') or 'Unknown Issuer'
            not_before = meta.get('not_before')
            not_after = meta.get('not_after')
            ct_sources = sorted({ev.source_type for ev in ev_list if ev.source_type}) or ['ct']
            first_obs, last_obs = self._min_max_utc_iso(ev_list)

            # Check expiration using normalized UTC timestamps
            if not_after:
                dt_after = normalize_iso_timestamp(not_after)
                now_utc = normalize_utc_datetime(timezone.now())
                if dt_after is not None and now_utc is not None and dt_after < now_utc:
                    self.conflicts.append(
                        f"EXPIRED_CERTIFICATE: Certificate {cert_fp[:16]} expired on {not_after}; does not prove active service."
                    )

            # Gather all SAN hostnames for this certificate
            san_entries = meta.get('san_entries') or []
            if not san_entries and primary_ev.host:
                san_entries = [primary_ev.host]

            for san in san_entries:
                norm_san = normalize_correlation_hostname(san)
                if not norm_san:
                    continue

                if is_wildcard_host(norm_san):
                    # Relate certificate to wildcard coverage
                    rel_id = make_relationship_id(cert_fp, RelationshipType.CERTIFICATE_COVERS_HOST.value, norm_san)
                    self._add_relationship(CorrelationRelationship(
                        relationship_id=rel_id,
                        primary_identity=cert_fp,
                        target_identity=norm_san,
                        relationship_type=RelationshipType.CERTIFICATE_COVERS_HOST.value,
                        matching_method=MatchMethod.WILDCARD_SAN.value,
                        source_types=ct_sources,
                        evidence_ids=sorted([ev.id for ev in ev_list]),
                        evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                        matching_attributes={
                            'san': norm_san,
                            'is_wildcard': True,
                            'issuer': issuer,
                            'not_before': not_before,
                            'not_after': not_after,
                        },
                        confidence_explanation=f"Wildcard certificate SAN '{norm_san}' issued by '{issuer}'.",
                        is_wildcard=True,
                        first_observed_at=first_obs,
                        last_observed_at=last_obs,
                        observation_count=len(ev_list),
                    ))

                    # Check which concrete hostnames in the scan are covered by this wildcard
                    for concrete_host in sorted(self.evidences_by_host.keys()):
                        if not is_wildcard_host(concrete_host) and wildcard_covers_hostname(norm_san, concrete_host):
                            self.cert_fps_by_host[concrete_host].add(cert_fp)
                            cov_id = make_relationship_id(norm_san, RelationshipType.CERTIFICATE_COVERS_HOST.value, concrete_host)
                            self._add_relationship(CorrelationRelationship(
                                relationship_id=cov_id,
                                primary_identity=norm_san,
                                target_identity=concrete_host,
                                relationship_type=RelationshipType.CERTIFICATE_COVERS_HOST.value,
                                matching_method=MatchMethod.WILDCARD_SAN.value,
                                source_types=ct_sources,
                                evidence_ids=sorted([ev.id for ev in ev_list]),
                                evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                                matching_attributes={
                                    'wildcard_san': norm_san,
                                    'covered_host': concrete_host,
                                    'certificate_fingerprint': cert_fp,
                                },
                                confidence_explanation=(
                                    f"RFC 6125 cryptographic wildcard coverage: '{norm_san}' covers single-level subdomain '{concrete_host}'. "
                                    "Certificate presence does not establish active HTTP service."
                                ),
                                is_wildcard=True,
                                first_observed_at=first_obs,
                                last_observed_at=last_obs,
                                observation_count=len(ev_list),
                            ))
                else:
                    # Concrete SAN match
                    rel_id = make_relationship_id(cert_fp, RelationshipType.CERTIFICATE_COVERS_HOST.value, norm_san)
                    self._add_relationship(CorrelationRelationship(
                        relationship_id=rel_id,
                        primary_identity=cert_fp,
                        target_identity=norm_san,
                        relationship_type=RelationshipType.CERTIFICATE_COVERS_HOST.value,
                        matching_method=MatchMethod.EXACT_HOSTNAME.value,
                        source_types=ct_sources,
                        evidence_ids=sorted([ev.id for ev in ev_list]),
                        evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                        matching_attributes={
                            'san': norm_san,
                            'is_wildcard': False,
                            'issuer': issuer,
                            'not_before': not_before,
                            'not_after': not_after,
                        },
                        confidence_explanation=f"Direct cryptographic certificate SAN match: '{norm_san}' issued by '{issuer}'.",
                        is_wildcard=False,
                        first_observed_at=first_obs,
                        last_observed_at=last_obs,
                        observation_count=len(ev_list),
                    ))

    def _correlate_traffic_observations(self):
        """
        Correlate observed network and application traffic (HAR and PCAP).
        Strictly preserves the distinction between route-level and host-level observations:
        - Encrypted PCAP SNI metadata is host-level only.
        - Reconstructed HTTP provides method and path.
        """
        for ev in self.evidences:
            obs_utc = normalize_utc_datetime(ev.observed_at)
            obs_iso = obs_utc.isoformat() if obs_utc is not None else None
            st_lower = (ev.source_type or '').strip().lower()

            if st_lower == 'har':
                host = self._resolve_evidence_host(ev)
                path = ev.evidence_value or '/'
                meta = ev.raw_metadata or {}
                method = (meta.get('http_method') or meta.get('method') or 'GET').upper()
                canonical_ep = f"{method} https://{host}{normalize_api_route(path)}"

                rel_id = make_relationship_id(canonical_ep, RelationshipType.OBSERVED_IN_HAR.value, str(ev.id))
                self._add_relationship(CorrelationRelationship(
                    relationship_id=rel_id,
                    primary_identity=canonical_ep,
                    target_identity=f"evidence:{ev.id}",
                    relationship_type=RelationshipType.OBSERVED_IN_HAR.value,
                    matching_method=MatchMethod.HAR_APPLICATION_LOG.value,
                    source_types=['har'],
                    evidence_ids=[ev.id],
                    evidence_fingerprints=[ev.fingerprint],
                    matching_attributes={
                        'hostname': host,
                        'path': path,
                        'method': method,
                        'archive_entry': meta.get('entry_index'),
                    },
                    confidence_explanation=f"HTTP request observed in HTTP Archive (HAR) for route '{canonical_ep}'.",
                    first_observed_at=obs_iso,
                    last_observed_at=obs_iso,
                    provenance_summary={'source_url': ev.source_url},
                ))

            elif st_lower == 'pcap':
                host = self._resolve_evidence_host(ev)
                meta = ev.raw_metadata or {}
                is_tls = meta.get('is_tls', False)
                stream_id = meta.get('stream_id') or meta.get('tcp_stream')

                if is_tls and (not ev.evidence_value or ev.evidence_value == '/'):
                    # Encrypted TLS SNI metadata only: NO fabricated route!
                    sni = normalize_correlation_hostname(meta.get('tls_sni') or host) or host
                    rel_id = make_relationship_id(sni, RelationshipType.OBSERVED_IN_TRAFFIC.value, f"stream:{stream_id or ev.id}")
                    self._add_relationship(CorrelationRelationship(
                        relationship_id=rel_id,
                        primary_identity=sni,
                        target_identity=f"stream:{stream_id or ev.id}",
                        relationship_type=RelationshipType.OBSERVED_IN_TRAFFIC.value,
                        matching_method=MatchMethod.PCAP_TLS_SNI.value,
                        source_types=['pcap'],
                        evidence_ids=[ev.id],
                        evidence_fingerprints=[ev.fingerprint],
                        matching_attributes={
                            'hostname': sni,
                            'tls_sni': sni,
                            'alpn': meta.get('alpn'),
                            'is_encrypted': True,
                        },
                        confidence_explanation=(
                            f"Passive TLS ClientHello SNI metadata observation on host '{sni}'. "
                            "Encrypted traffic does NOT expose HTTP method or route; route matching rejected."
                        ),
                        rejection_reasons=["Encrypted TLS stream does not expose HTTP path or method."],
                        first_observed_at=obs_iso,
                        last_observed_at=obs_iso,
                    ))
                else:
                    # Reconstructed HTTP stream with actual observable path
                    path = ev.evidence_value or '/'
                    method = (meta.get('http_method') or meta.get('method') or 'GET').upper()
                    canonical_ep = f"{method} https://{host}{normalize_api_route(path)}"

                    rel_id = make_relationship_id(canonical_ep, RelationshipType.OBSERVED_IN_TRAFFIC.value, f"stream:{stream_id or ev.id}")
                    self._add_relationship(CorrelationRelationship(
                        relationship_id=rel_id,
                        primary_identity=canonical_ep,
                        target_identity=f"stream:{stream_id or ev.id}",
                        relationship_type=RelationshipType.OBSERVED_IN_TRAFFIC.value,
                        matching_method=MatchMethod.PCAP_RECONSTRUCTED_HTTP.value,
                        source_types=['pcap'],
                        evidence_ids=[ev.id],
                        evidence_fingerprints=[ev.fingerprint],
                        matching_attributes={
                            'hostname': host,
                            'path': path,
                            'method': method,
                            'stream_id': stream_id,
                        },
                        confidence_explanation=f"Reconstructed plaintext HTTP packet/stream observation for route '{canonical_ep}'.",
                        first_observed_at=obs_iso,
                        last_observed_at=obs_iso,
                    ))

    def _correlate_hostname_clusters(self):
        """
        Group observations sharing normalized hostname across diverse sources (HAR, PCAP, DNS, CT).
        Strictly preserves subdomain separation (api.example.com != admin.example.com).
        """
        for host, ev_list in sorted(self.evidences_by_host.items()):
            if not host or is_wildcard_host(host):
                continue

            sources = sorted({ev.source_type for ev in ev_list if ev.source_type})
            canonical_families = {self._canonical_source_family(st) for st in sources}
            if len(canonical_families) > 1:
                rel_id = make_relationship_id(host, RelationshipType.SAME_HOSTNAME.value, ",".join(sources))
                first_obs, last_obs = self._min_max_utc_iso(ev_list)

                self._add_relationship(CorrelationRelationship(
                    relationship_id=rel_id,
                    primary_identity=host,
                    target_identity=host,
                    relationship_type=RelationshipType.SAME_HOSTNAME.value,
                    matching_method=MatchMethod.NORMALIZED_HOSTNAME.value,
                    source_types=sources,
                    evidence_ids=sorted([ev.id for ev in ev_list]),
                    evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                    matching_attributes={'hostname': host, 'sources': sources},
                    confidence_explanation=(
                        f"Multi-source hostname corroboration for '{host}' observed across {len(canonical_families)} source families: {', '.join(sources)}."
                    ),
                    first_observed_at=first_obs,
                    last_observed_at=last_obs,
                    observation_count=len(ev_list),
                ))

    def _correlate_canonical_endpoints(self):
        """
        Correlate route-level observations sharing canonical host, path, and HTTP method.
        ZERO route fabrication: Host-level evidence (DNS, CT, CT_LOGS) is strictly excluded!
        """
        # Key: (normalized_host, normalized_route, method) -> List[EndpointEvidence]
        route_clusters: Dict[Tuple[str, str, str], List[EndpointEvidence]] = defaultdict(list)

        for ev in self.evidences:
            host = self._resolve_evidence_host(ev)
            meta = ev.raw_metadata or {}
            st_lower = (ev.source_type or '').strip().lower()

            # Strict guard against route fabrication from DNS / CT / CT_LOGS
            if st_lower == 'dns' or self._is_ct_source(st_lower):
                continue
            if st_lower == 'pcap' and meta.get('is_tls') and (not ev.evidence_value or ev.evidence_value == '/'):
                continue

            path = ev.evidence_value or (ev.endpoint.path if ev.endpoint else '')
            if not path or path == '/':
                continue

            method = (meta.get('http_method') or meta.get('method') or (ev.endpoint.http_method if ev.endpoint else 'UNKNOWN')).upper()
            norm_route = normalize_api_route(path)

            route_clusters[(host, norm_route, method)].append(ev)

        for (host, norm_route, method), ev_list in sorted(route_clusters.items()):
            sources = sorted({ev.source_type for ev in ev_list if ev.source_type})
            canonical_families = {self._canonical_source_family(st) for st in sources}
            if len(canonical_families) > 1:
                canonical_ep = f"{method} https://{host}{norm_route}"
                rel_id = make_relationship_id(canonical_ep, RelationshipType.SAME_CANONICAL_ENDPOINT.value, ",".join(sources))
                first_obs, last_obs = self._min_max_utc_iso(ev_list)

                self._add_relationship(CorrelationRelationship(
                    relationship_id=rel_id,
                    primary_identity=canonical_ep,
                    target_identity=canonical_ep,
                    relationship_type=RelationshipType.SAME_CANONICAL_ENDPOINT.value,
                    matching_method=MatchMethod.CANONICAL_ENDPOINT.value,
                    source_types=sources,
                    evidence_ids=sorted([ev.id for ev in ev_list]),
                    evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                    matching_attributes={
                        'canonical_host': host,
                        'normalized_route': norm_route,
                        'http_method': method,
                        'sources': sources,
                    },
                    confidence_explanation=(
                        f"Cross-source route agreement: identical canonical endpoint '{canonical_ep}' observed across {', '.join(sources)}."
                    ),
                    first_observed_at=first_obs,
                    last_observed_at=last_obs,
                    observation_count=len(ev_list),
                ))

    def _detect_evidence_dependencies(self):
        """
        Detect dependent observations across feeds and capture tools.
        Guarantees that duplicate providers or joint HAR/PCAP traces are flagged,
        preventing statistical double-counting.
        """
        # 1. Multiple CT providers/records reporting the same certificate SHA-256
        for cert_fp, ev_list in sorted(self.evidences_by_cert_fp.items()):
            if len(ev_list) > 1:
                providers = sorted({str(ev.raw_metadata.get('provider')) for ev in ev_list if ev.raw_metadata.get('provider')})
                dep = EvidenceDependency(
                    is_dependent=True,
                    dependency_type=DependencyType.DUPLICATE_PROVIDER.value,
                    dependency_reason=(
                        f"Multiple observations of identical certificate SHA-256 fingerprint ({cert_fp[:16]}...) "
                        f"across provider feeds ({', '.join(providers) or 'multiple'}). "
                        "Represents a single underlying cryptographic certificate issuance."
                    ),
                    shared_artifact_key=f"cert:{cert_fp}",
                    evidence_ids=sorted([ev.id for ev in ev_list]),
                    evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                )
                self.dependencies.append(dep)

        # 2. Multiple DNS feeds reporting the exact same record
        for (host, rec_type, rec_val), ev_list in sorted(self.evidences_by_dns_record.items()):
            if len(ev_list) > 1:
                dep = EvidenceDependency(
                    is_dependent=True,
                    dependency_type=DependencyType.DUPLICATE_DNS_FEED.value,
                    dependency_reason=(
                        f"Duplicate passive DNS {rec_type} record ({host} -> {rec_val}) reported by multiple feeds. "
                        "Represents a single underlying DNS zone state, not independent activity confirmation."
                    ),
                    shared_artifact_key=f"dns:{host}:{rec_type}:{rec_val}",
                    evidence_ids=sorted([ev.id for ev in ev_list]),
                    evidence_fingerprints=sorted([ev.fingerprint for ev in ev_list]),
                )
                self.dependencies.append(dep)

        # 3. HAR and PCAP duplicate HTTP observation
        # Compare HAR and plaintext PCAP HTTP observations for the same endpoint within <= 5s UTC window
        har_evs = [ev for ev in self.evidences if (ev.source_type or '').strip().lower() == 'har']
        pcap_evs = [
            ev for ev in self.evidences
            if (ev.source_type or '').strip().lower() == 'pcap'
            and not ((ev.raw_metadata or {}).get('is_tls') and (not ev.evidence_value or ev.evidence_value == '/'))
        ]

        for h_ev in har_evs:
            h_meta = h_ev.raw_metadata or {}
            h_host = self._resolve_evidence_host(h_ev)
            h_path = normalize_api_route(h_ev.evidence_value or (h_ev.endpoint.path if h_ev.endpoint else '/'))
            h_method = (h_meta.get('http_method') or h_meta.get('method') or (h_ev.endpoint.http_method if h_ev.endpoint else 'GET') or 'GET').upper()
            h_time = normalize_utc_datetime(h_ev.observed_at)

            for p_ev in pcap_evs:
                p_meta = p_ev.raw_metadata or {}
                p_host = self._resolve_evidence_host(p_ev)
                p_path = normalize_api_route(p_ev.evidence_value or (p_ev.endpoint.path if p_ev.endpoint else '/'))
                p_method = (p_meta.get('http_method') or p_meta.get('method') or (p_ev.endpoint.http_method if p_ev.endpoint else 'GET') or 'GET').upper()
                p_time = normalize_utc_datetime(p_ev.observed_at)

                if h_host == p_host and h_path == p_path and h_method == p_method:
                    is_time_close = False
                    if h_time is not None and p_time is not None:
                        diff = abs((h_time - p_time).total_seconds())
                        if diff <= 5.0:
                            is_time_close = True
                    elif h_time is None and p_time is None:
                        is_time_close = True

                    if is_time_close:
                        dep = EvidenceDependency(
                            is_dependent=True,
                            dependency_type=DependencyType.DUPLICATE_HTTP_OBSERVATION.value,
                            dependency_reason=(
                                f"HAR request (ID {h_ev.id}) and PCAP HTTP stream (ID {p_ev.id}) describe the same "
                                f"underlying HTTP interaction ({h_method} {h_host}{h_path}) within matching temporal window."
                            ),
                            shared_artifact_key=f"http_flow:{h_host}:{h_path}:{h_method}",
                            evidence_ids=sorted([h_ev.id, p_ev.id]),
                            evidence_fingerprints=sorted([h_ev.fingerprint, p_ev.fingerprint]),
                        )
                        self.dependencies.append(dep)

    def _correlate_inventories(self):
        """
        Evaluate discovered endpoints against approved API inventories.
        Guarantees:
        - Scoped access to user or global inventories only.
        - Identifies INVENTORY_EXACT_MATCH, INVENTORY_PATH_UNLISTED, INVENTORY_HISTORICAL_MATCH,
          INVENTORY_OUT_OF_SCOPE, or INVENTORY_UNAVAILABLE.
        - Does NOT perform lifecycle classification!
        """
        matcher = InventoryCorrelationMatcher.from_scan(scan=self.scan, user=self.user)

        # Match each DiscoveredEndpoint
        for ep in self.endpoints:
            match_res = matcher.match_endpoint(
                endpoint_url=ep.url,
                endpoint_path=ep.path,
                endpoint_method=ep.http_method,
                endpoint_host=ep.hostname
            )
            self.inventory_matches.append(match_res)

            # Record relationship
            rel_id = make_relationship_id(ep.url or ep.path, match_res.status, match_res.inventory_name or 'none')
            self._add_relationship(CorrelationRelationship(
                relationship_id=rel_id,
                primary_identity=ep.url or f"{ep.http_method} {ep.path}",
                target_identity=match_res.inventory_name or "no_inventory",
                relationship_type=match_res.status,
                matching_method=MatchMethod.INVENTORY_ROUTE_SPEC.value,
                source_types=['api_inventory'],
                matching_attributes={
                    'inventory_id': match_res.matched_inventory_id,
                    'inventory_version': match_res.inventory_version,
                    'is_deprecated': match_res.is_deprecated,
                    'matched_route': match_res.matched_route_path,
                    'endpoint_host': normalize_correlation_hostname(ep.hostname or self.scan_domain),
                },
                confidence_explanation=match_res.explanation,
            ))

    @staticmethod
    def _extract_relationship_hosts(rel: CorrelationRelationship) -> Set[str]:
        """Extract exact normalized hostnames referenced by a CorrelationRelationship."""
        hosts: Set[str] = set()
        attrs = rel.matching_attributes or {}

        for attr_key in ('covered_host', 'san', 'canonical_host', 'hostname', 'host_a', 'host_b', 'tls_sni', 'endpoint_host'):
            raw_val = attrs.get(attr_key)
            if raw_val:
                nh = normalize_correlation_hostname(raw_val)
                if nh and not is_wildcard_host(nh):
                    hosts.add(nh)

        for candidate in (rel.primary_identity, rel.target_identity):
            if not candidate:
                continue
            cand = str(candidate).strip()
            if '://' in cand:
                url_part = cand.split(' ', 1)[-1]
                try:
                    netloc = urlparse(url_part).netloc
                    nh = normalize_correlation_hostname(netloc)
                    if nh and not is_wildcard_host(nh):
                        hosts.add(nh)
                except Exception:
                    pass
            elif ' ' not in cand and not cand.startswith('evidence:') and not cand.startswith('stream:') and cand != 'no_inventory':
                nh = normalize_correlation_hostname(cand)
                # Exclude raw IP targets and 64-char SHA-256 cert fingerprints unless matching a known host
                if nh and not is_wildcard_host(nh) and not is_valid_ip(nh) and not re.fullmatch(r'[0-9a-f]{64}', nh):
                    hosts.add(nh)

        return hosts

    def _assemble_groups(self):
        """Assemble final CorrelationGroup objects keyed by normalized hostname."""
        all_hosts = sorted(
            h for h in (set(self.evidences_by_host.keys()) | set(self.endpoints_by_host.keys()))
            if h and not is_wildcard_host(h)
        )

        rels_by_host: Dict[str, List[CorrelationRelationship]] = defaultdict(list)
        for rel in self.relationships:
            rel_hosts = self._extract_relationship_hosts(rel)
            if rel.relationship_type != RelationshipType.POSSIBLE_INFRASTRUCTURE_RELATION.value:
                for eid in rel.evidence_ids:
                    ev_host = self.host_by_ev_id.get(eid)
                    if ev_host and not is_wildcard_host(ev_host) and not rel.relationship_type == RelationshipType.CERTIFICATE_COVERS_HOST.value:
                        rel_hosts.add(ev_host)
            for rh in rel_hosts:
                rels_by_host[rh].append(rel)

        invs_by_host: Dict[str, List[InventoryMatchResult]] = defaultdict(list)
        for im in self.inventory_matches:
            im_host = normalize_correlation_hostname(im.endpoint_host or self.scan_domain)
            if im_host:
                invs_by_host[im_host].append(im)

        for h in all_hosts:
            host_evs = self.evidences_by_host.get(h, [])
            host_ev_ids = {ev.id for ev in host_evs if ev.id is not None}
            host_eps = self.endpoints_by_host.get(h, [])
            host_cert_prefixes = {fp[:16] for fp in self.cert_fps_by_host.get(h, set()) if fp}

            ep_urls = sorted([ep.url or ep.path for ep in host_eps])
            sources = sorted({ev.source_type for ev in host_evs if ev.source_type})

            host_rels = rels_by_host.get(h, [])
            host_invs = invs_by_host.get(h, [])

            host_boundary_re = re.compile(rf'(?<![a-z0-9.-]){re.escape(h)}(?![a-z0-9.-])', re.IGNORECASE)
            host_conflicts = []
            for c in sorted(set(self.conflicts)):
                if any(f"Evidence ID {eid} " in c for eid in host_ev_ids):
                    host_conflicts.append(c)
                elif any(prefix in c for prefix in host_cert_prefixes):
                    host_conflicts.append(c)
                elif host_boundary_re.search(c):
                    host_conflicts.append(c)

            first_seen, last_seen = self._min_max_utc_iso(host_evs)

            self.groups[h] = CorrelationGroup(
                group_id=f"group_{h}",
                hostname=h,
                endpoints=ep_urls,
                source_types=sources,
                relationships=host_rels,
                inventory_matches=host_invs,
                conflicts=host_conflicts,
                dependencies=[d for d in self.dependencies if any(eid in host_ev_ids for eid in d.evidence_ids)],
                total_evidence_count=len(host_evs),
                first_seen=first_seen,
                last_seen=last_seen,
            )
