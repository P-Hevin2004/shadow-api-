"""
ShadowHunter — End-to-End Evidence Ingestion Pipeline (Stage 2C / 2D.2)
=======================================================================
Connects validated file uploads and connector outputs cleanly into:
Upload -> Connector -> Normalization -> EndpointEvidence -> Correlation
-> Risk Assessment -> Corroboration & Fusion -> Lifecycle Reconciliation.

Enforces atomic ingestion, fail-closed tenant isolation, duplicate submission guards,
zero synthetic timestamps or HTTP 200 fallbacks, shared Bayesian/DS fusion parity,
and Stage 2B safe JSON merge preservation.
"""

from collections import defaultdict
from dataclasses import asdict, dataclass, field
import threading
import time
from typing import Any, Dict, List, Optional

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from scanner.correlation import CrossSourceEvidenceCorrelator, InventoryCorrelationMatcher
from scanner.models import (
    DiscoveredEndpoint,
    EndpointEvidence,
    RiskAssessment,
    ScanLog,
    ScanSourceRun,
    ScanTarget,
    ServerLogEntry,
)
from scanner.modules.correlation_engine import map_owasp_category, normalize_for_correlation
from scanner.modules.evidence_quality import compute_corroboration
from scanner.modules.log_parser import parse_log_file
from scanner.modules.risk_scorer import score_risks
from scanner.reconciliation import LifecycleReconciliationEngine
from .exceptions import (
    AuthorizationError,
    ConnectorException,
    InvalidInputError,
    ParsingFailureError,
    UnsupportedFormatError,
)
from .registry import ConnectorRegistry


CONNECTOR_ALIASES = {
    'har': 'har',
    'pcap': 'pcap',
    'pcapng': 'pcap',
    'dns': 'dns',
    'ct': 'ct_connector',
    'ct_logs': 'ct_connector',
    'ct_connector': 'ct_connector',
    'js': 'javascript',
    'javascript': 'javascript',
    'html': 'html',
    'server_log': 'server_log',
    'log': 'server_log',
}

_RF_CACHE_LOCK = threading.Lock()
_CACHED_RF_CLASSIFIER = None


def _get_cached_rf_classifier():
    """Train the deterministic RandomForest structural classifier once per worker process."""
    global _CACHED_RF_CLASSIFIER
    with _RF_CACHE_LOCK:
        if _CACHED_RF_CLASSIFIER is not None:
            return _CACHED_RF_CLASSIFIER
        from scanner.ai.structural_classifier import _build_training_data
        from sklearn.ensemble import RandomForestClassifier

        X_train, y_train = _build_training_data()
        if X_train is None:
            return None
        clf = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42,
            n_jobs=1,
        )
        clf.fit(X_train, y_train)
        _CACHED_RF_CLASSIFIER = clf
        return _CACHED_RF_CLASSIFIER


def resolve_connector_id(connector_type: str) -> str:
    """Resolve supported connector aliases to registered ConnectorRegistry IDs."""
    key = (connector_type or '').strip().lower()
    if key not in CONNECTOR_ALIASES:
        raise UnsupportedFormatError(f"Unsupported connector type '{connector_type}'.")
    return CONNECTOR_ALIASES[key]


def sanitize_pipeline_error(message: str) -> str:
    """Sanitize internal filesystem paths, credentials, and raw payloads before returning errors."""
    if not isinstance(message, str):
        message = str(message)
    from scanner.tasks import sanitize_log_message
    cleaned = sanitize_log_message(message)
    return cleaned[:300]


def _extract_verified_http_status(status_val: Any) -> Optional[int]:
    if status_val is None or isinstance(status_val, bool):
        return None
    try:
        code = int(status_val)
    except (TypeError, ValueError):
        return None
    if code in (0, 502, 503, 504):
        return None
    if 100 <= code <= 599:
        return code
    return None


def _status_to_traffic_weight(sc: int) -> float:
    if 200 <= sc < 300:
        return 0.30
    if sc in (401, 403):
        return 0.40
    if sc in (400, 404, 405):
        return 0.50
    if sc == 500:
        return 0.80
    return 0.50


def evaluate_scan_fusion_and_lifecycle(
    *,
    scan: ScanTarget,
    user=None,
    correlation_result=None,
    rf_clf=None,
    persist: bool = True,
    reference_time=None,
    use_rf_classifier: bool = True,
) -> Dict[str, Any]:
    """
    Shared post-correlation / post-risk-scorer evaluation stage (Stage 2D.2 D3 parity):
    - Updates OWASP category mappings, multi-source counts, and corroboration scores
    - Computes equivalent Bayesian log-odds and Dempster-Shafer fusion using frozen modules
    - Executes unified 90-day LifecycleReconciliationEngine with correlation & inventory grounding
    - Preserves missing/unavailable/unverified states (never substituting 0.0 for missing evidence)
    """
    from scanner.modules.evidence_fusion import fuse_bayesian_log_odds
    from scanner.modules.evidence_fusion_ds import fuse_ds_detailed

    scan.refresh_from_db()
    scan_user = user or getattr(scan, 'user', None)
    corr_data = scan.correlation_data or {}
    confidence_map = corr_data.get('confidence_map', {})
    use_fusion = getattr(settings, 'USE_FUSION_SCORING', True)

    if correlation_result is None:
        correlation_result = CrossSourceEvidenceCorrelator.correlate_scan(
            scan_id=scan.id,
            user=scan_user,
            persist=persist,
            task_id=corr_data.get('celery_task_id'),
        )
        scan.refresh_from_db()

    source_runs = {sr.source_name: sr.status for sr in ScanSourceRun.objects.filter(scan=scan)}
    has_log_entries = ServerLogEntry.objects.filter(scan=scan).exists()
    traffic_sources_ran = has_log_entries or any(
        src in source_runs and source_runs[src] not in ('FAILED', 'SKIPPED', 'NOT_APPLICABLE')
        for src in ('server_log', 'har', 'pcap')
    )
    osint_sources_ran = any(
        src in source_runs and source_runs[src] not in ('FAILED', 'SKIPPED', 'NOT_APPLICABLE')
        for src in ('wayback', 'ct_logs', 'dns', 'javascript', 'html')
    )
    wayback_status = source_runs.get('wayback')

    osint_paths = set(
        DiscoveredEndpoint.objects.filter(scan=scan)
        .exclude(source__in=('server_log', 'har', 'pcap'))
        .values_list('path', flat=True)
    )

    logs_by_path = defaultdict(list)
    if has_log_entries:
        for path, status_code in ServerLogEntry.objects.filter(scan=scan).values_list('path', 'status_code'):
            logs_by_path[path].append(status_code)

    evidences_by_ep = defaultdict(list)
    for ev in EndpointEvidence.objects.filter(scan=scan).select_related('endpoint'):
        if ev.endpoint_id:
            evidences_by_ep[ev.endpoint_id].append(ev)
        if not osint_sources_ran and ev.source_type in ('wayback', 'ct_logs', 'dns', 'javascript', 'html'):
            osint_sources_ran = True
        if not traffic_sources_ran and ev.source_type in ('server_log', 'har', 'pcap'):
            traffic_sources_ran = True

    endpoints = list(DiscoveredEndpoint.objects.filter(scan=scan).select_related('risk').order_by('id'))

    if use_fusion and use_rf_classifier and rf_clf is None:
        try:
            rf_clf = _get_cached_rf_classifier()
        except Exception:
            rf_clf = None

    rf_scores = {}
    if rf_clf is not None and endpoints:
        try:
            from scanner.ai.structural_classifier import extract_features
            X_batch = [extract_features(ep.path, ep.http_method or 'UNKNOWN') for ep in endpoints]
            probas = rf_clf.predict_proba(X_batch)
            for ep, proba in zip(endpoints, probas):
                rf_scores[ep.id] = float(proba[1]) * 0.5 + float(proba[2]) * 1.0
        except Exception:
            rf_scores = {}

    lifecycle_engine = LifecycleReconciliationEngine(
        scan=scan,
        user=scan_user,
        reference_time=reference_time,
    )
    inventory_matcher = InventoryCorrelationMatcher.from_scan(scan=scan, user=scan_user)

    lifecycle_counts = {
        'REGISTERED_API': 0,
        'SHADOW_API': 0,
        'ZOMBIE_API': 0,
        'UNVERIFIED_CANDIDATE': 0,
    }
    assessments_to_update = []
    assessments_to_create = []

    for ep in endpoints:
        existing_ra = getattr(ep, 'risk', None)
        is_new_assessment = existing_ra is None
        assessment = (
            existing_ra
            if not is_new_assessment
            else RiskAssessment(scan=scan, endpoint=ep, risk_score=0.0, risk_level='LOW')
        )
        if not assessment.owasp_category:
            owasp = map_owasp_category(ep.path, ep.http_method)
            if owasp:
                assessment.owasp_category = owasp

        norm_path = normalize_for_correlation(ep.path)
        ep_evs = evidences_by_ep.get(ep.id, [])

        # 1. Corroboration & Distinct Source Count
        ev_dicts = [
            {'source_type': ev.source_type, 'quality_scores': ev.quality_scores}
            for ev in ep_evs
        ]
        corrob = compute_corroboration(ev_dicts)
        assessment.evidence_quality_score = corrob.get('corroboration_score', 0.0)
        assessment.quality_breakdown = corrob
        distinct_ev_sources = len({ev.source_type for ev in ep_evs if ev.query_status != 'FAILED'})
        if distinct_ev_sources > 0:
            assessment.sources_count = max(assessment.sources_count or 1, distinct_ev_sources)

        # 2. Equivalent Bayesian & Dempster-Shafer Fusion
        if use_fusion:
            try:
                # Sensor A: OSINT / Static / Host discovery context
                has_wayback_or_osint_ev = any(
                    ev.source_type in ('wayback', 'ct_logs', 'dns', 'javascript', 'html')
                    and ev.query_status != 'FAILED'
                    for ev in ep_evs
                )
                if wayback_status in ('FAILED', 'SKIPPED', 'NOT_APPLICABLE') and not has_wayback_or_osint_ev:
                    p_osint, q_osint, osint_obs = 0.50, 0.0, False
                elif wayback_status is not None or osint_paths or osint_sources_ran:
                    in_osint = (ep.path in osint_paths) or has_wayback_or_osint_ev
                    if in_osint:
                        has_wayback = (
                            ep.source == 'wayback'
                            or any(ev.source_type == 'wayback' for ev in ep_evs)
                        )
                        p_osint = 0.85 if has_wayback or wayback_status is not None else 0.65
                        q_osint = 0.80 if has_wayback or wayback_status is not None else 0.70
                    else:
                        p_osint, q_osint = 0.40, 0.60
                    osint_obs = True
                else:
                    p_osint, q_osint, osint_obs = 0.50, 0.0, False

                # Sensor B: HTTP Traffic Observation (ServerLogEntry + verified HAR/PCAP/Log evidence)
                verified_codes = []
                saw_unverified_traffic = False
                for sc in logs_by_path.get(ep.path, []):
                    valid_sc = _extract_verified_http_status(sc)
                    if valid_sc is not None:
                        verified_codes.append(valid_sc)
                    else:
                        saw_unverified_traffic = True

                for ev in ep_evs:
                    if ev.source_type in ('server_log', 'har', 'pcap'):
                        meta = ev.raw_metadata or {}
                        valid_sc = _extract_verified_http_status(meta.get('status_code'))
                        if valid_sc is not None:
                            verified_codes.append(valid_sc)
                        elif ev.verification_status in ('UNCHECKED', 'UNVERIFIED', ''):
                            saw_unverified_traffic = True

                if not traffic_sources_ran:
                    p_traffic, q_traffic, traffic_obs = 0.50, 0.0, False
                elif verified_codes:
                    weights = [_status_to_traffic_weight(sc) for sc in verified_codes]
                    p_traffic = sum(weights) / len(weights)
                    q_traffic = 0.90
                    traffic_obs = True
                elif saw_unverified_traffic:
                    # Preserve unverified status: do not claim verified HTTP absence or activity
                    p_traffic, q_traffic, traffic_obs = 0.50, 0.0, False
                else:
                    # Traffic pipeline ran cleanly without observing this endpoint
                    p_traffic, q_traffic, traffic_obs = 0.35, 0.75, True

                # Sensor C: Structural ML Signal
                if rf_clf is not None and ep.id in rf_scores:
                    p_structural, q_structural, structural_obs = rf_scores[ep.id], 0.75, True
                else:
                    p_structural, q_structural, structural_obs = 0.50, 0.0, False

                bayes_items = [
                    {'source_type': 'osint', 'prob': p_osint, 'quality': q_osint, 'observed': osint_obs, 'independence_class': 'osint'},
                    {'source_type': 'traffic', 'prob': p_traffic, 'quality': q_traffic, 'observed': traffic_obs, 'independence_class': 'traffic'},
                    {'source_type': 'structural', 'prob': p_structural, 'quality': q_structural, 'observed': structural_obs, 'independence_class': 'structural'},
                ]
                ds_items = [
                    {'source_type': 'osint', 'prob': p_osint, 'quality': q_osint, 'observed': osint_obs},
                    {'source_type': 'traffic', 'prob': p_traffic, 'quality': q_traffic, 'observed': traffic_obs},
                    {'source_type': 'structural', 'prob': p_structural, 'quality': q_structural, 'observed': structural_obs},
                ]

                bayes_res = fuse_bayesian_log_odds(bayes_items, prior=0.50, independence_grouping=False)
                assessment.confidence_score = round(bayes_res['posterior'] * 100, 2)
                assessment.bayesian_log_odds = round(bayes_res['posterior_log_odds'], 4)

                ds_res = fuse_ds_detailed(ds_items)
                assessment.ds_confidence_score = round(ds_res['pignistic_probability'] * 100, 2)
                assessment.ds_conflict_k = ds_res['max_conflict_k']
                assessment.ds_uncertainty = ds_res['final_masses'].get('U', 0.0)
                assessment.ds_belief = ds_res['final_masses'].get('S', 0.0)
                assessment.ds_plausibility = round(
                    ds_res['final_masses'].get('S', 0.0) + ds_res['final_masses'].get('U', 0.0), 4
                )

                observed_count = sum([osint_obs, traffic_obs, structural_obs])
                if observed_count < 2 and (not assessment.owasp_category or assessment.owasp_category == ''):
                    assessment.owasp_category = 'INSUFFICIENT_EVIDENCE'
            except Exception as exc:
                ScanLog.objects.create(
                    scan=scan,
                    module='evidence_pipeline',
                    level='WARNING',
                    message=f'Fusion scoring fallback for {ep.path}: {sanitize_pipeline_error(str(exc))[:120]}',
                )
                if norm_path in confidence_map:
                    cm_val = confidence_map[norm_path]
                    if isinstance(cm_val, dict):
                        assessment.confidence_score = float(cm_val.get('confidence_score', assessment.confidence_score or 0.0))
                    else:
                        assessment.confidence_score = float(cm_val)

        # 3. Authoritative Lifecycle Classification (independent of fusion probabilities)
        reconciled = lifecycle_engine.reconcile_endpoint(
            endpoint=ep,
            evidence_records=ep_evs,
            correlation_result=correlation_result,
            matcher=inventory_matcher,
        )
        assessment.lifecycle_category = reconciled.lifecycle_category
        assessment.lifecycle_explanation = reconciled.explanation
        assessment.inventory_version = reconciled.inventory_version
        if reconciled.lifecycle_category in lifecycle_counts:
            lifecycle_counts[reconciled.lifecycle_category] += 1

        if is_new_assessment:
            assessments_to_create.append(assessment)
        else:
            assessments_to_update.append(assessment)

    evaluated_total = len(assessments_to_update) + len(assessments_to_create)

    if persist and (assessments_to_update or assessments_to_create):
        with transaction.atomic():
            if assessments_to_update:
                RiskAssessment.objects.bulk_update(
                    assessments_to_update,
                    [
                        'owasp_category', 'confidence_score', 'ds_confidence_score',
                        'lifecycle_category', 'lifecycle_explanation', 'inventory_version',
                        'evidence_quality_score', 'quality_breakdown', 'sources_count',
                        'ds_conflict_k', 'ds_uncertainty', 'ds_belief', 'ds_plausibility', 'bayesian_log_odds',
                    ],
                    batch_size=500,
                )
            if assessments_to_create:
                RiskAssessment.objects.bulk_create(
                    assessments_to_create,
                    batch_size=500,
                )

    if persist:
        ScanSourceRun.objects.update_or_create(
            scan=scan,
            source_name='lifecycle_reconciler',
            defaults={
                'status': 'SUCCESS_WITH_RESULTS' if evaluated_total else 'SUCCESS_NO_RESULTS',
                'items_found': evaluated_total,
                'executed_at': timezone.now(),
            },
        )

    return {
        'correlation_result': correlation_result,
        'lifecycle_counts': lifecycle_counts,
        'evaluated_count': evaluated_total,
    }


@dataclass
class PipelineExecutionResult:
    """Structured non-sensitive result returned for upload & connector pipelines."""

    success: bool
    scan_id: int
    connector_id: str
    accepted_count: int = 0
    rejected_count: int = 0
    unsupported_count: int = 0
    duplicate_count: int = 0
    endpoints_created: int = 0
    endpoints_updated: int = 0
    evidence_records_created: int = 0
    correlation_digest: str = ''
    lifecycle_counts: Dict[str, int] = field(default_factory=dict)
    risk_scored_count: int = 0
    duplicate_submission: bool = False
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class EvidencePipelineService:
    """Coordinates transactional upload ingestion, correlation, fusion, risk scoring, and lifecycle reconciliation."""

    @classmethod
    def ingest_upload(
        cls,
        *,
        user,
        connector_id: str,
        raw_input: Any,
        scan_id: Optional[int] = None,
        domain: str = '',
        source_identifier: Optional[str] = None,
        notes: str = '',
        run_pipeline: bool = True,
        observed_at=None,
        submission_token: Optional[str] = None,
    ) -> PipelineExecutionResult:
        """
        Validate, ingest, normalize, correlate, score, fuse, and reconcile an upload.

        Guarantees atomic rollback of newly created scans/records if parsing or validation fails,
        without mutating prior stored evidence, and suppresses duplicate form re-submissions
        when a previously completed submission_token is supplied for an owned scan.
        """
        resolved_cid = resolve_connector_id(connector_id)
        connector = ConnectorRegistry.get(resolved_cid)
        file_name = source_identifier or getattr(raw_input, 'name', '') or f'{resolved_cid}_upload'

        if raw_input is None:
            raise InvalidInputError("No uploaded file or payload provided.")

        # Validate target ownership BEFORE mutating state if scan_id was supplied
        existing_scan: Optional[ScanTarget] = None
        if scan_id is not None:
            try:
                existing_scan = ScanTarget.objects.get(id=scan_id, user=user)
            except ScanTarget.DoesNotExist as exc:
                raise AuthorizationError("Unauthorized or non-existent target scan.") from exc

        # Idempotent suppression when exact browser/form submission_token was already applied
        clean_token = (submission_token or '').strip()[:128]
        if clean_token and existing_scan is not None:
            prior_tokens = (existing_scan.correlation_data or {}).get('upload_submission_tokens', {})
            if clean_token in prior_tokens and isinstance(prior_tokens[clean_token], dict):
                cached = dict(prior_tokens[clean_token])
                cached['duplicate_submission'] = True
                return PipelineExecutionResult(**cached)

        clean_domain = (domain or '').strip()
        if not clean_domain and existing_scan is not None:
            clean_domain = existing_scan.domain
        if not clean_domain:
            clean_domain = f"{resolved_cid}-upload"

        # Validate input format, size, magic signature, and private-key restrictions up front
        connector.validate_input(raw_input, target_domain=clean_domain)
        if hasattr(raw_input, 'seek'):
            try:
                raw_input.seek(0)
            except Exception:
                pass

        accepted_count = 0
        rejected_count = 0
        unsupported_count = 0
        duplicate_count = 0
        endpoints_created = 0
        endpoints_updated = 0
        evidence_records_created = 0

        with transaction.atomic():
            if existing_scan is None:
                target_scan = ScanTarget.objects.create(
                    domain=clean_domain[:255],
                    user=user,
                    status='scanning',
                    notes=notes or f'Passive Evidence Upload ({resolved_cid}): {file_name[:120]}',
                )
            else:
                target_scan = ScanTarget.objects.select_for_update().get(id=existing_scan.id, user=user)

            if resolved_cid == 'server_log':
                try:
                    log_summary = parse_log_file(target_scan, raw_input, return_summary=True)
                except ValueError as exc:
                    raise ParsingFailureError(str(exc)) from exc

                parsed_items = log_summary['parsed_items']
                rejected_count = log_summary['rejected']
                unsupported_count = log_summary['unsupported']

                batch_result = connector.process(
                    raw_input=parsed_items,
                    scan_id=target_scan.id,
                    user=user,
                    target_domain=target_scan.domain,
                    source_identifier=file_name,
                    propagate_db_errors=True,
                )
            else:
                kwargs: Dict[str, Any] = {
                    'target_domain': target_scan.domain,
                    'source_identifier': file_name,
                }
                if observed_at is not None:
                    kwargs['observed_at'] = observed_at
                batch_result = connector.process(
                    raw_input=raw_input,
                    scan_id=target_scan.id,
                    user=user,
                    propagate_db_errors=True,
                    **kwargs,
                )
                rejected_count = batch_result.summary.invalid_records_rejected

            if not batch_result.success:
                err_msg = 'Evidence processing failed.'
                if batch_result.errors:
                    first = batch_result.errors[0]
                    err_msg = first.get('message', err_msg) if isinstance(first, dict) else str(first)
                if any(
                    isinstance(e, dict) and e.get('error_type') == 'AuthorizationError'
                    for e in batch_result.errors
                ):
                    raise AuthorizationError(err_msg)
                raise ParsingFailureError(err_msg)

            evidence_records_created = batch_result.summary.evidence_records_created
            duplicate_count = batch_result.summary.duplicate_evidence_skipped
            endpoints_created = batch_result.summary.endpoints_created
            endpoints_updated = batch_result.summary.endpoints_updated

            if resolved_cid == 'server_log':
                accepted_count = len(log_summary['parsed_items'])
            else:
                accepted_count = batch_result.records_extracted

            if accepted_count == 0 and evidence_records_created == 0 and duplicate_count == 0:
                if resolved_cid in ('har', 'pcap', 'pcapng', 'dns', 'ct', 'ct_connector', 'server_log'):
                    raise ParsingFailureError(
                        "Uploaded file contained no valid extractable evidence records."
                    )

            target_scan.total_apis_found = DiscoveredEndpoint.objects.filter(scan=target_scan).count()
            target_scan.save(update_fields=['total_apis_found'])

        # Run downstream passive correlation, risk scoring, fusion, and lifecycle reconciliation
        correlation_digest = ''
        lifecycle_counts: Dict[str, int] = {}
        risk_scored_count = 0

        if run_pipeline:
            downstream = cls.finalize_scan_pipeline(
                scan_id=target_scan.id,
                user=user,
                mark_completed=(existing_scan is None),
            )
            correlation_digest = downstream['correlation_digest']
            lifecycle_counts = downstream['lifecycle_counts']
            risk_scored_count = downstream['risk_scored_count']

        result_obj = PipelineExecutionResult(
            success=True,
            scan_id=target_scan.id,
            connector_id=resolved_cid,
            accepted_count=accepted_count,
            rejected_count=rejected_count,
            unsupported_count=unsupported_count,
            duplicate_count=duplicate_count,
            endpoints_created=endpoints_created,
            endpoints_updated=endpoints_updated,
            evidence_records_created=evidence_records_created,
            correlation_digest=correlation_digest,
            lifecycle_counts=lifecycle_counts,
            risk_scored_count=risk_scored_count,
            duplicate_submission=False,
            errors=[],
        )

        if clean_token:
            with transaction.atomic():
                locked = ScanTarget.objects.select_for_update().get(id=target_scan.id, user=user)
                cdata = dict(locked.correlation_data or {})
                tokens_map = dict(cdata.get('upload_submission_tokens') or {})
                # Keep bounded last 25 tokens per scan
                if len(tokens_map) >= 25:
                    oldest_key = next(iter(tokens_map))
                    tokens_map.pop(oldest_key, None)
                tokens_map[clean_token] = result_obj.to_dict()
                cdata['upload_submission_tokens'] = tokens_map
                locked.correlation_data = cdata
                locked.save(update_fields=['correlation_data'])

        return result_obj

    @classmethod
    def finalize_scan_pipeline(
        cls,
        *,
        scan_id: int,
        user=None,
        mark_completed: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute strictly passive Correlation -> Risk Assessment -> Evidence Quality/Fusion
        -> Lifecycle Reconciliation while preserving existing correlation_data namespaces.
        """
        if user is not None:
            scan = ScanTarget.objects.get(id=scan_id, user=user)
        else:
            scan = ScanTarget.objects.get(id=scan_id)

        corr_result = CrossSourceEvidenceCorrelator.correlate_scan(
            scan_id=scan.id,
            user=user,
            persist=True,
        )
        scan.refresh_from_db()
        correlation_digest = (
            (scan.correlation_data or {})
            .get('cross_source_correlation', {})
            .get('correlation_digest', '')
        )

        # Score base security risks, then run unified corroboration + Bayes/DS fusion + lifecycle reconciliation
        scored_count = score_risks(scan) or 0
        eval_out = evaluate_scan_fusion_and_lifecycle(
            scan=scan,
            user=user,
            correlation_result=corr_result,
            persist=True,
        )
        lifecycle_counts = eval_out['lifecycle_counts']

        scan.refresh_from_db()
        total_eps = DiscoveredEndpoint.objects.filter(scan=scan).count()
        update_fields = ['total_apis_found']
        scan.total_apis_found = total_eps
        if mark_completed:
            scan.status = 'completed'
            update_fields.append('status')
        scan.save(update_fields=update_fields)

        ScanLog.objects.create(
            scan=scan,
            module='evidence_pipeline',
            level='INFO',
            message=(
                f"Pipeline finalized: endpoints={total_eps}, scored={scored_count}, "
                f"lifecycle={lifecycle_counts}"
            ),
        )

        return {
            'correlation_digest': correlation_digest,
            'lifecycle_counts': lifecycle_counts,
            'risk_scored_count': scored_count,
        }
