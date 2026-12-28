"""
ShadowHunter — API Lifecycle Reconciliation Engine (Phase 2.3-B)
================================================================
Consumes typed EvidenceCorrelationResult objects from Phase 2.3-A and determines
formal, audit-grade API lifecycle classifications:
    1. REGISTERED_API
    2. SHADOW_API
    3. ZOMBIE_API
    4. UNVERIFIED_CANDIDATE

Strict Invariants:
- Separation of Concerns: Fusion probability (Bayesian / Dempster-Shafer) and
  security risk scores are strictly independent of lifecycle classification.
- Absence from an incomplete or unavailable inventory is never treated as proof of Shadow status.
- Zero route fabrication: DNS and CT host evidence cannot independently establish active routes.
- Fully explainable decisions with machine-readable reason codes and complete provenance.
"""

import datetime
import time
from typing import Dict, List, Optional, Any, Set, Tuple
from urllib.parse import urlparse

from django.utils import timezone
from django.db import transaction

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    RiskAssessment,
    ApiInventory,
    InventoryEndpoint,
    ScanLog,
    ScanSourceRun,
)
from scanner.connectors.exceptions import AuthorizationError
from scanner.correlation import (
    CrossSourceEvidenceCorrelator,
    EvidenceCorrelationResult,
    InventoryCorrelationMatcher,
    RelationshipType,
    MatchMethod,
    normalize_correlation_hostname,
    extract_pure_hostname,
)
from scanner.correlation.inventory_matcher import match_host_scope
from scanner.modules.endpoint_classifier import normalize_api_route

from .types import (
    LifecycleCategory,
    ReasonCode,
    ActivityDetermination,
    ReconciledLifecycleResult,
    ReconciliationSummary,
)
from .activity_evaluator import ActivityEvaluator, DEFAULT_ACTIVITY_WINDOW_DAYS


class LifecycleReconciliationEngine:
    """
    Coordinates evidence-based lifecycle reconciliation for discovered endpoints.
    """

    def __init__(
        self,
        scan: ScanTarget,
        user=None,
        activity_window_days: int = DEFAULT_ACTIVITY_WINDOW_DAYS,
        reference_time: Optional[datetime.datetime] = None
    ):
        self.scan = scan
        self.user = user or getattr(scan, 'user', None)
        self.activity_evaluator = ActivityEvaluator(
            activity_window_days=activity_window_days,
            reference_time=reference_time
        )
        self.activity_window_days = activity_window_days
        self.scan_domain = normalize_correlation_hostname(getattr(scan, 'domain', ''))

    @classmethod
    def reconcile_scan(
        cls,
        scan_id: int,
        user=None,
        correlation_result: Optional[EvidenceCorrelationResult] = None,
        persist: bool = True,
        activity_window_days: int = DEFAULT_ACTIVITY_WINDOW_DAYS,
        reference_time: Optional[datetime.datetime] = None,
        run_correlation: bool = True,
    ) -> ReconciliationSummary:
        """
        Executes lifecycle reconciliation across all endpoints in a scan.
        """
        t_start = time.perf_counter()

        # 1. Authorize User
        try:
            if user:
                scan = ScanTarget.objects.get(id=scan_id, user=user)
            else:
                scan = ScanTarget.objects.get(id=scan_id)
        except ScanTarget.DoesNotExist:
            raise AuthorizationError(f"Unauthorized or non-existent scan target ID: {scan_id}")

        engine = cls(
            scan=scan,
            user=user,
            activity_window_days=activity_window_days,
            reference_time=reference_time
        )

        # 2. Retrieve or compute Phase 2.3-A EvidenceCorrelationResult
        if not correlation_result and run_correlation:
            correlation_result = CrossSourceEvidenceCorrelator.correlate_scan(
                scan_id=scan.id,
                user=user,
                persist=persist,
                record_run=persist,
            )

        # 3. Retrieve Endpoints and Evidence
        endpoints = list(DiscoveredEndpoint.objects.filter(scan=scan).select_related('risk').order_by('id'))
        evidences = list(EndpointEvidence.objects.filter(scan=scan).select_related('endpoint').order_by('id'))

        # Group evidence by endpoint_id
        evidences_by_ep: Dict[int, List[EndpointEvidence]] = {}
        for ev in evidences:
            if ev.endpoint_id:
                if ev.endpoint_id not in evidences_by_ep:
                    evidences_by_ep[ev.endpoint_id] = []
                evidences_by_ep[ev.endpoint_id].append(ev)

        # 4. Load Approved API Inventories (Scoped)
        matcher = InventoryCorrelationMatcher.from_scan(scan=scan, user=user)
        inventories = matcher.inventories

        # 5. Reconcile Each Endpoint
        counts = {
            LifecycleCategory.REGISTERED_API.value: 0,
            LifecycleCategory.SHADOW_API.value: 0,
            LifecycleCategory.ZOMBIE_API.value: 0,
            LifecycleCategory.UNVERIFIED_CANDIDATE.value: 0,
        }
        reconciled_results: List[ReconciledLifecycleResult] = []
        assessments_to_update: List[RiskAssessment] = []
        assessments_to_create: List[RiskAssessment] = []

        for ep in endpoints:
            ep_evs = evidences_by_ep.get(ep.id, [])
            res = engine.reconcile_endpoint(
                endpoint=ep,
                evidence_records=ep_evs,
                correlation_result=correlation_result,
                matcher=matcher
            )
            reconciled_results.append(res)
            counts[res.lifecycle_category] = counts.get(res.lifecycle_category, 0) + 1

            if persist:
                ra = getattr(ep, 'risk', None)
                if ra:
                    ra.lifecycle_category = res.lifecycle_category
                    ra.lifecycle_explanation = res.explanation
                    ra.inventory_version = res.inventory_version
                    assessments_to_update.append(ra)
                else:
                    assessments_to_create.append(RiskAssessment(
                        scan=scan,
                        endpoint=ep,
                        risk_score=0.0,
                        risk_level='LOW',
                        lifecycle_category=res.lifecycle_category,
                        lifecycle_explanation=res.explanation,
                        inventory_version=res.inventory_version,
                    ))

        # 6. Atomic Persistence (RiskAssessment updates only; math engines untouched)
        if persist:
            with transaction.atomic():
                if assessments_to_update:
                    RiskAssessment.objects.bulk_update(
                        assessments_to_update,
                        ['lifecycle_category', 'lifecycle_explanation', 'inventory_version'],
                        batch_size=500
                    )
                if assessments_to_create:
                    RiskAssessment.objects.bulk_create(
                        assessments_to_create,
                        batch_size=500
                    )

                # Telemetry update
                run_obj, _ = ScanSourceRun.objects.get_or_create(
                    scan=scan,
                    source_name='lifecycle_reconciler',
                    defaults={
                        'status': 'SUCCESS_WITH_RESULTS' if len(endpoints) > 0 else 'SUCCESS_NO_RESULTS',
                        'items_found': len(endpoints),
                    }
                )
                run_obj.items_found = len(endpoints)
                run_obj.status = 'SUCCESS_WITH_RESULTS' if len(endpoints) > 0 else 'SUCCESS_NO_RESULTS'
                run_obj.save(update_fields=['items_found', 'status'])

        t_elapsed = (time.perf_counter() - t_start) * 1000.0

        return ReconciliationSummary(
            scan_id=scan.id,
            total_endpoints=len(endpoints),
            counts=counts,
            reconciled_results=reconciled_results,
            processing_time_ms=round(t_elapsed, 2)
        )

    def reconcile_endpoint(
        self,
        endpoint: DiscoveredEndpoint,
        evidence_records: List[EndpointEvidence],
        correlation_result: Optional[EvidenceCorrelationResult],
        matcher: InventoryCorrelationMatcher
    ) -> ReconciledLifecycleResult:
        """
        Reconciles lifecycle status for a single endpoint using the approved decision hierarchy.
        """
        decision_time = timezone.now().isoformat()
        reason_codes: List[str] = []
        conflicting_evidence: List[str] = []
        missing_info: List[str] = []

        ep_host = normalize_correlation_hostname(endpoint.hostname or self.scan_domain)
        ep_path = endpoint.path or '/'
        ep_method = (endpoint.http_method or 'UNKNOWN').upper()
        ep_url = endpoint.url or f"https://{ep_host}{ep_path}"

        # ── 1. Current Activity Evaluation ─────────────────────────────────
        act_res = self.activity_evaluator.evaluate(
            endpoint=endpoint,
            evidence_records=evidence_records,
            correlation_result=correlation_result
        )
        reason_codes.extend(act_res.reason_codes)

        # ── 2. Scope & Inventory Baseline Evaluation ───────────────────────
        inventories = matcher.inventories
        has_populated_baseline = bool(inventories) and any(matcher.endpoints_by_inv.values())
        has_baseline = has_populated_baseline

        if not inventories:
            reason_codes.append(ReasonCode.INVENTORY_UNAVAILABLE.value)
            missing_info.append("No approved API inventory specifications imported for baseline comparison.")
        elif not has_populated_baseline:
            reason_codes.append(ReasonCode.INVENTORY_COVERAGE_INCOMPLETE.value)
            reason_codes.append(ReasonCode.INVENTORY_UNAVAILABLE.value)
            missing_info.append("Imported API inventory specification contains 0 routes and cannot establish an approved baseline.")

        # Check host scope across inventories using shared match_host_scope
        in_scope_active = [
            inv for inv in matcher.active_inventories
            if match_host_scope(ep_host, inv.target_domain)
        ]
        in_scope_historical = [
            inv for inv in matcher.historical_inventories
            if match_host_scope(ep_host, inv.target_domain)
        ]
        is_in_scope = bool(in_scope_active or in_scope_historical) if has_baseline else False

        if has_baseline and not is_in_scope:
            reason_codes.append(ReasonCode.HOST_OUT_OF_SCOPE.value)
            declared_scopes = [inv.target_domain for inv in inventories if inv.target_domain]
            scope_str = f"Hostname '{ep_host}' is outside declared inventory domain scope ({', '.join(declared_scopes) or 'none'})."
        elif has_baseline:
            reason_codes.append(ReasonCode.HOST_IN_SCOPE.value)
            scope_str = f"Hostname '{ep_host}' is covered by active inventory scope."
        else:
            scope_str = "Inventory baseline unavailable; host scope indeterminate."

        # ── 3. Route Matching Against Inventories ──────────────────────────
        match_res = matcher.match_endpoint(
            endpoint_url=ep_url,
            endpoint_path=ep_path,
            endpoint_method=ep_method,
            endpoint_host=ep_host
        )

        # Check if matched in active vs historical specifications
        has_active_exact_match = (match_res.status == RelationshipType.INVENTORY_EXACT_MATCH.value and not match_res.is_deprecated)
        has_historical_match = (
            match_res.status == RelationshipType.INVENTORY_HISTORICAL_MATCH.value or match_res.is_deprecated
        )
        if not has_historical_match:
            norm_p = normalize_api_route(ep_path)
            for h_inv in in_scope_historical:
                key = (h_inv.id, ep_method, norm_p)
                if key in matcher.endpoint_index or (h_inv.id, 'UNKNOWN', norm_p) in matcher.endpoint_index:
                    has_historical_match = True
                    break

        # Multiple Inventories Check:
        # Absence from one inventory is not sufficient to judge an endpoint as absent!
        # If multiple active inventories cover this host, verify all were checked.
        if len(in_scope_active) > 1:
            reason_codes.append(ReasonCode.ALL_APPLICABLE_INVENTORIES_CHECKED.value)

        # ── 4. Approved Precedence Hierarchy Decision ──────────────────────

        # CASE 1: Conflict between Historical Deprecation AND Current Approved Inventory Match
        # (Endpoint was deprecated in older catalog, but re-introduced or approved in current active spec)
        if has_active_exact_match and has_historical_match:
            reason_codes.append(ReasonCode.EXACT_INVENTORY_MATCH.value)
            reason_codes.append(ReasonCode.DEPRECATION_AND_CURRENT_INVENTORY_CONFLICT.value)
            conflicting_evidence.append("Endpoint matches historical deprecation catalog, but also matches currently approved active specification.")

            explanation = (
                f"Classified as REGISTERED_API because the endpoint matches currently approved inventory "
                f"'{match_res.inventory_name}' (v{match_res.inventory_version}) for host '{ep_host}', "
                f"normalized path '{normalize_api_route(ep_path)}', and method {ep_method}. "
                f"Active approved specification takes precedence over historical deprecation."
            )
            return self._build_result(
                endpoint, ep_url, ep_path, ep_method, ep_host,
                LifecycleCategory.REGISTERED_API.value,
                decision_time, act_res, is_in_scope, scope_str,
                match_res, reason_codes, explanation,
                supporting_eids=act_res.evidence_ids,
                conflicting_evidence=conflicting_evidence, missing_info=missing_info
            )

        # CASE 2: Exact Match in Active Approved Inventory (REGISTERED_API)
        if has_active_exact_match:
            reason_codes.append(ReasonCode.EXACT_INVENTORY_MATCH.value)
            reason_codes.append(ReasonCode.ALL_APPLICABLE_INVENTORIES_CHECKED.value)
            explanation = (
                f"Classified as REGISTERED_API because the endpoint has an exact match in approved inventory "
                f"'{match_res.inventory_name}' (v{match_res.inventory_version}) for host '{ep_host}', "
                f"normalized path '{normalize_api_route(ep_path)}', and method {ep_method}."
            )
            return self._build_result(
                endpoint, ep_url, ep_path, ep_method, ep_host,
                LifecycleCategory.REGISTERED_API.value,
                decision_time, act_res, is_in_scope, scope_str,
                match_res, reason_codes, explanation,
                supporting_eids=act_res.evidence_ids,
                conflicting_evidence=conflicting_evidence, missing_info=missing_info
            )

        # CASE 3: Historical Deprecation + Current Active Activity (ZOMBIE_API)
        if has_historical_match and act_res.is_currently_active:
            reason_codes.append(ReasonCode.HISTORICAL_DEPRECATION_FOUND.value)
            reason_codes.append(ReasonCode.CURRENT_ACTIVITY_CONFIRMED.value)
            reason_codes.append(ReasonCode.ACTIVE_HTTP_EVIDENCE.value)
            explanation = (
                f"Classified as ZOMBIE_API because the endpoint was documented as retired/deprecated in "
                f"inventory '{match_res.inventory_name}' (v{match_res.inventory_version}) and remains "
                f"verified as active on production infrastructure ({act_res.explanation})."
            )
            return self._build_result(
                endpoint, ep_url, ep_path, ep_method, ep_host,
                LifecycleCategory.ZOMBIE_API.value,
                decision_time, act_res, is_in_scope, scope_str,
                match_res, reason_codes, explanation,
                supporting_eids=act_res.evidence_ids,
                conflicting_evidence=conflicting_evidence, missing_info=missing_info
            )

        # Historical deprecation WITHOUT current activity -> UNVERIFIED_CANDIDATE
        if has_historical_match and not act_res.is_currently_active:
            reason_codes.append(ReasonCode.HISTORICAL_DEPRECATION_FOUND.value)
            reason_codes.append(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value)
            explanation = (
                f"Retained as UNVERIFIED_CANDIDATE because endpoint was marked deprecated in inventory "
                f"'{match_res.inventory_name}' (v{match_res.inventory_version}), but lacks confirmed current "
                f"HTTP activity on live infrastructure ({act_res.explanation}). Cannot classify as Zombie."
            )
            return self._build_result(
                endpoint, ep_url, ep_path, ep_method, ep_host,
                LifecycleCategory.UNVERIFIED_CANDIDATE.value,
                decision_time, act_res, is_in_scope, scope_str,
                match_res, reason_codes, explanation,
                supporting_eids=act_res.evidence_ids,
                conflicting_evidence=conflicting_evidence, missing_info=missing_info
            )

        # CASE 4: Active + In-Scope + Absent from ALL Applicable Inventories (SHADOW_API)
        # All conditions must be strictly met!
        if (
            act_res.is_currently_active
            and is_in_scope
            and has_baseline
            and not has_active_exact_match
            and not has_historical_match
        ):
            reason_codes.append(ReasonCode.ACTIVE_HTTP_EVIDENCE.value)
            reason_codes.append(ReasonCode.CURRENT_ACTIVITY_CONFIRMED.value)
            reason_codes.append(ReasonCode.HOST_IN_SCOPE.value)
            reason_codes.append(ReasonCode.ALL_APPLICABLE_INVENTORIES_CHECKED.value)
            reason_codes.append(ReasonCode.NO_APPROVED_INVENTORY_MATCH.value)

            inv_name = match_res.inventory_name or 'approved specifications'
            inv_ver = match_res.inventory_version or '1.0'
            explanation = (
                f"Classified as SHADOW_API because the endpoint was verified active within the activity window "
                f"({act_res.explanation}), belongs to in-scope host '{ep_host}', and is absent from all applicable "
                f"approved current and historical API inventories (checked: '{inv_name}' v{inv_ver})."
            )
            return self._build_result(
                endpoint, ep_url, ep_path, ep_method, ep_host,
                LifecycleCategory.SHADOW_API.value,
                decision_time, act_res, is_in_scope, scope_str,
                match_res, reason_codes, explanation,
                supporting_eids=act_res.evidence_ids,
                conflicting_evidence=conflicting_evidence, missing_info=missing_info
            )

        # CASE 5: Fallback to UNVERIFIED_CANDIDATE
        # Handles: Missing inventory, out-of-scope host, incomplete inventory, non-active sighting
        cat = LifecycleCategory.UNVERIFIED_CANDIDATE.value

        if not has_baseline:
            reason_codes.append(ReasonCode.INVENTORY_UNAVAILABLE.value)
            reason_codes.append(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value)
            explanation = (
                "Retained as UNVERIFIED_CANDIDATE because no approved API inventory specification has been "
                "imported for baseline comparison. Cannot establish authorization status."
            )
        elif not is_in_scope:
            reason_codes.append(ReasonCode.HOST_OUT_OF_SCOPE.value)
            explanation = (
                f"Retained as UNVERIFIED_CANDIDATE because hostname '{ep_host}' is outside the declared scope of "
                f"available approved API inventories ({scope_str}). Out-of-scope hosts cannot be judged as Shadow."
            )
        elif not act_res.is_currently_active:
            reason_codes.append(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value)
            explanation = (
                f"Retained as UNVERIFIED_CANDIDATE because the endpoint lacks confirmed current active HTTP traffic "
                f"({act_res.explanation}). Historical observations, DNS records, or CT certificates alone do not establish active API status."
            )
        else:
            reason_codes.append(ReasonCode.INVENTORY_COVERAGE_INCOMPLETE.value)
            explanation = (
                f"Retained as UNVERIFIED_CANDIDATE because available evidence is incomplete or ambiguous "
                f"for establishing definitive lifecycle status."
            )

        return self._build_result(
            endpoint, ep_url, ep_path, ep_method, ep_host,
            cat, decision_time, act_res, is_in_scope, scope_str,
            match_res, reason_codes, explanation,
            supporting_eids=act_res.evidence_ids,
            conflicting_evidence=conflicting_evidence, missing_info=missing_info
        )

    def _build_result(
        self,
        endpoint: DiscoveredEndpoint,
        ep_url: str,
        ep_path: str,
        ep_method: str,
        ep_host: str,
        category: str,
        decision_time: str,
        act_res: ActivityDetermination,
        is_in_scope: bool,
        scope_str: str,
        match_res: Any,
        reason_codes: List[str],
        explanation: str,
        supporting_eids: List[int],
        conflicting_evidence: List[str],
        missing_info: List[str]
    ) -> ReconciledLifecycleResult:
        """Helper to assemble a typed ReconciledLifecycleResult record."""
        ra = getattr(endpoint, 'risk', None)
        bayesian_prob = ra.bayesian_prob if ra else None
        ds_belief = ra.ds_belief_prob if ra else None
        sec_severity = ra.risk_level if ra else None

        # Clean duplicates in reason codes while preserving order
        dedup_codes = list(dict.fromkeys(reason_codes))

        matched_details = {
            'inventory_id': match_res.matched_inventory_id,
            'inventory_name': match_res.inventory_name,
            'inventory_version': match_res.inventory_version,
            'spec_type': match_res.spec_type,
            'matched_route': match_res.matched_route_path,
            'matched_method': match_res.matched_http_method,
        }

        dep_details = None
        if match_res.is_deprecated:
            dep_details = {
                'deprecated_since': match_res.deprecated_since,
                'inventory_name': match_res.inventory_name,
                'inventory_version': match_res.inventory_version,
            }

        return ReconciledLifecycleResult(
            endpoint_id=endpoint.id,
            endpoint_url=ep_url,
            endpoint_path=ep_path,
            endpoint_method=ep_method,
            endpoint_host=ep_host,
            lifecycle_category=category,
            decision_timestamp=decision_time,
            is_currently_active=act_res.is_currently_active,
            activity_determination=act_res.explanation,
            is_in_scope=is_in_scope,
            scope_determination=scope_str,
            inventory_coverage_status=match_res.status,
            inventory_version=match_res.inventory_version or '',
            matched_inventory_details=matched_details,
            deprecation_evidence_details=dep_details,
            supporting_evidence_ids=supporting_eids,
            supporting_correlation_ids=[],
            evidence_provenance=[{'source': endpoint.source, 'url': endpoint.url}],
            observation_timestamps={
                'first_active_at': act_res.first_active_at,
                'last_active_at': act_res.last_active_at,
            },
            conflicting_evidence=conflicting_evidence,
            missing_information=missing_info,
            reason_codes=dedup_codes,
            explanation=explanation,
            bayesian_prob=bayesian_prob,
            ds_belief_prob=ds_belief,
            security_severity=sec_severity
        )
