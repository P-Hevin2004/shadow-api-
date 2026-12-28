"""
ShadowHunter — Current Activity Evaluation Engine (Phase 2.3-B)
==============================================================
Evaluates evidence of current active HTTP/API endpoint activity within a configurable
temporal window. Enforces strict methodological boundaries:
- Only application-level HTTP traffic (HAR, plaintext PCAP, server logs) establishes current activity.
- DNS and CT records are host-level and NEVER establish active API route behavior.
- Encrypted TLS SNI metadata alone does not establish active API routes.
- Incomplete TCP streams do not establish active API behavior.
- Missing timestamps are never replaced with current time and cannot be assumed current.
- Expired certificates do not prove inactivity; valid certificates do not prove activity.
"""

import datetime
from typing import List, Optional, Tuple, Dict, Any, Set
from urllib.parse import urlparse
from django.utils import timezone

from scanner.models import DiscoveredEndpoint, EndpointEvidence
from scanner.correlation import (
    EvidenceCorrelationResult,
    RelationshipType,
    MatchMethod,
    normalize_correlation_hostname,
    normalize_utc_datetime,
)
from scanner.modules.endpoint_classifier import normalize_api_route
from .types import ActivityDetermination, ReasonCode


DEFAULT_ACTIVITY_WINDOW_DAYS = 90

ACTIVE_VERIF_STATUSES = (
    'CONFIRMED_ACTIVE',
    'LIKELY_ACTIVE',
    'ACTIVE_CONFIRMED',
    'ACTIVE_2XX',
    'ACTIVE_4XX',
    'SAFE_VERIFIED',
)


def _relationship_matches_endpoint(
    endpoint: DiscoveredEndpoint,
    rel: Any,
    ep_host: str,
    ep_norm_path: str,
    ep_method: str,
) -> bool:
    """Strictly match a canonical traffic correlation relationship to an endpoint."""
    attrs = getattr(rel, 'matching_attributes', None) or {}
    rel_host = normalize_correlation_hostname(attrs.get('hostname') or attrs.get('canonical_host') or '')
    rel_path = attrs.get('path') or attrs.get('normalized_route')
    rel_method = (attrs.get('method') or attrs.get('http_method') or '').upper()

    if not rel_host or not rel_path:
        primary = str(getattr(rel, 'primary_identity', '') or '').strip()
        if '://' in primary:
            if ' ' in primary:
                maybe_m, url_part = primary.split(' ', 1)
                if not rel_method:
                    rel_method = maybe_m.strip().upper()
            else:
                url_part = primary
            try:
                parsed = urlparse(url_part)
                if not rel_host:
                    rel_host = normalize_correlation_hostname(parsed.netloc)
                if not rel_path:
                    rel_path = parsed.path or '/'
            except Exception:
                pass

    if not rel_path or not rel_host:
        return False
    if ep_host and rel_host != ep_host:
        return False
    if normalize_api_route(rel_path) != ep_norm_path:
        return False
    if ep_method != 'UNKNOWN' and rel_method not in ('', 'UNKNOWN') and ep_method != rel_method:
        return False
    return True


class ActivityEvaluator:
    """Evaluates whether an endpoint possesses verifiable current HTTP activity."""

    def __init__(
        self,
        activity_window_days: int = DEFAULT_ACTIVITY_WINDOW_DAYS,
        reference_time: Optional[datetime.datetime] = None
    ):
        self.activity_window_days = activity_window_days
        self.reference_time = (
            normalize_utc_datetime(reference_time)
            or normalize_utc_datetime(timezone.now())
        )
        self.window_start = self.reference_time - datetime.timedelta(days=activity_window_days)

    def evaluate(
        self,
        endpoint: DiscoveredEndpoint,
        evidence_records: List[EndpointEvidence],
        correlation_result: Optional[EvidenceCorrelationResult] = None
    ) -> ActivityDetermination:
        """
        Determines if the endpoint has valid, verifiable current HTTP/API activity.
        """
        reason_codes: List[str] = []
        supporting_evidence_ids: List[int] = []
        observed_timestamps: List[datetime.datetime] = []

        has_current_http = False
        has_historical_http = False
        has_stale_probe = False
        has_dns_only = False
        has_ct_only = False
        has_sni_only = False
        has_incomplete_stream = False
        has_missing_timestamp = False
        has_expired_cert = False
        has_valid_cert_no_http = False

        raw_verif_status = getattr(endpoint, 'verification_status', 'UNVERIFIED')
        verif_status = raw_verif_status if isinstance(raw_verif_status, str) else 'UNVERIFIED'
        is_explicitly_inactive = (verif_status == 'INACTIVE')
        ep_last_seen = normalize_utc_datetime(getattr(endpoint, 'last_seen', None))
        ep_first_seen = normalize_utc_datetime(getattr(endpoint, 'first_seen', None))
        last_s = ep_last_seen or ep_first_seen
        resp_code = getattr(endpoint, 'response_code', None)
        has_probe_code = isinstance(resp_code, int) and not isinstance(resp_code, bool)
        has_explicit_ep_probe = (
            verif_status in ACTIVE_VERIF_STATUSES
            or (getattr(endpoint, 'is_active', None) is True and has_probe_code)
        )

        # 1. Inspect direct endpoint timestamps and explicit active verification
        if getattr(endpoint, 'is_active', None) is True or verif_status in ACTIVE_VERIF_STATUSES:
            if last_s is not None:
                observed_timestamps.append(last_s)
                if last_s >= self.window_start:
                    has_current_http = True
                else:
                    # Stale endpoint timestamp (> 90 days) does not prove current activity
                    has_historical_http = True

        # 2. Inspect Ingested Evidence Records
        for ev in evidence_records:
            meta = getattr(ev, 'raw_metadata', None) or {}
            st = getattr(ev, 'source_type', '')
            ev_type = getattr(ev, 'evidence_type', '')
            ev_verif = getattr(ev, 'verification_status', 'UNCHECKED')
            obs_t = normalize_utc_datetime(getattr(ev, 'observed_at', None))

            # Check timestamp validity
            if obs_t is None:
                has_missing_timestamp = True
                reason_codes.append(ReasonCode.MISSING_OBSERVATION_TIMESTAMP.value)

            # A. DNS Evidence (Host-level only)
            if st == 'dns':
                has_dns_only = True
                continue

            # B. CT Evidence (Host-level only)
            if st in ('ct', 'ct_logs'):
                has_ct_only = True
                not_after = meta.get('not_after')
                if not_after:
                    try:
                        dt_after = normalize_utc_datetime(
                            datetime.datetime.fromisoformat(str(not_after).replace('Z', '+00:00'))
                        )
                        if dt_after and dt_after < self.reference_time:
                            has_expired_cert = True
                    except Exception:
                        pass
                continue

            # C. PCAP Encrypted TLS SNI (Host-level only)
            if st == 'pcap' and meta.get('is_tls') and (not getattr(ev, 'evidence_value', None) or ev.evidence_value == '/'):
                has_sni_only = True
                continue

            # D. PCAP Incomplete Stream
            if st == 'pcap' and (meta.get('incomplete') or meta.get('is_incomplete')):
                has_incomplete_stream = True
                continue

            # E. Active Probe Verification (takes precedence over discovery source label like 'wayback')
            if ev_type == 'probe_verification' or st in ('traffic_probe', 'active_probe'):
                if ev_verif in ACTIVE_VERIF_STATUSES:
                    if obs_t is not None:
                        observed_timestamps.append(obs_t)
                        if obs_t >= self.window_start:
                            has_current_http = True
                            if getattr(ev, 'id', None) is not None:
                                supporting_evidence_ids.append(ev.id)
                        else:
                            has_historical_http = True
                            has_stale_probe = True
                continue

            # F. Static JavaScript / HTML References (never prove live HTTP endpoint activity)
            if st in ('javascript', 'html'):
                if obs_t is not None:
                    observed_timestamps.append(obs_t)
                continue

            # G. Wayback / Historical Archives
            if st == 'wayback':
                has_historical_http = True
                if obs_t is not None:
                    observed_timestamps.append(obs_t)
                continue

            # H. Application-Level HTTP Traffic (HAR, Reconstructed PCAP HTTP, Server Logs)
            is_http_traffic = False
            if st == 'har':
                is_http_traffic = True
            elif st == 'pcap' and not meta.get('is_tls'):
                # Plaintext reconstructed HTTP
                is_http_traffic = True
            elif st == 'server_log' and getattr(ev, 'query_status', None) == 'SUCCESS_WITH_RESULTS':
                is_http_traffic = True
            elif ev_type == 'traffic_activity' and ev_verif in ACTIVE_VERIF_STATUSES:
                is_http_traffic = True

            if is_http_traffic:
                if obs_t is not None:
                    observed_timestamps.append(obs_t)
                    if obs_t >= self.window_start:
                        has_current_http = True
                        if getattr(ev, 'id', None) is not None:
                            supporting_evidence_ids.append(ev.id)
                    else:
                        has_historical_http = True
                else:
                    # Missing timestamp on HTTP evidence: cannot assume current
                    has_historical_http = True

        # Active probe confirmation without an endpoint timestamp applies only when no stale-only timestamp contradicts it
        if not has_current_http and last_s is None and has_explicit_ep_probe and not has_stale_probe and not has_historical_http:
            has_current_http = True

        # 3. Check Correlated Traffic Relationships from Phase 2.3-A
        if correlation_result:
            if any('EXPIRED_CERTIFICATE' in c for c in correlation_result.conflicts):
                has_expired_cert = True

            # If host has CT coverage in correlation result
            ep_h = normalize_correlation_hostname(
                getattr(endpoint, 'hostname', '')
                or getattr(getattr(endpoint, 'scan', None), 'domain', '')
            )
            ep_norm_path = normalize_api_route(getattr(endpoint, 'path', '') or '/')
            ep_method = (getattr(endpoint, 'http_method', 'UNKNOWN') or 'UNKNOWN').upper()

            if ep_h and any(
                r.relationship_type == RelationshipType.CERTIFICATE_COVERS_HOST.value
                and (
                    normalize_correlation_hostname(r.target_identity) == ep_h
                    or normalize_correlation_hostname(r.primary_identity) == ep_h
                )
                for r in correlation_result.relationships
            ):
                if not has_current_http and not has_historical_http:
                    has_ct_only = True

            for rel in correlation_result.relationships:
                # Incomplete PCAP streams cannot establish active HTTP traffic
                if has_incomplete_stream and rel.source_types == ['pcap']:
                    continue

                # Correlation alone without backing evidence records must not prove current activity
                if not getattr(rel, 'evidence_ids', None):
                    continue

                # Match canonical route or traffic observation strictly by normalized (host, path, method)
                if _relationship_matches_endpoint(endpoint, rel, ep_h, ep_norm_path, ep_method):
                    if rel.relationship_type in (RelationshipType.OBSERVED_IN_TRAFFIC.value, RelationshipType.OBSERVED_IN_HAR.value):
                        if rel.matching_method in (MatchMethod.PCAP_RECONSTRUCTED_HTTP.value, MatchMethod.HAR_APPLICATION_LOG.value):
                            if rel.last_observed_at:
                                try:
                                    dt = normalize_utc_datetime(
                                        datetime.datetime.fromisoformat(rel.last_observed_at.replace('Z', '+00:00'))
                                    )
                                    if dt is not None:
                                        observed_timestamps.append(dt)
                                        if dt >= self.window_start:
                                            has_current_http = True
                                            supporting_evidence_ids.extend(rel.evidence_ids)
                                        else:
                                            has_historical_http = True
                                except Exception:
                                    pass
                            else:
                                has_historical_http = True
                                has_missing_timestamp = True
                                reason_codes.append(ReasonCode.MISSING_OBSERVATION_TIMESTAMP.value)

        # 4. Synthesize Final Activity Determination
        first_act_str = min((t.isoformat() for t in observed_timestamps), default=None)
        last_act_str = max((t.isoformat() for t in observed_timestamps), default=None)

        if is_explicitly_inactive:
            reason_codes.append(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value)
            return ActivityDetermination(
                is_currently_active=False,
                activity_type='CONFIRMED_INACTIVE',
                first_active_at=first_act_str,
                last_active_at=last_act_str,
                evidence_ids=supporting_evidence_ids,
                explanation=f"Endpoint was verified as INACTIVE (HTTP response code {endpoint.response_code or '404/410'}).",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        if has_incomplete_stream and not any(ev.source_type in ('har', 'server_log') for ev in evidence_records):
            has_current_http = False

        if has_current_http:
            reason_codes.append(ReasonCode.ACTIVE_HTTP_EVIDENCE.value)
            reason_codes.append(ReasonCode.CURRENT_ACTIVITY_CONFIRMED.value)
            if has_expired_cert:
                reason_codes.append(ReasonCode.EXPIRED_CERTIFICATE_ANNOTATION.value)

            return ActivityDetermination(
                is_currently_active=True,
                activity_type='CONFIRMED_CURRENT_HTTP',
                first_active_at=first_act_str,
                last_active_at=last_act_str,
                evidence_ids=supporting_evidence_ids,
                explanation=f"Current active HTTP traffic confirmed within {self.activity_window_days}-day window (last seen: {last_act_str or 'recent'}).",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        # Non-Active Scenarios
        reason_codes.append(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value)

        if has_historical_http:
            reason_codes.append(ReasonCode.HISTORICAL_ACTIVITY_ONLY.value)
            return ActivityDetermination(
                is_currently_active=False,
                activity_type='HISTORICAL_HTTP_ONLY',
                first_active_at=first_act_str,
                last_active_at=last_act_str,
                evidence_ids=supporting_evidence_ids,
                explanation=f"Historical HTTP observation only (last seen {last_act_str or 'past'}), outside active {self.activity_window_days}-day window.",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        if has_incomplete_stream:
            reason_codes.append(ReasonCode.INCOMPLETE_PCAP_STREAM.value)
            return ActivityDetermination(
                is_currently_active=False,
                activity_type='INCOMPLETE_STREAM',
                explanation="Incomplete PCAP stream observation; insufficient data to verify active HTTP endpoint.",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        if has_sni_only:
            reason_codes.append(ReasonCode.ENCRYPTED_SNI_METADATA_ONLY.value)
            return ActivityDetermination(
                is_currently_active=False,
                activity_type='ENCRYPTED_SNI_ONLY',
                explanation="TLS ClientHello SNI metadata observed without decrypted HTTP traffic. Encrypted traffic alone cannot establish active API endpoint.",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        if has_ct_only:
            reason_codes.append(ReasonCode.CT_HOST_OBSERVATION_ONLY.value)
            if not has_expired_cert:
                reason_codes.append(ReasonCode.VALID_CERTIFICATE_NO_HTTP.value)
            return ActivityDetermination(
                is_currently_active=False,
                activity_type='CT_HOST_ONLY',
                explanation="Certificate Transparency log observation only. Certificate existence does not establish active HTTP service.",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        if has_dns_only:
            reason_codes.append(ReasonCode.DNS_HOST_OBSERVATION_ONLY.value)
            return ActivityDetermination(
                is_currently_active=False,
                activity_type='DNS_HOST_ONLY',
                explanation="Passive DNS resolution record only. DNS resolution does not establish active HTTP API route.",
                reason_codes=list(dict.fromkeys(reason_codes))
            )

        return ActivityDetermination(
            is_currently_active=False,
            activity_type='UNVERIFIED',
            explanation="No verified current HTTP activity recorded for this endpoint.",
            reason_codes=list(dict.fromkeys(reason_codes))
        )
