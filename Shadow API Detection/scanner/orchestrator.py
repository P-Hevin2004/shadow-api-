"""
ShadowHunter - Scan Orchestrator
================================
This module coordinates the entire scanning process.
It calls each OSINT module in sequence, runs the correlation engine,
and finally executes the risk scorer.

Each phase checks whether the user has stopped the scan before proceeding.

Changes from original:
    - Removed fragile scan._correlation_data in-memory attribute passing
      (correlation data is now persisted to DB via JSONField)
    - Added overall scan timeout (10 minutes max)
    - Improved error recovery — each module failure is isolated
"""

import time
from django.utils import timezone
from .models import ScanTarget, DiscoveredEndpoint, RiskAssessment, ScanLog, ServerLogEntry
from .utils.network import is_local_target

# Overall scan timeout: 10 minutes
MAX_SCAN_DURATION = 600


def is_scan_stopped(scan_id):
    """Check whether the user has requested this scan to stop."""
    try:
        current_status = ScanTarget.objects.filter(id=scan_id).values_list('status', flat=True).first()
        return current_status == 'stopped'
    except Exception:
        return False


def _check_timeout(start_time, scan, scan_id):
    """
    Check if the overall scan has exceeded the time limit.
    Returns True if timed out.
    """
    elapsed = time.time() - start_time
    if elapsed >= MAX_SCAN_DURATION:
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='WARNING',
            message=f'Scan timeout reached ({MAX_SCAN_DURATION}s). '
                    f'Completing with partial results.'
        )
        return True
    return False


def _cleanup_stale_db_connections():
    """Close stale or unusable DB connections only outside open transaction.atomic() blocks."""
    from django.db import connections
    for conn in connections.all():
        if not conn.in_atomic_block:
            conn.close_if_unusable_or_obsolete()


def run_full_scan(scan_id):
    """
    Master function that coordinates the full scanning pipeline.

    Pipeline:
        1. Initialization               (Phase 1)
        2. Wayback Machine Scanner       (Phase 2)
        3. JavaScript Scraper            (Phase 3)
        4. CT Log Scanner                (Phase 4)
        5. Correlation Engine            (Phase 5)
        6. Risk Scorer                   (Phase 6)

    Each phase checks for a user-initiated stop before executing.
    The entire scan has a 10-minute overall timeout.
    """
    _cleanup_stale_db_connections()

    scan = ScanTarget.objects.get(id=scan_id)
    scan.status = 'scanning'
    scan.save()

    start_time = time.time()
    phase_status = {}

    try:
        # ── Phase 1: Initialization ──────────────────────────────────────
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message=f'Starting full scan for domain: {scan.domain}'
        )
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 1 — Initialization: Preparing scan environment, '
                    'validating target domain, and configuring scanner modules.'
        )

        # ── Phase 2: Wayback Machine Scanner ─────────────────────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        wayback_count = 0
        if is_local_target(scan.domain):
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='INFO',
                message='SKIPPED: local target'
            )
            phase_status['Wayback'] = 'SKIPPED'
        else:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='INFO',
                message='[Phase] 2 — Wayback Machine Scanner: Querying the Internet Archive\'s '
                        'CDX API to find historical API endpoints that may have been forgotten '
                        'or left undocumented. This searches through archived snapshots of the '
                        'target domain to uncover shadow APIs.'
            )

            try:
                from .modules.wayback_scanner import scan_wayback
                wayback_count = scan_wayback(scan) or 0
                phase_status['Wayback'] = 'SUCCESS' if wayback_count > 0 else 'EMPTY'
            except Exception as e:
                ScanLog.objects.create(
                    scan=scan,
                    module='orchestrator',
                    level='WARNING',
                    message=f'Wayback Scanner failed after 3 attempts: {str(e)[:200]}. Skipping — moving to next phase.'
                )
                phase_status['Wayback'] = f'FAILED: {str(e)[:100]}'

        # ── Phase 3: JavaScript Scraper ──────────────────────────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 3 — JavaScript Source Scraper: Crawling the target website, '
                    'downloading JavaScript files, and extracting hidden API endpoint '
                    'references using regex pattern analysis. This examines inline scripts '
                    'and external JS bundles for fetch(), axios, and XHR API calls.'
        )

        js_count = 0
        if is_local_target(scan.domain):
            ScanLog.objects.create(
                scan=scan, module='orchestrator', level='INFO',
                message='SKIPPED: local target'
            )
            phase_status['JS Scraper'] = 'SKIPPED'
        else:
            try:
                from .modules.js_scraper import scrape_javascript
                js_count = scrape_javascript(scan) or 0
                phase_status['JS Scraper'] = 'SUCCESS' if js_count > 0 else 'EMPTY'
            except Exception as e:
                ScanLog.objects.create(
                    scan=scan,
                    module='orchestrator',
                    level='ERROR',
                    message=f'JavaScript Scraper failed: {str(e)[:200]}. Continuing with other modules.'
                )
                phase_status['JS Scraper'] = f'FAILED: {str(e)[:100]}'

        # ── Phase 4: Certificate Transparency Scanner ────────────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ct_count = 0
        if is_local_target(scan.domain):
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='INFO',
                message='SKIPPED: local target'
            )
            phase_status['CT Log'] = 'SKIPPED'
        else:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='INFO',
                message='[Phase] 4 — CT Log Scanner: Querying Certificate Transparency logs '
                        'via crt.sh to discover API-related subdomains from public certificate '
                        'records. CT logs are a rich source for finding internal, staging, and '
                        'development API subdomains.'
            )

            try:
                from .modules.ct_scanner import scan_ct_logs
                ct_count = scan_ct_logs(scan) or 0
                phase_status['CT Log'] = 'SUCCESS' if ct_count > 0 else 'EMPTY'
            except Exception as e:
                ScanLog.objects.create(
                    scan=scan,
                    module='orchestrator',
                    level='WARNING',
                    message=f'CT Log Scanner failed after 3 attempts: {str(e)[:200]}. Skipping — moving to next phase.'
                )
                phase_status['CT Log'] = f'FAILED: {str(e)[:100]}'

        # Log module summary before correlation
        total_raw = wayback_count + js_count + ct_count
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message=f'All scanners complete. Raw endpoint counts — '
                    f'Wayback: {wayback_count}, JS: {js_count}, CT: {ct_count}, Total: {total_raw}'
        )

        # ── Phase 5: Correlation Engine ──────────────────────────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 5 — Correlation Engine: Cross-referencing findings from all '
                    'scanning modules to identify high-confidence Shadow APIs. Endpoints '
                    'found by multiple independent sources receive higher confidence scores. '
                    'Active endpoint verification via HEAD requests is also performed.'
        )

        try:
            from .modules.correlation_engine import correlate_findings
            correlate_findings(scan)
            raw_count = DiscoveredEndpoint.objects.filter(scan=scan).count()
            phase_status['Correlation'] = 'SUCCESS' if raw_count > 0 else 'EMPTY'
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='ERROR',
                message=f'Correlation Engine failed: {str(e)[:200]}. Continuing with risk scoring.'
            )
            phase_status['Correlation'] = f'FAILED: {str(e)[:100]}'

        # Explicitly update total_apis_found from the DB
        scan.total_apis_found = DiscoveredEndpoint.objects.filter(scan=scan).count()
        scan.save(update_fields=['total_apis_found'])

        # ── Phase 6: Risk Scorer ─────────────────────────────────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        # Correlation data is now in the DB — no need to preserve in-memory attributes
        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 6 — Risk Scorer: Calculating context-aware risk scores using '
                    'the weighted formula: Risk = aE + bA + gH + dS + eD. Each endpoint is '
                    'evaluated for Exposure Evidence, Access Weakness, Historical Persistence, '
                    'Sensitivity, and Discoverability.'
        )

        scored_count = 0
        try:
            from .modules.risk_scorer import score_risks
            scored_count = score_risks(scan) or 0
            phase_status['Risk Scorer'] = 'SUCCESS' if scored_count > 0 else 'EMPTY'
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='ERROR',
                message=f'Risk Scorer failed: {str(e)[:200]}'
            )
            phase_status['Risk Scorer'] = f'FAILED: {str(e)[:100]}'

        # ── Phase 6b: Apply OWASP categories, Evidence Fusion, and Lifecycle Classification ───
        try:
            from django.conf import settings
            from scanner.models import RiskAssessment as RA, ScanSourceRun
            from scanner.connectors.pipeline import evaluate_scan_fusion_and_lifecycle
            from scanner.correlation import CrossSourceEvidenceCorrelator

            scan.refresh_from_db()
            use_fusion = getattr(settings, 'USE_FUSION_SCORING', True)
            has_log_data = ServerLogEntry.objects.filter(scan=scan).exists()
            source_runs = {sr.source_name: sr.status for sr in ScanSourceRun.objects.filter(scan=scan)}

            if not has_log_data:
                note = "Traffic evidence unavailable this scan — confidence reflects available OSINT + structural signal only."
                if not scan.notes:
                    scan.notes = note
                elif note not in scan.notes:
                    scan.notes += f"\n{note}"
                scan.save(update_fields=['notes'])

            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='INFO',
                message=f'Phase 6b Guard Variables: use_fusion={use_fusion}, has_log_data={has_log_data}, source_runs={source_runs}'
            )

            scan_user = getattr(scan, 'user', None)
            correlation_result = None
            try:
                correlation_result = CrossSourceEvidenceCorrelator.correlate_scan(
                    scan_id=scan.id,
                    user=scan_user,
                    persist=True,
                    task_id=(scan.correlation_data or {}).get('celery_task_id'),
                )
                scan.refresh_from_db()
            except Exception as corr_exc:
                ScanLog.objects.create(
                    scan=scan,
                    module='orchestrator',
                    level='WARNING',
                    message=f'Cross-source evidence correlation failed (non-fatal): {str(corr_exc)[:150]}'
                )

            t0 = time.time()
            evaluate_scan_fusion_and_lifecycle(
                scan=scan,
                user=scan_user,
                correlation_result=correlation_result,
                persist=True,
            )
            t1 = time.time()
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='INFO',
                message=f'Phase 6b loop took {t1 - t0:.2f}s'
            )

        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='ERROR',
                message=f'OWASP/confidence mapping partially failed: {str(e)[:200]}. Fusion skipped for remaining.'
            )

        # Sanity check for fallback contamination
        if use_fusion:
            unique_scores = set(RiskAssessment.objects.filter(scan=scan).exclude(confidence_score__isnull=True).values_list('confidence_score', flat=True))
            if len(unique_scores) > 0 and len(unique_scores) <= 5:
                ScanLog.objects.create(
                    scan=scan,
                    module='orchestrator',
                    level='WARNING',
                    message=f'Sanity check: suspiciously few distinct confidence scores ({len(unique_scores)}). Possible fallback contamination from failed fusion logic.'
                )

        # ── Phase 7: Structural Classifier (Random Forest) ───────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 7 — AI Structural Classifier: Using a Random Forest model '
                    'to classify endpoint path structures as Safe, Suspicious, or Dangerous '
                    'based on features like path entropy, depth, and sensitive keywords.'
        )

        try:
            from .ai.structural_classifier import classify_endpoints
            classified_count = classify_endpoints(scan) or 0
            phase_status['Structural AI'] = 'SUCCESS' if classified_count > 0 else 'EMPTY'
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='ERROR',
                message=f'Structural Classifier failed: {str(e)[:200]}. Continuing without structural predictions.'
            )
            phase_status['Structural AI'] = f'FAILED: {str(e)[:100]}'

        # ── Phase 8: Behavioral Anomaly Detector (Isolation Forest) ──────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 8 — AI Behavioral Anomaly Detector: Using an Isolation Forest '
                    'model to analyze server log traffic patterns and flag anomalous behavior '
                    'such as brute-force attacks and credential stuffing attempts.'
        )

        try:
            from .ai.behavioral_anomaly import detect_anomalies
            log_entries_count = ServerLogEntry.objects.filter(scan=scan).count()
            detect_anomalies(scan)
            phase_status['Behavioral AI'] = 'SUCCESS' if log_entries_count > 0 else 'EMPTY'
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='ERROR',
                message=f'Behavioral Anomaly Detector failed: {str(e)[:200]}. Continuing without anomaly detection.'
            )
            phase_status['Behavioral AI'] = f'FAILED: {str(e)[:100]}'

        # ── Phase 9: LLM Threat Reporter (Gemini) ────────────────────────
        if is_scan_stopped(scan_id) or _check_timeout(start_time, scan, scan_id):
            _finalize_scan(scan, scan_id, start_time)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='INFO',
            message='[Phase] 9 — AI Threat Reporter: Using Google Gemini LLM to generate '
                    'human-readable SOC Threat Reports for high-risk and anomalous endpoints. '
                    'Reports include attack scenarios and remediation recommendations.'
        )

        try:
            from .ai.llm_reporter import generate_threat_reports
            reports_count = generate_threat_reports(scan) or 0
            phase_status['LLM Reporter'] = 'SUCCESS' if reports_count > 0 else 'EMPTY'
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='orchestrator',
                level='WARNING',
                message=f'LLM Threat Reporter failed: {str(e)[:200]}. Continuing...'
            )
            phase_status['LLM Reporter'] = f'FAILED: {str(e)[:100]}'

        # ── Final: Mark scan as completed ────────────────────────────────
        if is_scan_stopped(scan_id):
            _log_stopped(scan)
            return

        scan.refresh_from_db()
        if scan.status == 'stopped':
            return

        # Compile phase summary
        summary_lines = []
        has_warnings = False
        
        # Cross-reference with module logs for unhandled errors
        # Refined semantics: EMPTY and SKIPPED are INFO and never affect status.
        # Informational findings (e.g. anomalous IPs) do not affect status.
        # Only FAILED phases or unhandled ERRORs set completed_with_warnings.
        module_map = {
            'Wayback': 'wayback_scanner', 'JS Scraper': 'js_scraper', 'CT Log': 'ct_scanner',
            'Correlation': 'correlation_engine', 'Risk Scorer': 'risk_scorer',
            'Structural AI': 'structural_classifier', 'Behavioral AI': 'behavioral_anomaly',
            'LLM Reporter': 'llm_reporter'
        }
        for phase, status in list(phase_status.items()):
            if status in ('SUCCESS', 'EMPTY') and phase in module_map:
                mod_errors = ScanLog.objects.filter(scan=scan, module=module_map[phase], level='ERROR')
                if mod_errors.exists():
                    msg = mod_errors.first().message
                    phase_status[phase] = f"FAILED: {msg[:50]}..."
            
            curr_status = phase_status[phase]
            summary_lines.append(f"{phase}: {curr_status}")
            if curr_status.startswith('FAILED'):
                has_warnings = True
        summary_text = " | ".join(summary_lines)

        scan.status = 'completed_with_warnings' if has_warnings else 'completed'
        scan.completed_at = timezone.now()
        scan.save(update_fields=['status', 'completed_at'])

        elapsed = time.time() - start_time
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='SUCCESS' if not has_warnings else 'WARNING',
            message=f'Scan completed {"with warnings " if has_warnings else ""}for {scan.domain} in {elapsed:.0f}s. '
                    f'Phase Summary: {summary_text}. '
                    f'Total unique APIs: {scan.total_apis_found}, '
                    f'Endpoints scored: {scored_count}'
        )

    except Exception as e:
        scan.refresh_from_db()
        # Don't overwrite a user-initiated stop
        if scan.status != 'stopped':
            scan.status = 'failed'
            scan.completed_at = timezone.now()
            scan.save(update_fields=['status', 'completed_at'])
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='ERROR',
            message=f'Scan failed with error: {str(e)}'
        )
    finally:
        _cleanup_stale_db_connections()


def _finalize_scan(scan, scan_id, start_time):
    """Finalize a scan that was stopped or timed out."""
    scan.refresh_from_db()
    if scan.status == 'stopped':
        _log_stopped(scan)
    elif _check_timeout(start_time, scan, scan_id):
        # Timed out — mark as completed with partial results
        scan.status = 'completed'
        scan.completed_at = timezone.now()
        scan.save(update_fields=['status', 'completed_at'])
        ScanLog.objects.create(
            scan=scan,
            module='orchestrator',
            level='WARNING',
            message='Scan completed with partial results due to timeout.'
        )


def _log_stopped(scan):
    """Record that the scan was stopped by the user."""
    ScanLog.objects.create(
        scan=scan,
        module='orchestrator',
        level='WARNING',
        message='Scan stopped by user request.'
    )
