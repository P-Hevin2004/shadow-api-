"""
ShadowHunter — LLM Threat Reporter (Layer 3: Google Gemini)
=============================================================
Generates human-readable SOC (Security Operations Center) Threat Reports
for endpoints flagged as anomalous or high/critical risk.

This module is an applied reporting/usability layer — it is not evaluated or benchmarked as part of this work's research contribution.

Only triggers for endpoints where:
    - is_anomaly = True, OR
    - risk_level in ('HIGH', 'CRITICAL')

The module packages endpoint metadata, correlation scores, and log data
into a structured JSON prompt, sends it to the Google Gemini API, and
stores the generated report in RiskAssessment.ai_threat_report.

If no API key is configured, the module gracefully skips with a log warning.
"""

import json
import logging
import re

from django.conf import settings

from scanner.models import (
    RiskAssessment, ServerLogEntry, ScanLog
)
from scanner.modules.correlation_engine import (
    map_owasp_category, OWASP_RULES, normalize_for_correlation,
)

logger = logging.getLogger(__name__)

# Pre-build a lookup from lowercased OWASP names to their canonical
# "APIx:20yy Name" strings so we can match the LLM's free-text output
# back to the codes the rest of the system expects.
_OWASP_NAME_TO_CANONICAL = {}
for _rule in OWASP_RULES:
    _canonical = f"{_rule['code']} {_rule['name']}"
    _OWASP_NAME_TO_CANONICAL[_rule['name'].lower()] = _canonical
    # Also key by code alone (e.g. "api8:2023")
    _OWASP_NAME_TO_CANONICAL[_rule['code'].lower()] = _canonical


def _extract_owasp_from_report(report_text):
    """
    Parse the LLM's markdown report and extract the OWASP category from
    section 3 ("OWASP Classification").

    The LLM is instructed to use the exact OWASP category name, so we
    look for known category strings inside that section.

    Returns:
        str or None: The canonical OWASP category string
                     (e.g. "API8:2023 Security Misconfiguration"),
                     or None if extraction fails.
    """
    if not report_text:
        return None

    # ── Locate section 3 (OWASP Classification) ──────────────────────
    # The LLM outputs markdown with ### headers.  We grab everything
    # between the OWASP Classification header and the next ### header
    # (or end of text).
    section_match = re.search(
        r'###?\s*(?:3\.?\s*)?\*{0,2}OWASP Classification\*{0,2}'
        r'(.*?)'
        r'(?=###|$)',
        report_text,
        re.DOTALL | re.IGNORECASE,
    )
    if not section_match:
        return None

    section_text = section_match.group(1)

    # ── Strategy 1: look for an explicit "APIx:20yy" code ────────────
    code_match = re.search(
        r'(API\d{1,2}:\d{4})\s+([A-Z][A-Za-z ()]+)',
        section_text,
    )
    if code_match:
        code = code_match.group(1)
        # Validate against known rules to avoid hallucinated codes
        canonical = _OWASP_NAME_TO_CANONICAL.get(code.lower())
        if canonical:
            return canonical
        # Code looks valid but isn't in our table — return as-is
        return f"{code} {code_match.group(2).strip()}"

    # ── Strategy 2: match a known category name as a substring ───────
    section_lower = section_text.lower()
    for name_lower, canonical in _OWASP_NAME_TO_CANONICAL.items():
        # Only match full category names, not bare codes
        if ':' in name_lower:
            continue
        if name_lower in section_lower:
            return canonical

    return None


def _get_api_key():
    """Get the Gemini API key from Django settings."""
    return getattr(settings, 'GEMINI_API_KEY', '') or ''


def _get_model_name():
    """Get the Gemini model name from Django settings."""
    return getattr(settings, 'GEMINI_MODEL_NAME', 'gemini-3.1-flash-lite')


def _build_prompt(endpoint, assessment, scan, log_summary=None):
    """
    Build a structured prompt for the Gemini LLM.

    Returns:
        str: The formatted prompt string.
    """
    from scanner.connectors.validators import redact_sensitive_query_params
    safe_url = redact_sensitive_query_params(endpoint.url or '')

    # Build context data
    context = {
        'endpoint': {
            'path': endpoint.path,
            'url': safe_url,
            'http_method': endpoint.http_method,
            'method_source': 'verified' if endpoint.response_code and endpoint.is_active else 'heuristic-guess',
            'source': endpoint.get_source_display(),
            'is_active': endpoint.is_active,
            'response_code': endpoint.response_code,
        },
        'risk_assessment': {
            'risk_score': assessment.risk_score,
            'risk_level': assessment.risk_level,
            'confidence_score': assessment.confidence_score,
            'is_anomaly': assessment.is_anomaly,
            'owasp_category': assessment.owasp_category,
            'exposure_score': assessment.exposure_score,
            'access_score': assessment.access_score,
            'sensitivity_score': assessment.sensitivity_score,
            'historical_score': assessment.historical_score,
            'discoverability_score': assessment.discoverability_score,
        },
        'scan': {
            'domain': scan.domain,
            'total_apis_found': scan.total_apis_found,
        },
    }

    if log_summary:
        context['server_log_summary'] = log_summary

    verification_instruction = ""
    if not endpoint.response_code or not endpoint.is_active:
        verification_instruction = "\nIMPORTANT: This endpoint's HTTP method was heuristically inferred from its path text and has NOT been confirmed by live verification. If you discuss the method (GET/POST/PUT/DELETE) in your analysis, explicitly caveat that it is inferred, not observed, and avoid writing attack scenarios that assume the method is confirmed active. Focus the analysis on what IS known (discovery source, path structure, historical presence) rather than assuming functional behavior that hasn't been verified.\nYour final Severity Rating must be internally consistent with your own confidence caveats. If you have noted that the HTTP method is heuristically inferred and unverified, or that the endpoint's active status is unconfirmed, your Severity Rating should reflect that reduced certainty — for example, state it as a range or conditional rating such as 'Medium (would escalate to High if live verification confirms active status)' rather than an unqualified 'High.' Only give an unqualified High/Critical rating when the endpoint has been actively verified (response_code present, is_active True).\n"

    prompt = f"""You are a cybersecurity analyst at a Security Operations Center (SOC).
Analyze the following Shadow API endpoint discovery data and generate a professional
threat report suitable for a SOC team.{verification_instruction}

## Endpoint Data
```json
{json.dumps(context, indent=2, default=str)}
```

## Instructions
Generate a comprehensive threat report with the following sections:
1. **Threat Summary** — A 2-3 sentence executive summary of the finding.
2. **Risk Analysis** — Detail why this endpoint is risky, referencing the specific scores.
3. **OWASP Classification** — Map to the relevant OWASP API Security Top 10 category and explain why. Use ONLY the exact OWASP category name provided in the endpoint's context, with no added parenthetical alternate names.
4. **Primary Attack Type** — State the single most likely attack type as a short label aligned with the OWASP classification above (e.g. "Broken Object Level Authorization (BOLA)", "Broken Authentication", "Server Side Request Forgery (SSRF)", "Security Misconfiguration"). This MUST be a concise category name, not a sentence.
5. **Attack Scenarios** — Describe 2-3 realistic attack scenarios an adversary could exploit.
6. **Remediation Steps** — Provide 3-5 actionable remediation recommendations.
7. **Severity Rating** — Final severity assessment with justification. For unverified endpoints, do NOT output an unqualified High or Critical; you MUST use a conditional rating (e.g., 'Medium (escalates to High if verified)').

Keep the report concise, professional, and actionable. Use markdown formatting.
Do NOT use headers larger than ### (h3). Keep the total response under 500 words."""

    return prompt


def _get_log_summary(scan, endpoint_path):
    """Get a summary of server log entries for a specific endpoint path."""
    log_entries = ServerLogEntry.objects.filter(
        scan=scan,
        path__icontains=endpoint_path.split('?')[0]  # Strip query params
    )

    if not log_entries.exists():
        return None

    total = log_entries.count()
    unique_ips = log_entries.values('ip_address').distinct().count()
    error_count = log_entries.filter(status_code__gte=400).count()
    auth_failures = log_entries.filter(status_code__in=[401, 403]).count()

    return {
        'total_requests': total,
        'unique_source_ips': unique_ips,
        'error_count': error_count,
        'auth_failure_count': auth_failures,
        'error_rate_percent': round((error_count / total) * 100, 1) if total > 0 else 0,
    }


def generate_threat_reports(scan):
    """
    Generate AI threat reports for flagged endpoints using Google Gemini.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of reports generated
    """
    ScanLog.objects.create(
        scan=scan,
        module='llm_reporter',
        level='INFO',
        message='Layer 3 — Starting Gemini LLM threat report generation'
    )

    api_key = _get_api_key()
    if not api_key:
        ScanLog.objects.create(
            scan=scan,
            module='llm_reporter',
            level='WARNING',
            message='No Gemini API key configured. Skipping LLM threat reports. '
                    'Set GEMINI_API_KEY in settings.py or environment variables.'
        )
        return 0

    # Find endpoints that need reports: anomalous OR high/critical
    from django.db.models import Q
    flagged_assessments = RiskAssessment.objects.filter(
        scan=scan
    ).filter(
        Q(is_anomaly=True) | Q(risk_level__in=['HIGH', 'CRITICAL'])
    ).select_related('endpoint')

    if not flagged_assessments.exists():
        ScanLog.objects.create(
            scan=scan,
            module='llm_reporter',
            level='INFO',
            message='No endpoints flagged for threat reporting (no HIGH/CRITICAL or anomalies).'
        )
        return 0

    count = flagged_assessments.count()
    # Cap at 10 reports to avoid excessive API calls
    MAX_REPORTS = 10
    assessments_to_report = list(flagged_assessments[:MAX_REPORTS])

    ScanLog.objects.create(
        scan=scan,
        module='llm_reporter',
        level='INFO',
        message=f'Generating threat reports for {min(count, MAX_REPORTS)} '
                f'flagged endpoints (of {count} total flagged)'
    )

    try:
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        model_name = _get_model_name()
        model = genai.GenerativeModel(model_name)
    except ImportError:
        ScanLog.objects.create(
            scan=scan,
            module='llm_reporter',
            level='WARNING',
            message='google-generativeai package is not installed. '
                    'Install with: pip install google-generativeai'
        )
        return 0
    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='llm_reporter',
            level='ERROR',
            message=f'Failed to initialize Gemini API: {str(e)[:200]}'
        )
        return 0

    reports_generated = 0

    for assessment in assessments_to_report:
        try:
            endpoint = assessment.endpoint

            # Get log summary for this endpoint
            log_summary = _get_log_summary(scan, endpoint.path)

            # Map OWASP category if not already set
            if not assessment.owasp_category:
                owasp = map_owasp_category(endpoint.path, endpoint.http_method)
                if owasp:
                    assessment.owasp_category = owasp

            # Build and send prompt
            prompt = _build_prompt(endpoint, assessment, scan, log_summary)

            try:
                response = model.generate_content(
                    prompt,
                    generation_config={
                        'max_output_tokens': 1024,
                        'temperature': 0.3,  # Low temperature for factual reports
                    }
                )
            except Exception as e:
                error_str = str(e)
                if '404' in error_str and 'not found' in error_str.lower():
                    ScanLog.objects.create(
                        scan=scan,
                        module='llm_reporter',
                        level='WARNING',
                        message=f"Gemini model '{model_name}' is not available — it may have been deprecated. Check https://ai.google.dev/gemini-api/docs/deprecations for current model names and update GEMINI_MODEL_NAME accordingly."
                    )
                    break
                raise e

            if response and response.text:
                report_text = response.text.strip()
                assessment.ai_threat_report = report_text

                # ── Overwrite OWASP category with the LLM's classification ──
                # The LLM performs deeper analysis than the keyword rules,
                # so its classification is authoritative for this endpoint.
                llm_owasp = _extract_owasp_from_report(report_text)
                if llm_owasp:
                    assessment.owasp_category = llm_owasp

                assessment.save(update_fields=['ai_threat_report', 'owasp_category'])
                reports_generated += 1

                # ── Propagate to sibling rows (same path+method, different source) ──
                # The same real-world endpoint may appear as multiple
                # RiskAssessment rows (one per discovery source).  Apply the
                # LLM's authoritative classification to all of them so the
                # table never shows one row classified and its duplicate blank.
                # Guard: only propagate when BOTH normalized path AND HTTP
                # method match — different methods on the same path are
                # semantically different endpoints with different risk profiles.
                if llm_owasp:
                    norm_path = normalize_for_correlation(endpoint.path)
                    ep_method = (endpoint.http_method or 'UNKNOWN').upper()
                    siblings = (
                        RiskAssessment.objects
                        .filter(scan=scan)
                        .exclude(pk=assessment.pk)
                        .select_related('endpoint')
                    )
                    updated = 0
                    for sibling in siblings:
                        sib_method = (sibling.endpoint.http_method or 'UNKNOWN').upper()
                        if (normalize_for_correlation(sibling.endpoint.path) == norm_path
                                and sib_method == ep_method):
                            sibling.owasp_category = llm_owasp
                            sibling.owasp_inferred = True
                            sibling.save(update_fields=['owasp_category', 'owasp_inferred'])
                            updated += 1
                    if updated:
                        logger.info(
                            f'Propagated OWASP category "{llm_owasp}" to '
                            f'{updated} sibling row(s) for {ep_method} {endpoint.path}'
                        )
            else:
                logger.warning(f'Empty Gemini response for {endpoint.path}')

        except Exception as e:
            logger.warning(f'Gemini report generation failed for {endpoint.path}: {e}')
            ScanLog.objects.create(
                scan=scan,
                module='llm_reporter',
                level='WARNING',
                message=f'Report generation failed for {endpoint.path}: {str(e)[:150]}'
            )
            continue

    ScanLog.objects.create(
        scan=scan,
        module='llm_reporter',
        level='SUCCESS',
        message=f'LLM threat reporting complete: {reports_generated} reports generated '
                f'for {min(count, MAX_REPORTS)} flagged endpoints.'
    )

    return reports_generated
