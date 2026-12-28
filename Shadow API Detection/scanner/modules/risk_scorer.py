"""
ShadowHunter - Context-Aware Risk Scorer (Phase 6)
====================================================
Assigns intelligent risk scores using a weighted mathematical formula.

Formula: Risk = alpha*E + beta*A + gamma*H + delta*S + epsilon*D

Where:
    E = Exposure Evidence    (alpha = 0.25, max 25 points)
    A = Access Weakness      (beta  = 0.25, max 25 points)
    H = Historical Persistence (gamma = 0.15, max 15 points)
    S = Sensitivity          (delta = 0.20, max 20 points)
    D = Discoverability      (epsilon = 0.15, max 15 points)

Risk Levels:
    0-25   = LOW
    26-50  = MEDIUM
    51-75  = HIGH
    76-100 = CRITICAL

Changes from original:
    - Reads correlation data from ScanTarget.correlation_data (JSONField in DB)
      instead of the fragile in-memory scan._correlation_data attribute
    - Handles edge cases gracefully when correlation data is missing
"""

from django.utils import timezone

from scanner.models import DiscoveredEndpoint, RiskAssessment, ScanLog
from scanner.modules.detailed_explainer import generate_detailed_reason

# Weight coefficients
ALPHA = 0.25  # Exposure Evidence
BETA = 0.25   # Access Weakness
GAMMA = 0.15  # Historical Persistence
DELTA = 0.20  # Sensitivity
EPSILON = 0.15  # Discoverability

# Sensitive keywords that increase risk score
SENSITIVE_KEYWORDS = {
    'critical': ['admin', 'debug', 'export', 'keys', 'payment', 'refund',
                 'secret', 'password', 'token', 'dump', 'backup', 'credentials',
                 'private', 'config', 'env', 'ssn', 'credit-card'],
    'high': ['internal', 'test', 'staging', 'dev', 'hidden', 'legacy',
             'deprecated', 'beta', 'alpha', 'sandbox', 'preview'],
    'medium': ['user', 'account', 'profile', 'auth', 'login', 'register',
               'upload', 'download', 'import', 'bulk', 'batch'],
    'low': ['health', 'status', 'version', 'info', 'docs', 'swagger',
            'openapi', 'metrics', 'ping'],
}

# Risk thresholds
RISK_THRESHOLDS = {
    'CRITICAL': 76,
    'HIGH': 51,
    'MEDIUM': 26,
    'LOW': 0,
}


def score_risks(scan):
    """
    Calculate context-aware risk scores for all discovered endpoints.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of endpoints scored
    """
    scored_count = 0

    ScanLog.objects.create(
        scan=scan,
        module='risk_scorer',
        level='INFO',
        message='Starting context-aware risk scoring'
    )

    try:
        endpoints = list(DiscoveredEndpoint.objects.filter(scan=scan))

        if not endpoints:
            ScanLog.objects.create(
                scan=scan,
                module='risk_scorer',
                level='WARNING',
                message='No endpoints to score.'
            )
            return 0

        # Read correlation data from database (persisted by correlation engine)
        scan.refresh_from_db()
        correlation_data = scan.correlation_data or {}
        path_groups = correlation_data.get('path_groups', {})

        ScanLog.objects.create(
            scan=scan,
            module='risk_scorer',
            level='INFO',
            message=f'Scoring {len(endpoints)} endpoints using weighted formula: '
                    f'Risk = {ALPHA}*E + {BETA}*A + {GAMMA}*H + {DELTA}*S + {EPSILON}*D'
        )

        if not path_groups:
            ScanLog.objects.create(
                scan=scan,
                module='risk_scorer',
                level='INFO',
                message='No correlation data available — scoring with single-source defaults.'
            )

        # Pre-fetch existing assessments for bulk update vs create
        existing_assessments = {a.endpoint_id: a for a in RiskAssessment.objects.filter(scan=scan)}
        assessments_to_create = []
        assessments_to_update = []

        for ep in endpoints:
            try:
                # Calculate individual component scores (each 0-100 raw)
                exposure_raw = calculate_exposure(ep, path_groups)
                access_raw = calculate_access_weakness(ep)
                historical_raw = calculate_historical(ep)
                sensitivity_raw = calculate_sensitivity(ep)
                discoverability_raw = calculate_discoverability(ep)

                # Apply weights
                exposure_score = ALPHA * exposure_raw
                access_score = BETA * access_raw
                historical_score = GAMMA * historical_raw
                sensitivity_score = DELTA * sensitivity_raw
                discoverability_score = EPSILON * discoverability_raw

                # Total risk score (0-100)
                total_risk = (exposure_score + access_score + historical_score +
                              sensitivity_score + discoverability_score)

                # Confidence discount for unverified endpoints to reflect uncertainty
                if not ep.response_code:
                    total_risk *= 0.70

                # Determine risk level
                risk_level = determine_risk_level(total_risk)

                # Generate human-readable explanation
                explanation = generate_explanation(
                    ep, total_risk, risk_level,
                    exposure_raw, access_raw, historical_raw,
                    sensitivity_raw, discoverability_raw
                )

                # Count sources for this endpoint path
                sources_count = _get_sources_count(ep, path_groups)

                if ep.id in existing_assessments:
                    assessment = existing_assessments[ep.id]
                    assessment.risk_score = round(total_risk, 2)
                    assessment.risk_level = risk_level
                    assessment.exposure_score = round(exposure_score, 2)
                    assessment.access_score = round(access_score, 2)
                    assessment.historical_score = round(historical_score, 2)
                    assessment.sensitivity_score = round(sensitivity_score, 2)
                    assessment.discoverability_score = round(discoverability_score, 2)
                    assessment.sources_count = sources_count
                    assessment.explanation = explanation
                    
                    detailed_reason = generate_detailed_reason(ep, assessment)
                    assessment.detailed_reason = detailed_reason
                    
                    assessments_to_update.append(assessment)
                else:
                    assessment = RiskAssessment(
                        endpoint=ep,
                        scan=scan,
                        risk_score=round(total_risk, 2),
                        risk_level=risk_level,
                        exposure_score=round(exposure_score, 2),
                        access_score=round(access_score, 2),
                        historical_score=round(historical_score, 2),
                        sensitivity_score=round(sensitivity_score, 2),
                        discoverability_score=round(discoverability_score, 2),
                        sources_count=sources_count,
                        explanation=explanation,
                    )
                    detailed_reason = generate_detailed_reason(ep, assessment)
                    assessment.detailed_reason = detailed_reason
                    
                    assessments_to_create.append(assessment)

                scored_count += 1

            except Exception as e:
                ScanLog.objects.create(
                    scan=scan,
                    module='risk_scorer',
                    level='WARNING',
                    message=f'Failed to score endpoint {ep.path}: {str(e)}'
                )

        # Execute bulk operations
        batch_size = 500
        if assessments_to_create:
            RiskAssessment.objects.bulk_create(assessments_to_create, batch_size=batch_size)
            
        if assessments_to_update:
            RiskAssessment.objects.bulk_update(
                assessments_to_update,
                ['risk_score', 'risk_level', 'exposure_score', 'access_score', 
                 'historical_score', 'sensitivity_score', 'discoverability_score', 
                 'sources_count', 'explanation', 'detailed_reason'],
                batch_size=batch_size
            )

        # Log summary statistics
        assessments = RiskAssessment.objects.filter(scan=scan)
        critical = assessments.filter(risk_level='CRITICAL').count()
        high = assessments.filter(risk_level='HIGH').count()
        medium = assessments.filter(risk_level='MEDIUM').count()
        low = assessments.filter(risk_level='LOW').count()

        ScanLog.objects.create(
            scan=scan,
            module='risk_scorer',
            level='SUCCESS',
            message=f'Risk scoring complete: {scored_count} endpoints scored. '
                    f'Critical: {critical}, High: {high}, Medium: {medium}, Low: {low}'
        )

        scores = list(assessments.values_list('risk_score', flat=True))
        if scores:
            import statistics
            min_score = min(scores)
            max_score = max(scores)
            try:
                quantiles = statistics.quantiles(scores, n=4)
                p25, p50, p75 = quantiles[0], quantiles[1], quantiles[2]
            except AttributeError:
                scores.sort()
                n = len(scores)
                p25 = scores[int(n * 0.25)]
                p50 = scores[int(n * 0.5)]
                p75 = scores[int(n * 0.75)]
                
            ScanLog.objects.create(
                scan=scan,
                module='risk_scorer',
                level='INFO',
                message=f'Risk score distribution — Min: {min_score:.1f}, '
                        f'25th: {p25:.1f}, 50th (Median): {p50:.1f}, '
                        f'75th: {p75:.1f}, Max: {max_score:.1f}'
            )

    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='risk_scorer',
            level='ERROR',
            message=f'Risk scorer error: {str(e)}'
        )

    return scored_count


def _get_sources_count(ep, path_groups):
    """
    Get the number of sources that found this endpoint path.
    Reads from the serialized path_groups in correlation_data.
    """
    if not path_groups:
        return 1

    normalized_path = ep.path.lower().rstrip('/')
    ep_id = ep.id

    # Check by endpoint ID first (most accurate)
    for group_path, group_info in path_groups.items():
        if ep_id in group_info.get('endpoint_ids', []):
            return group_info.get('sources_count', 1)

    # Fallback: check by normalized path
    for group_path, group_info in path_groups.items():
        if normalized_path == group_path:
            return group_info.get('sources_count', 1)

    return 1


def calculate_exposure(ep, path_groups):
    """
    Exposure Evidence (E): How exposed is this endpoint?

    Factors:
    - Found in multiple sources (+40 per additional source)
    - Endpoint is currently active/responding (+30)
    - Endpoint returns 200 OK (+20)
    - Has been in archives for a long time (+10)

    Returns: 0-100 raw score
    """
    score = 0

    # Multi-source bonus from correlation data
    sources_count = _get_sources_count(ep, path_groups)

    if sources_count >= 3:
        score += 60
    elif sources_count == 2:
        score += 40
    else:
        path_segments = len([s for s in ep.path.split('/') if s])
        # Use modulo to provide variation without a flat ceiling
        score += 5 + (path_segments % 10) * 1.5

    # Active endpoint bonus
    if ep.is_active is True:
        score += 25

    # Successful response bonus
    if ep.response_code and 200 <= ep.response_code < 300:
        score += 15

    return min(score, 100)


def calculate_access_weakness(ep):
    """
    Access Weakness (A): Security impact assessment based on accessibility and HTTP methods.

    Note on Methodology:
    - HTTP 200 indicates endpoint reachable without blocking response in probe; authentication status
      is considered unverified unless specific authenticated flows were tested.
    - HTTP 401/403 confirms access controls/authorization barriers are enforced.
    - HTTP 500 indicates server-side error/misconfiguration, which represents technical debt or instability,
      NOT confirmation that an endpoint is a Shadow API.
    - Writable methods (POST/PUT/DELETE) represent higher operational risk surface.

    Returns: 0-100 raw score
    """
    score = 0

    # Response code analysis
    if ep.response_code:
        if ep.response_code == 200:
            score += 50  # Fully accessible, no auth blocking
        elif ep.response_code in (301, 302, 307, 308):
            score += 30  # Redirect, might be accessible
        elif ep.response_code in (401, 403):
            score += 15  # Auth required, but endpoint exists
        elif ep.response_code == 404:
            score += 5   # Not found, low risk
        elif ep.response_code >= 500:
            score += 20  # Server error, endpoint exists but broken
        else:
            score += 25  # Other codes
    else:
        path_depth = len([s for s in ep.path.split('/') if s])
        # Use modulo to ensure variation for deep paths
        score += 20 + (path_depth % 15) * 1.5  # Unknown, assume moderate risk but avoid flat plateau

    # HTTP method analysis
    method = ep.http_method.upper() if ep.http_method else 'UNKNOWN'
    if method in ('POST', 'PUT', 'PATCH'):
        score += 35  # Writable endpoints are higher risk
    elif method == 'DELETE':
        score += 40  # Destructive operations are highest risk
    elif method == 'GET':
        score += 15  # Read-only, but can still leak data
    else:
        path_len = len(ep.path)
        # Use modulo to ensure variation for long paths
        score += 10 + (path_len % 20)  # Unknown method, vary by length to avoid flat score

    return min(score, 100)


def calculate_historical(ep):
    """
    Historical Persistence (H): How long has this endpoint existed?

    Factors:
    - Older endpoints that are still active → higher risk (forgotten)
    - Recently created → lower risk (might be intentional)

    Returns: 0-100 raw score
    """
    score = 30  # Base score (moderate)

    if ep.first_seen:
        now = timezone.now()
        age_days = (now - ep.first_seen).days

        if age_days > 365 * 3:  # > 3 years
            score = 100  # Very old, likely forgotten
        elif age_days > 365 * 2:  # > 2 years
            score = 80
        elif age_days > 365:  # > 1 year
            score = 60
        elif age_days > 180:  # > 6 months
            score = 45
        elif age_days > 30:  # > 1 month
            score = 30
        else:
            score = 15  # Recent

    # Bonus if found in Wayback (implies historical persistence)
    if ep.source == 'wayback':
        score = min(score + 20, 100)

    return min(score, 100)


def calculate_sensitivity(ep):
    """
    Sensitivity (S): Does the endpoint path suggest sensitive data?

    Factors:
    - Contains critical keywords (admin, debug, export, etc.) → very high
    - Contains high keywords (internal, staging, dev, etc.) → high
    - Contains medium keywords (user, auth, upload, etc.) → moderate
    - Contains low keywords (health, status, etc.) → low

    Returns: 0-100 raw score
    """
    path_lower = ep.path.lower()
    score = 0

    # Check against keyword categories
    for keyword in SENSITIVE_KEYWORDS['critical']:
        if keyword in path_lower:
            score = max(score, 90)
            break

    if score < 90:
        for keyword in SENSITIVE_KEYWORDS['high']:
            if keyword in path_lower:
                score = max(score, 65)
                break

    if score < 65:
        for keyword in SENSITIVE_KEYWORDS['medium']:
            if keyword in path_lower:
                score = max(score, 40)
                break

    if score < 40:
        for keyword in SENSITIVE_KEYWORDS['low']:
            if keyword in path_lower:
                score = max(score, 20)
                break

    # If no keywords matched, assign base score
    if score == 0:
        # Check if path has generic API patterns
        if '/api/' in path_lower or '/rest/' in path_lower:
            score = 25
        else:
            score = 10

    return min(score, 100)


def calculate_discoverability(ep):
    """
    Discoverability (D): How easily was this endpoint discovered?

    Factors:
    - Found via Wayback Machine → easily discoverable (public archive)
    - Found via CT logs → moderately discoverable (certificate records)
    - Found via JS scraping → harder to discover (requires analysis)

    Returns: 0-100 raw score
    """
    source_scores = {
        'wayback': 80,     # Publicly archived, anyone can find it
        'ct_logs': 60,     # Certificate records are public but less known
        'javascript': 45,  # Requires active analysis of JS source
    }

    score = source_scores.get(ep.source, 50)

    # Bonus if the endpoint path is short/simple (easier to guess)
    path_segments = [s for s in ep.path.split('/') if s]
    if len(path_segments) <= 2:
        score = min(score + 15, 100)

    return min(score, 100)


def determine_risk_level(score):
    """Determine risk level from score."""
    if score >= RISK_THRESHOLDS['CRITICAL']:
        return 'CRITICAL'
    elif score >= RISK_THRESHOLDS['HIGH']:
        return 'HIGH'
    elif score >= RISK_THRESHOLDS['MEDIUM']:
        return 'MEDIUM'
    else:
        return 'LOW'


def generate_explanation(ep, total, level, exposure, access, historical, sensitivity, discoverability):
    """Generate a human-readable risk explanation."""
    parts = []

    parts.append(f"Endpoint '{ep.path}' scored {total:.1f}/100 ({level} risk).")

    # Highlight the highest contributing factor
    factors = [
        ('Exposure', exposure, ALPHA),
        ('Access Weakness', access, BETA),
        ('Historical Persistence', historical, GAMMA),
        ('Sensitivity', sensitivity, DELTA),
        ('Discoverability', discoverability, EPSILON),
    ]
    factors.sort(key=lambda x: x[1] * x[2], reverse=True)
    top_factor = factors[0]

    parts.append(
        f"Primary risk factor: {top_factor[0]} "
        f"(raw score: {top_factor[1]:.0f}/100, weighted: {top_factor[1] * top_factor[2]:.1f})."
    )

    # Source info
    parts.append(f"Discovered via: {ep.source}.")

    # Active status
    if ep.is_active is True:
        parts.append("⚠️ This endpoint is currently ACTIVE and responding.")
    elif ep.is_active is False:
        parts.append("This endpoint is currently inactive/unreachable.")

    # Sensitive keyword warning
    path_lower = ep.path.lower()
    found_keywords = []
    for category, keywords in SENSITIVE_KEYWORDS.items():
        for kw in keywords:
            if kw in path_lower:
                found_keywords.append(f"{kw} ({category})")
    if found_keywords:
        parts.append(f"Sensitive keywords detected: {', '.join(found_keywords[:5])}.")

    return " ".join(parts)
