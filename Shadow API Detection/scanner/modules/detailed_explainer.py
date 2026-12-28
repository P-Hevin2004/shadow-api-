def generate_detailed_reason(endpoint, risk_assessment) -> str:
    """
    Generate a detailed textual reason for why an API is risky based on its individual scores.
    """
    reasons = []

    # Introductory sentence
    intro = f"This endpoint ('{endpoint.path}') poses a {risk_assessment.risk_level} risk to the system."
    reasons.append(intro)

    # Analyze Sensitivity
    if risk_assessment.sensitivity_score >= 15:
        reasons.append("It is highly sensitive because it exposes critical keywords, suggesting it handles core system data or administrative actions.")
    elif risk_assessment.sensitivity_score >= 8:
        reasons.append("It handles moderately sensitive information based on its path structure.")

    # Analyze Access Weakness
    if risk_assessment.access_score >= 15:
        method_str = f" ({endpoint.http_method})" if endpoint.http_method != 'UNKNOWN' else ""
        reasons.append(f"The endpoint accepts potentially dangerous HTTP methods{method_str} and appears fully accessible without requiring authentication, allowing unauthorized users to interact with it.")
    elif risk_assessment.access_score >= 8:
        reasons.append("While some access controls may exist, the endpoint supports modifying operations, increasing the risk of data tampering.")

    # Analyze Exposure Evidence
    if risk_assessment.exposure_score >= 15:
        reasons.append("Furthermore, there is strong evidence that this endpoint is currently active and has been exposed across multiple external sources.")
    elif risk_assessment.exposure_score >= 5:
        reasons.append("The endpoint has been observed responding to requests.")

    # Analyze Discoverability & Historical Persistence
    if risk_assessment.discoverability_score >= 10:
        if endpoint.source == 'wayback':
            reasons.append("It was easily discoverable in public OSINT logs (like the Wayback Machine), meaning external attackers can locate it with minimal effort.")
        elif endpoint.source == 'ct_logs':
            reasons.append("It was discoverable via Certificate Transparency logs, exposing its existence to anyone monitoring public certificates.")
        else:
            reasons.append("It is relatively easy for an external entity to discover this endpoint.")
            
    if risk_assessment.historical_score >= 10:
        reasons.append("Its prolonged historical persistence indicates it may be a forgotten or unmaintained 'shadow' API.")

    # Concluding statement
    if risk_assessment.risk_score >= 76:
        reasons.append("Immediate remediation is strongly recommended to secure or decommission this critical vulnerability.")
    elif risk_assessment.risk_score >= 51:
        reasons.append("It is advised to review the access controls and necessity of this high-risk endpoint.")

    return " ".join(reasons)
