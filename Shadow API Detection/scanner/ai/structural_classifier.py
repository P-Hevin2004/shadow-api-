"""
ShadowHunter — Structural Classifier (Layer 1: Random Forest)
================================================================
Extracts features from API path strings and classifies endpoints
as Safe, Suspicious, or Dangerous using a Random Forest model.

Features extracted from each path:
    1. Path length (characters)
    2. Path depth (number of segments)
    3. Shannon entropy of the path string
    4. Count of sensitive keywords (admin, debug, etc.)
    5. Count of numeric segments (potential IDs)
    6. Has file extension (e.g., .json, .xml)
    7. Has versioning pattern (v1, v2, etc.)
    8. HTTP method risk score

Classification Labels:
    0 = Safe
    1 = Suspicious
    2 = Dangerous
"""

import math
import re
import logging

from scanner.models import DiscoveredEndpoint, RiskAssessment, ScanLog

logger = logging.getLogger(__name__)

# Sensitive keywords (same as risk_scorer, kept in sync)
DANGEROUS_KEYWORDS = [
    'admin', 'debug', 'export', 'keys', 'payment', 'refund',
    'secret', 'password', 'token', 'dump', 'backup', 'credentials',
    'private', 'config', 'env', 'ssn', 'credit-card', 'internal',
    'test', 'staging', 'dev', 'hidden', 'legacy', 'deprecated',
]

MODERATE_KEYWORDS = [
    'user', 'account', 'profile', 'auth', 'login', 'register',
    'upload', 'download', 'import', 'bulk', 'batch', 'delete',
]


def calculate_entropy(s):
    """Calculate the Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_features(path, http_method='UNKNOWN'):
    """
    Extract numerical features from an API path string for ML classification.

    Returns:
        list: Feature vector [length, depth, entropy, sensitive_count,
              numeric_segments, has_extension, has_versioning, method_risk]
    """
    path_lower = path.lower()
    segments = [s for s in path_lower.split('/') if s]

    # Feature 1: Path length
    length = len(path)

    # Feature 2: Path depth (number of segments)
    depth = len(segments)

    # Feature 3: Shannon entropy
    entropy = calculate_entropy(path_lower)

    # Feature 4: Count of sensitive/dangerous keywords
    sensitive_count = 0
    for kw in DANGEROUS_KEYWORDS:
        if kw in path_lower:
            sensitive_count += 2  # Higher weight for dangerous
    for kw in MODERATE_KEYWORDS:
        if kw in path_lower:
            sensitive_count += 1

    # Feature 5: Count of numeric segments (potential object IDs → BOLA risk)
    numeric_segments = sum(1 for s in segments if s.isdigit())

    # Feature 6: Has file extension
    has_extension = 1 if re.search(r'\.\w{2,5}$', path_lower) else 0

    # Feature 7: Has versioning pattern (v1, v2, etc.)
    has_versioning = 1 if re.search(r'/v\d+', path_lower) else 0

    # Feature 8: HTTP method risk score
    method_risk = {
        'GET': 1, 'HEAD': 1, 'OPTIONS': 1,
        'POST': 3, 'PUT': 4, 'PATCH': 4,
        'DELETE': 5, 'UNKNOWN': 2,
    }.get(http_method.upper(), 2)

    return [length, depth, entropy, sensitive_count, numeric_segments,
            has_extension, has_versioning, method_risk]


def _build_training_data():
    """
    Generate synthetic training data for the Random Forest classifier.
    Uses domain knowledge about API security patterns.

    Returns:
        tuple: (X_train, y_train) numpy arrays
    """
    try:
        import numpy as np
    except ImportError:
        return None, None

    # Safe endpoints (label=0)
    safe_paths = [
        '/api/v1/health', '/api/v1/status', '/api/docs', '/swagger.json',
        '/api/v2/version', '/metrics', '/ping', '/api/openapi',
        '/api/v1/info', '/robots.txt', '/sitemap.xml', '/favicon.ico',
        '/api/health/ready', '/api/health/live', '/status/check',
        '/.well-known/openid-configuration', '/api/v3/docs',
    ]

    # Suspicious endpoints (label=1)
    suspicious_paths = [
        '/api/v1/users', '/api/v1/accounts', '/api/v2/profiles',
        '/api/v1/auth/login', '/api/auth/register', '/api/upload',
        '/api/v1/download/report', '/api/v1/user/123/orders',
        '/api/batch/process', '/api/v2/import', '/api/v1/bulk/update',
        '/api/v1/auth/refresh', '/api/v1/session', '/api/v1/login',
        '/api/v1/register', '/api/v2/profile/edit',
    ]

    # Dangerous endpoints (label=2)
    dangerous_paths = [
        '/admin/dashboard', '/api/v1/admin/users', '/debug/vars',
        '/api/internal/export', '/api/v1/keys', '/api/payment/refund',
        '/api/secret/tokens', '/api/dump/database', '/backup/full',
        '/api/credentials', '/api/private/config', '/env',
        '/api/v1/admin/delete-all', '/staging/api/test', '/dev/api/debug',
        '/api/legacy/v1/users', '/api/deprecated/export', '/api/hidden/admin',
    ]

    X_train = []
    y_train = []
    
    for path in safe_paths:
        X_train.append(extract_features(path, 'GET'))
        y_train.append(0)

    for path in suspicious_paths:
        X_train.append(extract_features(path, 'POST'))
        y_train.append(1)

    for path in dangerous_paths:
        X_train.append(extract_features(path, 'DELETE'))
        y_train.append(2)
    return np.array(X_train), np.array(y_train)


def classify_endpoints(scan):
    """
    Classify all discovered endpoints using a Random Forest model.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of endpoints classified
    """
    ScanLog.objects.create(
        scan=scan,
        module='structural_classifier',
        level='INFO',
        message='Layer 1 — Starting Random Forest structural classification'
    )

    try:
        from sklearn.ensemble import RandomForestClassifier
        import numpy as np
    except ImportError:
        ScanLog.objects.create(
            scan=scan,
            module='structural_classifier',
            level='WARNING',
            message='scikit-learn is not installed. Skipping structural classification. '
                    'Install with: pip install scikit-learn'
        )
        return 0

    endpoints = list(DiscoveredEndpoint.objects.filter(scan=scan))
    if not endpoints:
        ScanLog.objects.create(
            scan=scan,
            module='structural_classifier',
            level='INFO',
            message='No endpoints to classify.'
        )
        return 0

    # Build and train the model
    X_train, y_train = _build_training_data()
    if X_train is None:
        return 0

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    # 1. Build a single feature matrix
    all_features = []
    for ep in endpoints:
        all_features.append(extract_features(ep.path, ep.http_method or 'UNKNOWN'))
        
    if not all_features:
        return 0
        
    X_all = np.array(all_features)
    
    # 2. Call clf.predict and predict_proba ONCE
    predictions = clf.predict(X_all)
    probabilities = clf.predict_proba(X_all)
    
    # 3. Bulk fetch RiskAssessment objects
    assessments = list(RiskAssessment.objects.filter(endpoint__in=endpoints))
    assessment_dict = {a.endpoint_id: a for a in assessments}
    
    LABELS = {0: 'Safe', 1: 'Suspicious', 2: 'Dangerous'}
    classified_count = 0
    dangerous_count = 0
    suspicious_count = 0
    
    updates = []
    
    for i, ep in enumerate(endpoints):
        try:
            features = all_features[i]
            prediction = predictions[i]
            confidence = max(probabilities[i]) * 100
            label = LABELS.get(prediction, 'Unknown')
            
            assessment = assessment_dict.get(ep.id)
            if assessment:
                struct_note = (
                    f'\n🤖 AI Structural Analysis: {label} '
                    f'(confidence: {confidence:.0f}%). '
                    f'Features — Depth: {features[1]}, Entropy: {features[2]:.2f}, '
                    f'Sensitive keywords: {features[3]}.'
                )
                needs_update = False
                if not assessment.explanation or struct_note not in assessment.explanation:
                    if assessment.explanation:
                        assessment.explanation += struct_note
                    else:
                        assessment.explanation = struct_note
                    needs_update = True

                if prediction == 2 and assessment.risk_level in ('LOW', 'MEDIUM'):
                    assessment.risk_level = 'HIGH'
                    if ' ⚠️ Risk elevated by AI classifier.' not in assessment.explanation:
                        assessment.explanation += ' ⚠️ Risk elevated by AI classifier.'
                    needs_update = True
                    
                if needs_update:
                    updates.append(assessment)
                    
                classified_count += 1
                
                if prediction == 2:
                    dangerous_count += 1
                elif prediction == 1:
                    suspicious_count += 1
                    
        except Exception as e:
            logger.warning(f'Classification error for {ep.path}: {e}')
            continue

    if updates:
        RiskAssessment.objects.bulk_update(updates, ['explanation', 'risk_level'])

    ScanLog.objects.create(
        scan=scan,
        module='structural_classifier',
        level='SUCCESS',
        message=f'Structural classification complete: {classified_count} endpoints classified. '
                f'Dangerous: {dangerous_count}, Suspicious: {suspicious_count}, '
                f'Safe: {classified_count - dangerous_count - suspicious_count}'
    )

    return classified_count
