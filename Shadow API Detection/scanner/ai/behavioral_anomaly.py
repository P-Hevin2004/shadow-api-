"""
ShadowHunter — Behavioral Anomaly Detector (Layer 2: Isolation Forest)
========================================================================
Analyzes server log traffic patterns to detect anomalous behavior
such as brute-force attacks, credential stuffing, and API abuse.

Features extracted per IP address:
    1. Total request count
    2. Unique path count
    3. Error rate (4xx + 5xx responses)
    4. Auth failure rate (401 + 403 responses)
    5. Average requests per minute
    6. Unique user-agent count
    7. Ratio of POST/PUT/DELETE to total requests
    8. Hour-of-day concentration (entropy)

Endpoints flagged as anomalous have is_anomaly = True set on their
RiskAssessment record.
"""

import math
import logging
from collections import Counter, defaultdict


from scanner.models import ServerLogEntry, DiscoveredEndpoint, RiskAssessment, ScanLog

logger = logging.getLogger(__name__)


def _calculate_hour_entropy(hour_counts):
    """
    Calculate entropy of request distribution across hours of day.
    Low entropy = concentrated in few hours (suspicious).
    High entropy = spread across many hours (normal).
    """
    total = sum(hour_counts.values())
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in hour_counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_ip_features(scan):
    """
    Extract behavioral features for each IP address from server log entries.

    Returns:
        dict: {ip_address: feature_vector_list}
    """
    log_entries = ServerLogEntry.objects.filter(scan=scan)

    if not log_entries.exists():
        return {}

    # Aggregate data per IP
    ip_data = defaultdict(lambda: {
        'total_requests': 0,
        'paths': set(),
        'error_count': 0,
        'auth_failure_count': 0,
        'user_agents': set(),
        'write_methods': 0,
        'hours': Counter(),
        'timestamps': [],
    })

    for entry in log_entries.iterator():
        ip = entry.ip_address
        data = ip_data[ip]
        data['total_requests'] += 1
        data['paths'].add(entry.path)

        if entry.status_code >= 400:
            data['error_count'] += 1
        if entry.status_code in (401, 403):
            data['auth_failure_count'] += 1

        data['user_agents'].add(entry.user_agent[:200] if entry.user_agent else '')

        if entry.http_method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            data['write_methods'] += 1

        if entry.timestamp:
            data['hours'][entry.timestamp.hour] += 1
            data['timestamps'].append(entry.timestamp)

    # Convert to feature vectors
    ip_features = {}
    for ip, data in ip_data.items():
        total = data['total_requests']
        if total < 2:
            continue  # Skip IPs with very few requests

        # Calculate requests per minute
        timestamps = sorted(data['timestamps'])
        if len(timestamps) >= 2:
            duration_minutes = max(
                (timestamps[-1] - timestamps[0]).total_seconds() / 60.0, 1.0
            )
            rpm = total / duration_minutes
        else:
            rpm = 0.0

        features = [
            total,                                          # 1. Total requests
            len(data['paths']),                             # 2. Unique paths
            data['error_count'] / total,                    # 3. Error rate
            data['auth_failure_count'] / total,             # 4. Auth failure rate
            min(rpm, 1000),                                 # 5. Requests per minute (capped)
            len(data['user_agents']),                       # 6. Unique user-agents
            data['write_methods'] / total,                  # 7. Write method ratio
            _calculate_hour_entropy(data['hours']),          # 8. Hour distribution entropy
        ]

        ip_features[ip] = features

    return ip_features


def detect_anomalies(scan):
    """
    Run Isolation Forest anomaly detection on server log traffic patterns.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of anomalous IPs detected
    """
    ScanLog.objects.create(
        scan=scan,
        module='behavioral_anomaly',
        level='INFO',
        message='Layer 2 — Starting Isolation Forest behavioral anomaly detection'
    )

    # Check for server log data
    log_count = ServerLogEntry.objects.filter(scan=scan).count()
    if log_count == 0:
        ScanLog.objects.create(
            scan=scan,
            module='behavioral_anomaly',
            level='INFO',
            message='No server log data available. Skipping behavioral analysis. '
                    'Upload server logs for anomaly detection.'
        )
        return 0

    try:
        from sklearn.ensemble import IsolationForest
        import numpy as np
    except ImportError:
        ScanLog.objects.create(
            scan=scan,
            module='behavioral_anomaly',
            level='WARNING',
            message='scikit-learn is not installed. Skipping anomaly detection. '
                    'Install with: pip install scikit-learn'
        )
        return 0

    # Extract features
    ip_features = extract_ip_features(scan)

    if len(ip_features) < 3:
        ScanLog.objects.create(
            scan=scan,
            module='behavioral_anomaly',
            level='INFO',
            message=f'Only {len(ip_features)} unique IPs with enough data. '
                    f'Need at least 3 for meaningful anomaly detection.'
        )
        return 0

    ScanLog.objects.create(
        scan=scan,
        module='behavioral_anomaly',
        level='INFO',
        message=f'Analyzing traffic patterns from {len(ip_features)} unique IP addresses '
                f'({log_count} total log entries)'
    )

    # Prepare data for Isolation Forest
    ips = list(ip_features.keys())
    X = np.array([ip_features[ip] for ip in ips])

    # Train Isolation Forest
    contamination = min(0.1, max(0.01, 5 / len(ips)))  # Adaptive contamination
    clf = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    predictions = clf.fit_predict(X)
    scores = clf.score_samples(X)

    # Identify anomalous IPs (prediction == -1)
    anomalous_ips = set()
    anomaly_details = {}

    for i, (ip, pred) in enumerate(zip(ips, predictions)):
        if pred == -1:
            anomalous_ips.add(ip)
            features = ip_features[ip]
            anomaly_details[ip] = {
                'score': float(scores[i]),
                'total_requests': int(features[0]),
                'unique_paths': int(features[1]),
                'error_rate': round(features[2] * 100, 1),
                'auth_failure_rate': round(features[3] * 100, 1),
                'rpm': round(features[4], 1),
            }

    if not anomalous_ips:
        ScanLog.objects.create(
            scan=scan,
            module='behavioral_anomaly',
            level='SUCCESS',
            message='Anomaly detection complete. No anomalous traffic patterns detected.'
        )
        return 0

    ScanLog.objects.create(
        scan=scan,
        module='behavioral_anomaly',
        level='WARNING',
        message=f'Detected {len(anomalous_ips)} anomalous IP addresses out of '
                f'{len(ips)} total IPs: {", ".join(list(anomalous_ips)[:5])}'
                f'{"..." if len(anomalous_ips) > 5 else ""}'
    )

    # Mark endpoints targeted by anomalous IPs
    anomalous_paths = set()
    anomalous_log_entries = ServerLogEntry.objects.filter(
        scan=scan,
        ip_address__in=anomalous_ips
    ).values_list('path', flat=True).distinct()

    for path in anomalous_log_entries:
        anomalous_paths.add(path.lower().rstrip('/'))

    # Flag matching endpoints as anomalous
    flagged_count = 0
    endpoints = DiscoveredEndpoint.objects.filter(scan=scan)

    for ep in endpoints:
        ep_path_normalized = ep.path.lower().rstrip('/')
        if ep_path_normalized in anomalous_paths:
            try:
                assessment = RiskAssessment.objects.get(endpoint=ep)
                assessment.is_anomaly = True

                # Build anomaly explanation from the most suspicious IP
                ip_detail = None
                for ip in anomalous_ips:
                    if ip in anomaly_details:
                        ip_detail = anomaly_details[ip]
                        break

                anomaly_note = '\n🔴 ANOMALY DETECTED by Isolation Forest: '
                if ip_detail:
                    anomaly_note += (
                        f'Suspicious traffic from IP with {ip_detail["total_requests"]} requests, '
                        f'{ip_detail["error_rate"]}% error rate, '
                        f'{ip_detail["auth_failure_rate"]}% auth failures, '
                        f'{ip_detail["rpm"]} req/min.'
                    )
                else:
                    anomaly_note += 'Anomalous traffic pattern detected targeting this endpoint.'

                if assessment.explanation:
                    assessment.explanation += anomaly_note
                else:
                    assessment.explanation = anomaly_note

                # Elevate risk level if needed
                if assessment.risk_level in ('LOW', 'MEDIUM'):
                    assessment.risk_level = 'HIGH'

                assessment.save(update_fields=['is_anomaly', 'explanation', 'risk_level'])
                flagged_count += 1

            except RiskAssessment.DoesNotExist:
                pass

    ScanLog.objects.create(
        scan=scan,
        module='behavioral_anomaly',
        level='SUCCESS',
        message=f'Anomaly detection complete: {len(anomalous_ips)} anomalous IPs detected, '
                f'{flagged_count} endpoints flagged as anomalous.'
    )

    return flagged_count
