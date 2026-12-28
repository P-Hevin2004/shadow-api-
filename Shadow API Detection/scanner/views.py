import io
import csv
import math
import re
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode
from xml.sax.saxutils import escape as xml_escape
from django.shortcuts import render, redirect, get_object_or_404
from django.http import JsonResponse, HttpResponse, Http404
from django.core.exceptions import ImproperlyConfigured
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.core.paginator import Paginator
from django.views.decorators.http import require_GET, require_POST
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.db.models import Count, Q, Sum, Avg
from .models import (
    ScanTarget, DiscoveredEndpoint, RiskAssessment, ScanLog, ServerLogEntry,
    ApiInventory, InventoryEndpoint, ScanSourceRun, EndpointEvidence
)
from .forms import ScanForm, RegistrationForm, LoginForm, UserProfileForm, LogUploadForm, ConnectorUploadForm
from .orchestrator import run_full_scan
from .tasks import dispatch_scan
from scanner.connectors.exceptions import AuthorizationError, ConnectorException
from scanner.connectors.pipeline import EvidencePipelineService, sanitize_pipeline_error
from scanner.connectors.validators import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    SENSITIVE_QUERY_PARAM_NAMES,
    redact_sensitive_headers,
    redact_sensitive_query_params,
)
from scanner.reconciliation import LifecycleReconciliationEngine, LifecycleCategory, ReasonCode
from scanner.correlation import CrossSourceEvidenceCorrelator, InventoryCorrelationMatcher
from scanner.modules.evidence_quality_assessor import EvidenceQualityAssessor


# ═══════════════════════════════════════════════════
# Export & Redaction Helpers
# ═══════════════════════════════════════════════════

SENSITIVE_PARAM_PATTERN = re.compile(
    r'(?i)(?<![a-z0-9_])(' + '|'.join(SENSITIVE_QUERY_PARAM_NAMES) + r')=([^&;#\s"\']*)'
)

def redact_secrets_in_text(text: Optional[str]) -> str:
    """Sanitizes sensitive tokens, keys, and credentials from URLs, headers, and metadata strings."""
    if not text:
        return ""
    sanitized = SENSITIVE_PARAM_PATTERN.sub(r'\1=***REDACTED***', str(text))
    sanitized = re.sub(r'(?i)bearer(?:\s+|%20)[a-zA-Z0-9_\-\.=+/%]+', 'Bearer ***REDACTED***', sanitized)
    sanitized = re.sub(r'(?i)basic(?:\s+|%20)[a-zA-Z0-9_\-\.\+/=%]+', 'Basic ***REDACTED***', sanitized)
    return sanitized


def redact_endpoint_url_or_path(url_or_path: Optional[str]) -> str:
    """Unified endpoint URL/path redaction reusing query-aware parsing and inline secret masking."""
    if not url_or_path:
        return ""
    return redact_secrets_in_text(redact_sensitive_query_params(str(url_or_path)))

def redact_evidence_metadata(metadata: Any) -> Any:
    """Recursively redacts sensitive keys and values from raw_metadata dictionaries and lists."""
    if isinstance(metadata, dict):
        redacted = {}
        for k, v in metadata.items():
            k_lower = str(k).lower()
            if any(s in k_lower for s in ('token', 'secret', 'password', 'key', 'auth', 'cookie', 'bearer', 'session')):
                redacted[k] = '***REDACTED***'
            elif isinstance(v, (dict, list)):
                redacted[k] = redact_evidence_metadata(v)
            elif isinstance(v, str):
                redacted[k] = redact_secrets_in_text(v)
            else:
                redacted[k] = v
        return redacted
    elif isinstance(metadata, list):
        return [redact_evidence_metadata(item) for item in metadata]
    return metadata

def format_csv_probability(value: Any, default: str = "") -> str:
    """Format a score for CSV export while preserving 0.0 and isolating missing/invalid values."""
    if value is None or isinstance(value, bool):
        return default
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(numeric):
        return default
    return f"{numeric:.1f}"


def sanitize_csv_cell(value: Any) -> str:
    """Defends against CSV Formula Injection (CWE-1236) by prepending a single quote to dangerous prefixes."""
    if value is None:
        return ""
    val_str = str(value)
    if val_str and val_str[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + val_str
    return val_str


# ═══════════════════════════════════════════════════
# Authentication Views
# ═══════════════════════════════════════════════════

def register_view(request):
    """User registration with auto-login after signup."""
    if request.user.is_authenticated:
        return redirect('scanner:index')

    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, f'Welcome to ShadowHunter, {user.username}!')
            return redirect('scanner:index')
    else:
        form = RegistrationForm()

    return render(request, 'register.html', {'form': form})


def login_view(request):
    """Custom login view with styled template."""
    if request.user.is_authenticated:
        return redirect('scanner:index')

    if request.method == 'POST':
        form = LoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            messages.success(request, f'Welcome back, {user.username}!')
            next_candidate = request.POST.get('next') or request.GET.get('next') or ''
            if next_candidate and url_has_allowed_host_and_scheme(
                next_candidate,
                allowed_hosts={request.get_host()},
                require_https=request.is_secure(),
            ):
                return redirect(next_candidate)
            return redirect('scanner:index')
    else:
        form = LoginForm()

    return render(request, 'login.html', {'form': form})


@login_required
@require_POST
def logout_view(request):
    """Logout via POST+CSRF and redirect to login page."""
    logout(request)
    messages.info(request, 'You have been signed out.')
    return redirect('scanner:login')


# ═══════════════════════════════════════════════════
# User Profile
# ═══════════════════════════════════════════════════

@login_required
def user_profile(request):
    """User profile page showing stats and edit form."""
    user = request.user
    user_scans = ScanTarget.objects.filter(user=user)

    # Stats
    total_scans = user_scans.count()
    completed_scans = user_scans.filter(status='completed').count()
    total_apis = user_scans.aggregate(total=Sum('total_apis_found'))['total'] or 0
    last_scan = user_scans.first()

    # Risk breakdown across all user scans
    critical_total = RiskAssessment.objects.filter(scan__user=user, risk_level='CRITICAL').count()
    high_total = RiskAssessment.objects.filter(scan__user=user, risk_level='HIGH').count()

    if request.method == 'POST':
        form = UserProfileForm(request.POST, instance=user)
        if form.is_valid():
            form.save()
            messages.success(request, 'Profile updated successfully.')
            return redirect('scanner:profile')
    else:
        form = UserProfileForm(instance=user)

    context = {
        'form': form,
        'total_scans': total_scans,
        'completed_scans': completed_scans,
        'total_apis': total_apis,
        'last_scan': last_scan,
        'critical_total': critical_total,
        'high_total': high_total,
        'recent_scans': user_scans[:5],
    }
    return render(request, 'profile.html', context)


# ═══════════════════════════════════════════════════
# Scan Views
# ═══════════════════════════════════════════════════

@login_required
def index(request):
    """Homepage - displays the domain input form and recent scan history."""
    if request.method == 'POST':
        form = ScanForm(request.POST)
        if form.is_valid():
            scan = form.save(commit=False)
            scan.user = request.user
            scan.save()
            # Dispatch the full scan to Celery distributed task queue
            dispatch_scan(scan.id, user=request.user)
            return redirect('scanner:scan_progress', scan_id=scan.id)
    else:
        form = ScanForm()

    recent_scans = ScanTarget.objects.filter(user=request.user).order_by('-started_at')[:5]

    # Dashboard stats for the user
    total_scans = ScanTarget.objects.filter(user=request.user).count()
    completed_scans = ScanTarget.objects.filter(user=request.user, status='completed').count()
    total_apis = ScanTarget.objects.filter(user=request.user).aggregate(
        total=Sum('total_apis_found'))['total'] or 0
    active_scans = ScanTarget.objects.filter(
        user=request.user, status__in=['pending', 'scanning']).count()

    context = {
        'form': form,
        'recent_scans': recent_scans,
        'total_scans': total_scans,
        'completed_scans': completed_scans,
        'total_apis': total_apis,
        'active_scans': active_scans,
    }
    return render(request, 'index.html', context)


@login_required
def scan_progress(request, scan_id):
    """Scan progress page - shows real-time status of the scan."""
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    logs = ScanLog.objects.filter(scan=scan)

    context = {
        'scan': scan,
        'logs': logs,
    }
    return render(request, 'scanning.html', context)


@login_required
@require_GET
def scan_status_api(request, scan_id):
    """
    API endpoint for AJAX polling of scan status.
    Returns JSON with current status, logs, and progress info.
    Requires authentication and verifies scan ownership.
    """
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    logs = ScanLog.objects.filter(scan=scan).order_by('timestamp')

    # Calculate approximate progress percentage
    progress = calculate_progress(scan, logs)

    # Serialize logs
    log_list = []
    for log in logs:
        log_list.append({
            'timestamp': log.timestamp.strftime('%H:%M:%S') if log.timestamp else '',
            'module': log.module,
            'level': log.level,
            'message': log.message,
        })

    return JsonResponse({
        'status': scan.status,
        'domain': scan.domain,
        'task_id': (scan.correlation_data or {}).get('celery_task_id'),
        'total_apis_found': scan.total_apis_found,
        'progress_percent': progress,
        'logs': log_list,
        'completed_at': scan.completed_at.isoformat() if scan.completed_at else None,
    })


def calculate_progress(scan, logs):
    """Calculate approximate scan progress percentage."""
    if scan.status == 'completed':
        return 100
    if scan.status == 'failed':
        return 100
    if scan.status == 'stopped':
        return 100
    if scan.status == 'pending':
        return 0

    # Track which modules have started/completed
    modules_done = set()
    modules_started = set()

    module_weights = {
        'wayback_scanner': 25,
        'js_scraper': 25,
        'ct_scanner': 20,
        'correlation_engine': 15,
        'risk_scorer': 15,
    }

    for log in logs:
        module = log.module
        if module in module_weights:
            modules_started.add(module)
            if log.level in ('SUCCESS', 'ERROR'):
                modules_done.add(module)

    progress = 0
    for module, weight in module_weights.items():
        if module in modules_done:
            progress += weight
        elif module in modules_started:
            progress += weight * 0.5  # Half credit for started

    return min(int(progress), 99)  # Never 100 until status is 'completed'


@login_required
def dashboard(request, scan_id):
    """Results dashboard - displays all findings with charts, diagnostic summary, and classified endpoints."""
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    endpoints_all = DiscoveredEndpoint.objects.filter(scan=scan)
    assessments_all = RiskAssessment.objects.filter(scan=scan)

    # Calculate summary statistics
    total_endpoints = endpoints_all.count()
    critical_count = assessments_all.filter(risk_level='CRITICAL').count()
    high_count = assessments_all.filter(risk_level='HIGH').count()
    medium_count = assessments_all.filter(risk_level='MEDIUM').count()
    low_count = assessments_all.filter(risk_level='LOW').count()

    # Source distribution
    wayback_count = endpoints_all.filter(source='wayback').count()
    js_count = endpoints_all.filter(source='javascript').count()
    ct_count = endpoints_all.filter(source='ct_logs').count()

    # Semester 3: Passive analysis & AI stats
    log_entries_count = ServerLogEntry.objects.filter(scan=scan).count()
    anomaly_count = assessments_all.filter(is_anomaly=True).count()
    owasp_count = assessments_all.exclude(owasp_category='').exclude(owasp_category__isnull=True).count()
    ai_reports_count = assessments_all.exclude(ai_threat_report='').exclude(ai_threat_report__isnull=True).count()

    # Lifecycle counts
    registered_count = assessments_all.filter(lifecycle_category='REGISTERED_API').count()
    shadow_count = assessments_all.filter(lifecycle_category='SHADOW_API').count()
    zombie_count = assessments_all.filter(lifecycle_category='ZOMBIE_API').count()
    candidate_count = assessments_all.filter(lifecycle_category='UNVERIFIED_CANDIDATE').count()
    high_conflict_count = assessments_all.filter(ds_conflict_k__gte=0.40).count()

    # Invariant enforcement: Total = Registered + Shadow + Zombie + Unverified Candidate
    accounted_count = registered_count + shadow_count + zombie_count + candidate_count
    if accounted_count < total_endpoints:
        candidate_count += (total_endpoints - accounted_count)

    # Diagnostic Breakdown
    verified_active_count = endpoints_all.filter(is_active=True).count()
    awaiting_verification_count = endpoints_all.filter(is_active__isnull=True).count()
    verified_inactive_count = endpoints_all.filter(is_active=False).count()
    matching_approved_inventory_count = registered_count
    unmatched_active_count = endpoints_all.filter(is_active=True, risk__lifecycle_category='SHADOW_API').count()
    manual_review_count = assessments_all.filter(
        Q(lifecycle_category='UNVERIFIED_CANDIDATE') | Q(ds_uncertainty__gte=0.40) | Q(ds_conflict_k__gte=0.40)
    ).count()

    # Inventory availability check for scan/domain
    target_dom = (scan.domain or '').strip().lower()
    if '://' in target_dom:
        from urllib.parse import urlparse
        target_dom = urlparse(target_dom).netloc.split(':')[0]
    elif ':' in target_dom:
        target_dom = target_dom.split(':')[0]

    domain_inventories = ApiInventory.objects.filter(
        Q(scan=scan) | Q(target_domain__iexact=target_dom) | Q(target_domain='', scan__isnull=True)
    )
    if request.user.is_staff or request.user.is_superuser:
        domain_inventories = domain_inventories.filter(Q(user=request.user) | Q(scan=scan) | Q(user__isnull=True))
    else:
        domain_inventories = domain_inventories.filter(Q(user=request.user) | Q(scan=scan))
    domain_inventories = domain_inventories.order_by('-imported_at')
    has_inventory_baseline = domain_inventories.exists()

    # Phase 2.3-C Overview Metrics:
    if not has_inventory_baseline:
        incomplete_inventory_count = total_endpoints
    else:
        incomplete_inventory_count = assessments_all.filter(
            Q(lifecycle_category='UNVERIFIED_CANDIDATE') & (
                Q(lifecycle_explanation__icontains='incomplete') |
                Q(lifecycle_explanation__icontains='unavailable') |
                Q(lifecycle_explanation__icontains='outside the declared scope') |
                Q(lifecycle_explanation__icontains='No approved API inventory')
            )
        ).count()

    insufficient_activity_count = endpoints_all.filter(
        Q(is_active=False) | Q(is_active__isnull=True)
    ).count()

    conflicting_temporal_count = assessments_all.filter(
        Q(ds_conflict_k__gte=0.40) | Q(lifecycle_explanation__icontains='conflict')
    ).count()

    reconciler_run = ScanSourceRun.objects.filter(scan=scan, source_name='lifecycle_reconciler').first()
    if reconciler_run:
        latest_reconciliation_status = reconciler_run.status
        latest_reconciliation_timestamp = reconciler_run.executed_at
    else:
        latest_reconciliation_status = 'NOT_RECONCILED'
        latest_reconciliation_timestamp = None

    # Filters
    search_query = request.GET.get('search', request.GET.get('q', '')).strip()
    lifecycle_filter = request.GET.get('lifecycle', request.GET.get('category', 'ALL')).strip()
    hostname_filter = request.GET.get('hostname', request.GET.get('host', 'ALL')).strip()
    method_filter = request.GET.get('method', 'ALL').strip().upper()
    activity_filter = request.GET.get('activity', request.GET.get('verification', 'ALL')).strip()
    verification_filter = activity_filter
    inventory_filter = request.GET.get('inventory', 'ALL').strip().upper()
    risk_filter = request.GET.get('risk', 'ALL').strip()
    quality_filter = request.GET.get('quality', 'ALL').strip()
    source_filter = request.GET.get('source', 'ALL').strip()
    uncertain_filter = request.GET.get('uncertain', 'ALL').strip()

    try:
        page_size = int(request.GET.get('page_size', 25))
        if page_size not in (10, 25, 50, 100):
            page_size = 25
    except (ValueError, TypeError):
        page_size = 25

    filtered_endpoints = endpoints_all.select_related('risk').prefetch_related('evidence_items')

    if search_query:
        filtered_endpoints = filtered_endpoints.filter(
            Q(path__icontains=search_query) | Q(url__icontains=search_query)
        )
    if lifecycle_filter != 'ALL' and lifecycle_filter:
        filtered_endpoints = filtered_endpoints.filter(risk__lifecycle_category=lifecycle_filter)
    if hostname_filter != 'ALL' and hostname_filter:
        filtered_endpoints = filtered_endpoints.filter(
            Q(url__icontains=hostname_filter) | Q(scan__domain__icontains=hostname_filter)
        )
    if method_filter != 'ALL' and method_filter:
        filtered_endpoints = filtered_endpoints.filter(http_method__iexact=method_filter)
    if activity_filter in ('VERIFIED_ACTIVE', 'ACTIVE'):
        filtered_endpoints = filtered_endpoints.filter(is_active=True)
    elif activity_filter in ('VERIFIED_INACTIVE', 'INACTIVE'):
        filtered_endpoints = filtered_endpoints.filter(is_active=False)
    elif activity_filter in ('UNCHECKED', 'UNKNOWN'):
        filtered_endpoints = filtered_endpoints.filter(is_active__isnull=True)

    if inventory_filter == 'MATCHED':
        filtered_endpoints = filtered_endpoints.filter(risk__lifecycle_category='REGISTERED_API')
    elif inventory_filter == 'UNLISTED':
        filtered_endpoints = filtered_endpoints.filter(risk__lifecycle_category='SHADOW_API')
    elif inventory_filter == 'DEPRECATED':
        filtered_endpoints = filtered_endpoints.filter(risk__lifecycle_category='ZOMBIE_API')
    elif inventory_filter in ('INCOMPLETE', 'UNAVAILABLE'):
        filtered_endpoints = filtered_endpoints.filter(risk__lifecycle_category='UNVERIFIED_CANDIDATE')

    if risk_filter != 'ALL' and risk_filter:
        filtered_endpoints = filtered_endpoints.filter(risk__risk_level=risk_filter)
    if quality_filter == 'HIGH':
        filtered_endpoints = filtered_endpoints.filter(risk__evidence_quality_score__gte=0.70)
    elif quality_filter == 'MEDIUM':
        filtered_endpoints = filtered_endpoints.filter(
            risk__evidence_quality_score__gte=0.40, risk__evidence_quality_score__lt=0.70
        )
    elif quality_filter == 'LOW':
        filtered_endpoints = filtered_endpoints.filter(risk__evidence_quality_score__lt=0.40)
    if source_filter != 'ALL' and source_filter:
        filtered_endpoints = filtered_endpoints.filter(
            Q(source=source_filter) | Q(evidence_items__source_type=source_filter)
        ).distinct()
    if uncertain_filter == 'HIGH_CONFLICT':
        filtered_endpoints = filtered_endpoints.filter(risk__ds_conflict_k__gte=0.40)
    elif uncertain_filter == 'UNCERTAIN':
        filtered_endpoints = filtered_endpoints.filter(
            Q(risk__lifecycle_category='UNVERIFIED_CANDIDATE') | Q(risk__ds_uncertainty__gte=0.40)
        )

    # Order endpoints
    filtered_endpoints = filtered_endpoints.order_by('-risk__risk_score', '-discovered_at')

    # Construct URL-encoded filter query string for pagination & export links
    filter_dict = {}
    if search_query:
        filter_dict['search'] = search_query
    if lifecycle_filter != 'ALL' and lifecycle_filter:
        filter_dict['lifecycle'] = lifecycle_filter
    if hostname_filter != 'ALL' and hostname_filter:
        filter_dict['hostname'] = hostname_filter
    if method_filter != 'ALL' and method_filter:
        filter_dict['method'] = method_filter
    if activity_filter != 'ALL' and activity_filter:
        filter_dict['activity'] = activity_filter
    if inventory_filter != 'ALL' and inventory_filter:
        filter_dict['inventory'] = inventory_filter
    if risk_filter != 'ALL' and risk_filter:
        filter_dict['risk'] = risk_filter
    if quality_filter != 'ALL' and quality_filter:
        filter_dict['quality'] = quality_filter
    if source_filter != 'ALL' and source_filter:
        filter_dict['source'] = source_filter
    if uncertain_filter != 'ALL' and uncertain_filter:
        filter_dict['uncertain'] = uncertain_filter
    if page_size != 25:
        filter_dict['page_size'] = str(page_size)

    encoded_params = urlencode(filter_dict)
    filter_params = ('&' + encoded_params) if encoded_params else ''

    paginator = Paginator(filtered_endpoints, page_size)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    # Attach in-memory redacted path/URL display attributes & safe HTTP/HTTPS href fields without mutating DB rows
    for ep_item in page_obj.object_list:
        ep_item.safe_path = redact_endpoint_url_or_path(ep_item.path)
        ep_item.safe_full_url = redact_endpoint_url_or_path(ep_item.full_url)
        safe_evs = []
        for ev in ep_item.evidence_items.all():
            red_url = redact_endpoint_url_or_path(ev.source_url or '')
            safe_href = red_url if red_url.lower().startswith(('http://', 'https://')) else ''
            safe_evs.append({
                'source_type': ev.source_type,
                'evidence_type': ev.evidence_type,
                'observed_at': ev.observed_at,
                'collected_at': ev.collected_at,
                'verification_status': ev.verification_status,
                'quality_scores': ev.quality_scores,
                'safe_source_url': red_url,
                'safe_href': safe_href,
                'safe_notes': redact_secrets_in_text(ev.notes or ''),
            })
        ep_item.safe_evidence_rows = safe_evs

    context = {
        'scan': scan,
        'endpoints': page_obj,
        'page_obj': page_obj,
        'assessments': assessments_all,
        'total_endpoints': total_endpoints,
        'critical_count': critical_count,
        'high_count': high_count,
        'medium_count': medium_count,
        'low_count': low_count,
        'wayback_count': wayback_count,
        'js_count': js_count,
        'ct_count': ct_count,
        # Lifecycle stats
        'registered_count': registered_count,
        'shadow_count': shadow_count,
        'zombie_count': zombie_count,
        'candidate_count': candidate_count,
        'high_conflict_count': high_conflict_count,
        # Phase 2.3-C Overview metrics
        'incomplete_inventory_count': incomplete_inventory_count,
        'insufficient_activity_count': insufficient_activity_count,
        'conflicting_temporal_count': conflicting_temporal_count,
        'latest_reconciliation_status': latest_reconciliation_status,
        'latest_reconciliation_timestamp': latest_reconciliation_timestamp,
        # Diagnostic breakdown
        'verified_active_count': verified_active_count,
        'awaiting_verification_count': awaiting_verification_count,
        'verified_inactive_count': verified_inactive_count,
        'matching_approved_inventory_count': matching_approved_inventory_count,
        'unmatched_active_count': unmatched_active_count,
        'manual_review_count': manual_review_count,
        'has_inventory_baseline': has_inventory_baseline,
        'domain_inventories': domain_inventories,
        # Semester 3 stats
        'log_entries_count': log_entries_count,
        'anomaly_count': anomaly_count,
        'owasp_count': owasp_count,
        'ai_reports_count': ai_reports_count,
        # Active filter values
        'search_query': search_query,
        'filter_params': filter_params,
        'risk_filter': risk_filter,
        'source_filter': source_filter,
        'lifecycle_filter': lifecycle_filter,
        'hostname_filter': hostname_filter,
        'method_filter': method_filter,
        'activity_filter': activity_filter,
        'inventory_filter': inventory_filter,
        'verification_filter': verification_filter,
        'quality_filter': quality_filter,
        'uncertain_filter': uncertain_filter,
        'page_size': page_size,
    }
    return render(request, 'dashboard.html', context)

def about(request):
    """About page - explains the tool, methodology, and legal disclaimer."""
    return render(request, 'about.html')


@login_required
def upload_logs(request):
    """Upload server access log files for validated passive analysis and reconciliation."""
    response_status = 200
    if request.method == 'POST':
        form = LogUploadForm(request.POST, request.FILES)
        if form.is_valid():
            log_file = form.cleaned_data['log_file']
            domain_input = form.cleaned_data.get('domain') or ''
            scan_id = form.cleaned_data.get('scan_id')

            if not domain_input and scan_id is None:
                raw_name = getattr(log_file, 'name', '') or ''
                label = re.sub(r'\.(log|txt|gz)$', '', raw_name, flags=re.IGNORECASE).strip()
                domain_input = label or 'uploaded-log'

            try:
                result = EvidencePipelineService.ingest_upload(
                    user=request.user,
                    connector_id='server_log',
                    raw_input=log_file,
                    scan_id=scan_id,
                    domain=domain_input,
                )
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse(result.to_dict(), status=200)

                messages.success(
                    request,
                    f'Accepted {result.accepted_count} log entries '
                    f'({result.rejected_count} rejected, {result.unsupported_count} unverified/unsupported, '
                    f'{result.duplicate_count} duplicates skipped). Lifecycle & risk analysis ready!'
                )
                return redirect('scanner:traffic_flow', scan_id=result.scan_id)
            except AuthorizationError:
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse({'success': False, 'error': 'Unauthorized or non-existent target scan.'}, status=403)
                messages.error(request, 'Unauthorized or non-existent target scan.')
                response_status = 403
            except (ConnectorException, ValueError) as exc:
                safe_msg = sanitize_pipeline_error(str(exc))
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse({'success': False, 'error': safe_msg}, status=400)
                messages.error(request, f'Log upload rejected: {safe_msg}')
                response_status = 400
            except Exception:
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse({'success': False, 'error': 'Unexpected failure processing log file.'}, status=500)
                messages.error(request, 'Failed to process uploaded log file safely.')
                response_status = 500
        else:
            response_status = 400
            if request.headers.get('Accept') == 'application/json':
                return JsonResponse({'success': False, 'errors': form.errors}, status=400)
    else:
        form = LogUploadForm()

    # Recent uploads: scans owned by user that have log entries
    recent_uploads = []
    scans_with_logs = ScanTarget.objects.filter(
        user=request.user,
        log_entries__isnull=False
    ).distinct().order_by('-started_at')[:5]

    for s in scans_with_logs:
        log_count = ServerLogEntry.objects.filter(scan=s).count()
        recent_uploads.append({
            'id': s.id,
            'domain': s.domain,
            'log_count': log_count,
            'uploaded_at': s.started_at.strftime('%Y-%m-%d %H:%M'),
        })

    context = {
        'form': form,
        'recent_uploads': recent_uploads,
    }
    return render(request, 'upload_logs.html', context, status=response_status)


@login_required
@require_POST
def upload_connector_evidence(request):
    """
    Upload HAR, PCAP, DNS, CT, JavaScript, HTML, or Server Log evidence into the
    end-to-end Correlation -> Risk -> Fusion -> Lifecycle Reconciliation pipeline.
    """
    files_data = request.FILES.copy()
    if 'evidence_file' not in files_data and 'file' in files_data:
        files_data['evidence_file'] = files_data['file']

    form = ConnectorUploadForm(request.POST, files_data)
    if not form.is_valid():
        return JsonResponse({'success': False, 'errors': form.errors}, status=400)

    connector_type = form.cleaned_data['connector_type']
    evidence_file = form.cleaned_data['evidence_file']
    scan_id = form.cleaned_data.get('scan_id')
    domain_input = form.cleaned_data.get('domain') or ''
    submission_token = form.cleaned_data.get('submission_token') or ''

    try:
        result = EvidencePipelineService.ingest_upload(
            user=request.user,
            connector_id=connector_type,
            raw_input=evidence_file,
            scan_id=scan_id,
            domain=domain_input,
            submission_token=submission_token,
        )
        return JsonResponse(result.to_dict(), status=200)
    except AuthorizationError:
        return JsonResponse({'success': False, 'error': 'Unauthorized or non-existent target scan.'}, status=403)
    except (ConnectorException, ValueError) as exc:
        return JsonResponse({'success': False, 'error': sanitize_pipeline_error(str(exc))}, status=400)
    except Exception:
        return JsonResponse({'success': False, 'error': 'Unexpected failure processing evidence upload.'}, status=500)


@login_required
def upload_evidence(request):
    """
    Dedicated UI dashboard for uploading HAR, PCAP/PCAPNG, DNS, CT, JS, HTML, or Server Log
    evidence into new or existing owned scans via EvidencePipelineService.
    """
    user_scans = ScanTarget.objects.filter(user=request.user).order_by('-started_at')[:25]
    upload_result = None
    error_message = ''
    response_status = 200

    preselected_scan_id = request.GET.get('scan_id') or request.POST.get('scan_id')
    if preselected_scan_id and not str(preselected_scan_id).isdigit():
        preselected_scan_id = None

    if request.method == 'POST':
        files_data = request.FILES.copy()
        if 'evidence_file' not in files_data and 'file' in files_data:
            files_data['evidence_file'] = files_data['file']

        form = ConnectorUploadForm(request.POST, files_data)
        if form.is_valid():
            connector_type = form.cleaned_data['connector_type']
            evidence_file = form.cleaned_data['evidence_file']
            scan_id = form.cleaned_data.get('scan_id')
            domain_input = form.cleaned_data.get('domain') or ''
            submission_token = form.cleaned_data.get('submission_token') or ''

            try:
                result = EvidencePipelineService.ingest_upload(
                    user=request.user,
                    connector_id=connector_type,
                    raw_input=evidence_file,
                    scan_id=scan_id,
                    domain=domain_input,
                    submission_token=submission_token,
                )
                upload_result = result.to_dict()
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse(upload_result, status=200)
                messages.success(
                    request,
                    f"Processed {result.connector_id} upload: {result.accepted_count} accepted, "
                    f"{result.rejected_count} rejected, {result.duplicate_count} duplicates skipped."
                )
            except AuthorizationError:
                error_message = 'Unauthorized or non-existent target scan.'
                response_status = 403
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse({'success': False, 'error': error_message}, status=403)
                messages.error(request, error_message)
            except (ConnectorException, ValueError) as exc:
                error_message = sanitize_pipeline_error(str(exc))
                response_status = 400
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse({'success': False, 'error': error_message}, status=400)
                messages.error(request, f"Evidence upload rejected: {error_message}")
            except Exception:
                error_message = 'Unexpected failure processing evidence upload.'
                response_status = 500
                if request.headers.get('Accept') == 'application/json':
                    return JsonResponse({'success': False, 'error': error_message}, status=500)
                messages.error(request, error_message)
        else:
            response_status = 400
            if request.headers.get('Accept') == 'application/json':
                return JsonResponse({'success': False, 'errors': form.errors}, status=400)
            error_message = 'Please correct the highlighted upload validation errors.'
    else:
        initial = {}
        if preselected_scan_id:
            initial['scan_id'] = int(preselected_scan_id)
        form = ConnectorUploadForm(initial=initial)

    recent_evidence_scans = (
        ScanTarget.objects.filter(user=request.user, evidence_records__isnull=False)
        .annotate(ev_count=Count('evidence_records'))
        .distinct()
        .order_by('-started_at')[:8]
    )

    context = {
        'form': form,
        'user_scans': user_scans,
        'preselected_scan_id': int(preselected_scan_id) if preselected_scan_id else None,
        'upload_result': upload_result,
        'error_message': error_message,
        'submission_token': uuid.uuid4().hex,
        'recent_evidence_scans': recent_evidence_scans,
    }
    return render(request, 'upload_evidence.html', context, status=response_status)


@login_required
def traffic_flow(request, scan_id):
    """Active Traffic Flow & Analytics dashboard for server logs."""
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    log_entries = ServerLogEntry.objects.filter(scan=scan)

    # Filter by search query
    query = request.GET.get('q', '').strip()
    if query:
        log_entries = log_entries.filter(
            Q(ip_address__icontains=query) | Q(path__icontains=query) | Q(user_agent__icontains=query)
        )

    # Filter by status code category
    status_filter = request.GET.get('status', '')
    if status_filter == '2xx':
        log_entries = log_entries.filter(status_code__gte=200, status_code__lt=300)
    elif status_filter == '3xx':
        log_entries = log_entries.filter(status_code__gte=300, status_code__lt=400)
    elif status_filter == '4xx':
        log_entries = log_entries.filter(status_code__gte=400, status_code__lt=500)
    elif status_filter == '5xx':
        log_entries = log_entries.filter(status_code__gte=500)

    # Order chronological descending for stream
    log_entries_stream = log_entries.order_by('-timestamp', '-created_at')

    # Total unfiltered metrics
    all_logs = ServerLogEntry.objects.filter(scan=scan)
    total_requests = all_logs.count()
    unique_ips = all_logs.values('ip_address').distinct().count()
    unique_paths = all_logs.values('path').distinct().count()
    error_count = all_logs.filter(status_code__gte=400).count()
    error_rate = round((error_count / total_requests * 100), 1) if total_requests else 0.0

    # Status distributions
    status_2xx = all_logs.filter(status_code__gte=200, status_code__lt=300).count()
    status_3xx = all_logs.filter(status_code__gte=300, status_code__lt=400).count()
    status_4xx = all_logs.filter(status_code__gte=400, status_code__lt=500).count()
    status_5xx = all_logs.filter(status_code__gte=500).count()

    # Method distributions
    method_get = all_logs.filter(http_method='GET').count()
    method_post = all_logs.filter(http_method='POST').count()
    method_put = all_logs.filter(http_method='PUT').count()
    method_delete = all_logs.filter(http_method='DELETE').count()
    method_other = total_requests - (method_get + method_post + method_put + method_delete)

    # Top 10 Active Client IPs
    top_ips = list(all_logs.values('ip_address').annotate(
        req_count=Count('id'),
        err_count=Count('id', filter=Q(status_code__gte=400)),
        auth_err_count=Count('id', filter=Q(status_code__in=[401, 403]))
    ).order_by('-req_count')[:10])

    # Top 10 Requested Paths
    top_paths = list(all_logs.values('path', 'http_method').annotate(
        req_count=Count('id'),
        avg_size=Avg('response_size')
    ).order_by('-req_count')[:10])

    # Hourly traffic distribution (0 to 23 hours)
    hourly_traffic = [0] * 24
    hourly_errors = [0] * 24
    for entry in all_logs.values('timestamp', 'status_code'):
        if entry['timestamp']:
            hr = entry['timestamp'].hour
            hourly_traffic[hr] += 1
            if entry['status_code'] >= 400:
                hourly_errors[hr] += 1

    # Check for anomalies from RiskAssessment
    anomaly_count = RiskAssessment.objects.filter(scan=scan, is_anomaly=True).count()

    # Pagination for log stream table (50 per page)
    paginator = Paginator(log_entries_stream, 50)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    context = {
        'scan': scan,
        'page_obj': page_obj,
        'log_entries': page_obj,
        'total_requests': total_requests,
        'unique_ips': unique_ips,
        'unique_paths': unique_paths,
        'error_count': error_count,
        'error_rate': error_rate,
        'status_2xx': status_2xx,
        'status_3xx': status_3xx,
        'status_4xx': status_4xx,
        'status_5xx': status_5xx,
        'method_get': method_get,
        'method_post': method_post,
        'method_put': method_put,
        'method_delete': method_delete,
        'method_other': method_other,
        'top_ips': top_ips,
        'top_paths': top_paths,
        'hourly_traffic': hourly_traffic,
        'hourly_errors': hourly_errors,
        'anomaly_count': anomaly_count,
        'query': query,
        'status_filter': status_filter,
    }
    return render(request, 'traffic_flow.html', context)



@login_required
def scan_history(request):
    """Lists all previous scans for the logged-in user with optional filters."""
    scans = ScanTarget.objects.filter(user=request.user)

    # Filter by status
    status_filter = request.GET.get('status', '')
    if status_filter and status_filter in dict(ScanTarget.STATUS_CHOICES):
        scans = scans.filter(status=status_filter)

    # Search by domain
    domain_query = request.GET.get('q', '').strip()
    if domain_query:
        scans = scans.filter(domain__icontains=domain_query)

    scans = scans.annotate(log_count=Count('log_entries')).order_by('-started_at')

    # Pagination — 10 scans per page
    paginator = Paginator(scans, 10)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    context = {
        'scans': page_obj,
        'page_obj': page_obj,
        'status_filter': status_filter,
        'domain_query': domain_query,
        'status_choices': ScanTarget.STATUS_CHOICES,
    }
    return render(request, 'history.html', context)


@login_required
@require_POST
def stop_scan(request, scan_id):
    """
    API endpoint to stop a running scan.
    Sets the scan status to 'stopped' so the orchestrator will halt
    at the next phase checkpoint.
    Requires authentication and verifies scan ownership.
    """
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)

    if scan.status not in ('pending', 'scanning'):
        return JsonResponse({
            'success': False,
            'message': f'Cannot stop scan with status: {scan.status}',
        }, status=400)

    scan.status = 'stopped'
    scan.completed_at = timezone.now()
    scan.save()

    ScanLog.objects.create(
        scan=scan,
        module='orchestrator',
        level='WARNING',
        message='Scan stop requested by user.'
    )

    return JsonResponse({
        'success': True,
        'message': 'Scan stop signal sent. The scan will halt at the next phase checkpoint.',
    })


@login_required
@require_POST
def delete_scan(request, scan_id):
    """
    Delete a scan and all its related data (endpoints, assessments, logs).
    Requires authentication and verifies scan ownership.
    """
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)

    # Don't allow deleting active scans
    if scan.status in ('pending', 'scanning'):
        messages.warning(request, 'Cannot delete a scan that is still in progress. Stop it first.')
        return redirect('scanner:scan_history')

    domain = scan.domain
    scan.delete()  # Cascades to endpoints, assessments, and logs
    messages.success(request, f'Scan for {domain} has been deleted.')
    return redirect('scanner:scan_history')


@login_required
def download_report(request, scan_id):
    """Generate and serve a PDF scan report using reportlab.
    
    All discovered endpoints are included across multiple pages with
    automatic page breaks. Includes AI confidence, OWASP, and anomaly data.
    """
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    endpoints = DiscoveredEndpoint.objects.filter(scan=scan).select_related('risk')
    assessments = RiskAssessment.objects.filter(scan=scan)

    # Stats
    total_endpoints = endpoints.count()
    critical_count = assessments.filter(risk_level='CRITICAL').count()
    high_count = assessments.filter(risk_level='HIGH').count()
    medium_count = assessments.filter(risk_level='MEDIUM').count()
    low_count = assessments.filter(risk_level='LOW').count()
    anomaly_count = assessments.filter(is_anomaly=True).count()
    owasp_count = assessments.exclude(owasp_category='').exclude(owasp_category__isnull=True).count()
    log_count = ServerLogEntry.objects.filter(scan=scan).count()

    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            HRFlowable, PageBreak
        )
        from reportlab.lib.enums import TA_CENTER
    except ImportError:
        return HttpResponse(
            'reportlab is not installed. Run: pip install reportlab',
            status=500, content_type='text/plain'
        )

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        topMargin=30*mm, bottomMargin=25*mm,
        leftMargin=15*mm, rightMargin=15*mm
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle', parent=styles['Title'],
        fontSize=24, spaceAfter=6, textColor=colors.HexColor('#1a1a2e'),
        fontName='Helvetica-Bold'
    )
    subtitle_style = ParagraphStyle(
        'CustomSubtitle', parent=styles['Normal'],
        fontSize=12, spaceAfter=20, textColor=colors.HexColor('#6366f1'),
        fontName='Helvetica'
    )
    heading_style = ParagraphStyle(
        'CustomHeading', parent=styles['Heading2'],
        fontSize=14, spaceBefore=20, spaceAfter=10,
        textColor=colors.HexColor('#1a1a2e'), fontName='Helvetica-Bold'
    )
    body_style = ParagraphStyle(
        'CustomBody', parent=styles['Normal'],
        fontSize=10, spaceAfter=6, textColor=colors.HexColor('#333333'),
        fontName='Helvetica'
    )
    # Small style for table cell content wrapping
    cell_style = ParagraphStyle(
        'CellStyle', parent=styles['Normal'],
        fontSize=7, leading=9, textColor=colors.HexColor('#333333'),
        fontName='Helvetica'
    )
    cell_style_bold = ParagraphStyle(
        'CellStyleBold', parent=cell_style,
        fontName='Helvetica-Bold'
    )

    elements = []

    # ── Cover / Title ──
    elements.append(Spacer(1, 40))
    elements.append(Paragraph('ShadowHunter', title_style))
    elements.append(Paragraph('Shadow API Discovery &amp; Risk Assessment Report', subtitle_style))
    elements.append(HRFlowable(
        width='100%', thickness=2,
        color=colors.HexColor('#6366f1'), spaceAfter=20
    ))

    # Scan metadata
    meta_data = [
        ['Target Domain', scan.domain],
        ['Scan Status', scan.get_status_display()],
        ['Started At', scan.started_at.strftime('%Y-%m-%d %H:%M:%S') if scan.started_at else 'N/A'],
        ['Completed At', scan.completed_at.strftime('%Y-%m-%d %H:%M:%S') if scan.completed_at else 'N/A'],
        ['Scanned By', scan.user.username if scan.user else 'N/A'],
    ]
    meta_table = Table(meta_data, colWidths=[120, 400])
    meta_table.setStyle(TableStyle([
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#555555')),
        ('TEXTCOLOR', (1, 0), (1, -1), colors.HexColor('#1a1a2e')),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
        ('ALIGN', (1, 0), (1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 20))

    # ── Executive Summary ──
    elements.append(Paragraph('Executive Summary', heading_style))

    summary_data = [
        ['Metric', 'Value'],
        ['Total Endpoints Discovered', str(total_endpoints)],
        ['Critical Risk', str(critical_count)],
        ['High Risk', str(high_count)],
        ['Medium Risk', str(medium_count)],
        ['Low Risk', str(low_count)],
        ['AI Anomalies Detected', str(anomaly_count)],
        ['OWASP Categories Flagged', str(owasp_count)],
        ['Server Log Entries Analyzed', str(log_count)],
    ]
    summary_table = Table(summary_data, colWidths=[280, 240])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#6366f1')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f8ff')]),
        ('ALIGN', (1, 0), (1, -1), 'CENTER'),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    # ── Discovered Endpoints (ALL — automatic page breaks) ──
    if endpoints.exists():
        elements.append(PageBreak())
        elements.append(Paragraph(
            f'Discovered Endpoints ({total_endpoints} Total)',
            heading_style
        ))
        elements.append(Paragraph(
            'All discovered API endpoints with risk levels, AI confidence scores, '
            'OWASP classifications, and anomaly indicators.',
            body_style
        ))
        elements.append(Spacer(1, 8))

        # Column widths for A4 with 15mm margins each side = 180mm usable
        # #(20) Path(155) Method(35) Source(45) Risk(35) Score(30) Conf(30) OWASP(75) Anomaly(35)
        col_widths = [20, 130, 30, 42, 33, 28, 28, 100, 30]

        ep_header = [
            Paragraph('<b>#</b>', cell_style_bold),
            Paragraph('<b>Endpoint Path</b>', cell_style_bold),
            Paragraph('<b>Method</b>', cell_style_bold),
            Paragraph('<b>Source</b>', cell_style_bold),
            Paragraph('<b>Risk</b>', cell_style_bold),
            Paragraph('<b>Score</b>', cell_style_bold),
            Paragraph('<b>Conf%</b>', cell_style_bold),
            Paragraph('<b>OWASP Category</b>', cell_style_bold),
            Paragraph('<b>Anom.</b>', cell_style_bold),
        ]

        # Build rows in chunks to allow reportlab to page-break properly
        ep_data = [ep_header]

        for idx, ep in enumerate(endpoints.iterator(), 1):
            risk_level = '—'
            risk_score = '—'
            confidence = '—'
            owasp_cat = '—'
            is_anomaly = ''
            try:
                if hasattr(ep, 'risk') and ep.risk:
                    risk_level = ep.risk.risk_level or '—'
                    risk_score = f'{ep.risk.risk_score:.1f}' if ep.risk.risk_score else '—'
                    
                    confidence = f'{ep.risk.confidence_score:.0f}%' if ep.risk.confidence_score is not None else '—'
                    if ep.risk.confidence_score is not None and ep.risk.confidence_score < 15 and risk_level in ['HIGH', 'MEDIUM']:
                        confidence += '<br/><font size="5" color="#666666">(low confidence &mdash; single-source, no traffic corroboration)</font>'
                        
                    owasp_cat = ep.risk.owasp_category or '—'
                    if ep.risk.owasp_inferred and owasp_cat != '—':
                        owasp_cat += ' (inferred)'
                    is_anomaly = '⚠ YES' if ep.risk.is_anomaly else ''
            except RiskAssessment.DoesNotExist:
                pass

            path_display = ep.path if len(ep.path) <= 55 else ep.path[:52] + '...'

            ep_data.append([
                Paragraph(str(idx), cell_style),
                Paragraph(xml_escape(path_display), cell_style),
                Paragraph(xml_escape(ep.http_method or '—'), cell_style),
                Paragraph(xml_escape(ep.get_source_display() if hasattr(ep, 'get_source_display') else (ep.source or '—')), cell_style),
                Paragraph(xml_escape(risk_level), cell_style_bold),
                Paragraph(xml_escape(risk_score), cell_style),
                Paragraph(confidence, cell_style),
                Paragraph(xml_escape(owasp_cat), cell_style),
                Paragraph(xml_escape(is_anomaly), cell_style_bold),
            ])

        # Use repeatRows=1 so the header repeats on each page
        ep_table = Table(ep_data, colWidths=col_widths, repeatRows=1)

        # Color-code risk level cells
        table_styles = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.white),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('FONTSIZE', (0, 0), (-1, -1), 7),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#dddddd')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f5f5ff')]),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (2, 0), (2, -1), 'CENTER'),
            ('ALIGN', (4, 0), (8, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]

        # Highlight critical/high risk rows
        for row_idx in range(1, len(ep_data)):
            try:
                _ = ep_data[row_idx][4].text if hasattr(ep_data[row_idx][4], 'text') else ''
            except Exception:
                pass
            if 'CRITICAL' in str(ep_data[row_idx][4]):
                table_styles.append(('BACKGROUND', (4, row_idx), (4, row_idx), colors.HexColor('#fee2e2')))
                table_styles.append(('TEXTCOLOR', (4, row_idx), (4, row_idx), colors.HexColor('#dc2626')))
            elif 'HIGH' in str(ep_data[row_idx][4]):
                table_styles.append(('BACKGROUND', (4, row_idx), (4, row_idx), colors.HexColor('#ffedd5')))
                table_styles.append(('TEXTCOLOR', (4, row_idx), (4, row_idx), colors.HexColor('#ea580c')))

        ep_table.setStyle(TableStyle(table_styles))
        elements.append(ep_table)

    # ── AI Threat Reports Section ──
    ai_reports = assessments.exclude(ai_threat_report='').exclude(ai_threat_report__isnull=True)
    if ai_reports.exists():
        elements.append(PageBreak())
        elements.append(Paragraph('AI SOC Threat Reports (Gemini AI)', heading_style))
        elements.append(Paragraph(
            'Detailed threat analysis generated by the Gemini AI for high-risk and anomalous endpoints.',
            body_style
        ))
        elements.append(Spacer(1, 10))

        for ra in ai_reports.select_related('endpoint'):
            ep = ra.endpoint
            elements.append(Paragraph(
                f'<b>Endpoint:</b> {xml_escape(ep.path or "")} ({xml_escape(ep.http_method or "GET")}) — '
                f'<b>Risk:</b> {xml_escape(ra.risk_level or "")} | <b>Score:</b> {ra.risk_score:.1f}',
                ParagraphStyle('ReportHeader', parent=body_style,
                               fontSize=10, fontName='Helvetica-Bold',
                               textColor=colors.HexColor('#1a1a2e'),
                               spaceBefore=12, spaceAfter=4)
            ))
            if ra.owasp_category:
                elements.append(Paragraph(
                    f'<b>OWASP:</b> {xml_escape(ra.owasp_category)}',
                    ParagraphStyle('OWASP', parent=body_style,
                                   fontSize=9, textColor=colors.HexColor('#6366f1'))
                ))
            # Escape dynamic LLM text before converting newlines to <br/> for ReportLab XML parser
            report_text = xml_escape(ra.ai_threat_report or '').replace('\n', '<br/>')
            elements.append(Paragraph(
                report_text,
                ParagraphStyle('ReportBody', parent=body_style,
                               fontSize=8.5, leading=11,
                               textColor=colors.HexColor('#444444'),
                               leftIndent=10, spaceAfter=10)
            ))
            elements.append(HRFlowable(
                width='100%', thickness=0.5,
                color=colors.HexColor('#e0e0e0'), spaceAfter=6
            ))

    # ── Footer note ──
    elements.append(Spacer(1, 30))
    elements.append(HRFlowable(
        width='100%', thickness=1,
        color=colors.HexColor('#cccccc'), spaceAfter=10
    ))
    elements.append(Paragraph(
        'Generated by ShadowHunter — Shadow API Discovery &amp; Risk Assessment Tool',
        ParagraphStyle(
            'Footer', parent=styles['Normal'],
            fontSize=8, textColor=colors.HexColor('#999999'),
            alignment=TA_CENTER
        )
    ))
    elements.append(Paragraph(
        f'Report generated on {timezone.now().strftime("%Y-%m-%d %H:%M:%S")}',
        ParagraphStyle(
            'FooterDate', parent=styles['Normal'],
            fontSize=8, textColor=colors.HexColor('#999999'),
            alignment=TA_CENTER
        )
    ))

    doc.build(elements)
    buffer.seek(0)

    started_str = scan.started_at.strftime("%Y%m%d") if scan.started_at else 'unknown'
    safe_domain = re.sub(r'[^A-Za-z0-9._-]+', '_', str(scan.domain or 'scan')).strip('._-') or 'scan'
    filename = f'ShadowHunter_Report_{safe_domain}_{started_str}.pdf'
    response = HttpResponse(buffer, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response

# ═══════════════════════════════════════════════════
# API Inventory Governance & Specification Views
# ═══════════════════════════════════════════════════

@login_required
def inventory_list(request):
    """Lists all imported API inventories: personal for normal users, personal + unowned baselines for admins."""
    if request.user.is_staff or request.user.is_superuser:
        inventories = ApiInventory.objects.filter(
            Q(user=request.user) | Q(user__isnull=True)
        ).order_by('-imported_at')
    else:
        inventories = ApiInventory.objects.filter(
            user=request.user
        ).order_by('-imported_at')
    return render(request, 'inventory/list.html', {'inventories': inventories})


@login_required
def inventory_upload(request):
    """Form and endpoint to import an OpenAPI / Swagger specification from JSON/YAML file or raw text."""
    from .modules.endpoint_classifier import import_inventory_from_raw

    scan_id = request.GET.get('scan_id') or request.POST.get('scan_id')
    linked_scan = None
    if scan_id:
        linked_scan = ScanTarget.objects.filter(id=scan_id, user=request.user).first()

    default_domain = linked_scan.domain if linked_scan else ''

    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        version_override = request.POST.get('version', '').strip()
        target_domain = request.POST.get('target_domain', '').strip() or default_domain
        raw_content = request.POST.get('raw_content', '').strip()

        uploaded_file = request.FILES.get('spec_file')
        if uploaded_file:
            if getattr(uploaded_file, 'size', 0) > DEFAULT_MAX_FILE_SIZE_BYTES:
                messages.error(request, "Uploaded specification exceeds maximum size limit of 50 MB.")
                return render(request, 'inventory/upload.html', {
                    'linked_scan': linked_scan,
                    'default_domain': default_domain,
                    'target_domain': target_domain,
                    'name': name,
                    'version': version_override,
                }, status=400)
            try:
                raw_bytes = uploaded_file.read()
                if b'\x00' in raw_bytes:
                    messages.error(request, "Unsupported binary content detected in uploaded specification.")
                    return render(request, 'inventory/upload.html', {
                        'linked_scan': linked_scan,
                        'default_domain': default_domain,
                        'target_domain': target_domain,
                        'name': name,
                        'version': version_override,
                    }, status=400)
                raw_content = raw_bytes.decode('utf-8', errors='replace')
                if not name:
                    name = uploaded_file.name
            except Exception as e:
                messages.error(request, f"Failed to read uploaded file: {sanitize_pipeline_error(str(e))}")
                return render(request, 'inventory/upload.html', {
                    'linked_scan': linked_scan,
                    'default_domain': default_domain,
                    'target_domain': target_domain,
                    'name': name,
                    'version': version_override,
                }, status=400)

        if not raw_content:
            messages.error(request, "Please provide an OpenAPI / Swagger specification via file upload or raw text.")
            return render(request, 'inventory/upload.html', {
                'linked_scan': linked_scan,
                'default_domain': default_domain,
                'target_domain': target_domain,
                'name': name,
                'version': version_override,
            })

        inv, err = import_inventory_from_raw(
            raw_content=raw_content,
            inventory_name=name or 'API Specification',
            target_domain=target_domain,
            scan=linked_scan,
            version_override=version_override,
            user=request.user
        )

        if err:
            messages.error(request, f"Specification import error: {err}")
            return render(request, 'inventory/upload.html', {
                'linked_scan': linked_scan,
                'default_domain': default_domain,
                'raw_content': raw_content,
                'name': name,
                'target_domain': target_domain
            })

        messages.success(
            request,
            f"Successfully imported specification '{inv.name}' (v{inv.version}) with {inv.endpoint_count} endpoints."
        )

        # If linked to a scan, offer direct reclassification
        reclassify_now = request.POST.get('reclassify_now') == '1'
        if linked_scan and reclassify_now:
            from .modules.endpoint_classifier import reclassify_scan_endpoints
            counts = reclassify_scan_endpoints(linked_scan)
            messages.success(
                request,
                f"Scan #{linked_scan.id} automatically reclassified: {counts.get('REGISTERED_API', 0)} Registered, "
                f"{counts.get('SHADOW_API', 0)} Shadow, {counts.get('ZOMBIE_API', 0)} Zombie, "
                f"{counts.get('UNVERIFIED_CANDIDATE', 0)} Candidates."
            )
            return redirect('scanner:dashboard', scan_id=linked_scan.id)

        return redirect('scanner:inventory_detail', inventory_id=inv.id)

    return render(request, 'inventory/upload.html', {
        'linked_scan': linked_scan,
        'default_domain': default_domain,
        'target_domain': default_domain,
    })


@login_required
def inventory_detail(request, inventory_id):
    """Displays routes and metadata for a specific API inventory with IDOR protection."""
    inventory = get_object_or_404(ApiInventory, id=inventory_id)
    if inventory.user is None:
        if not (request.user.is_staff or request.user.is_superuser):
            raise Http404("You do not have permission to access this system baseline.")
    elif inventory.user != request.user:
        raise Http404("You do not have permission to access this API inventory.")
    routes = inventory.endpoints.all().order_by('path', 'http_method')

    search_q = request.GET.get('q', '').strip()
    if search_q:
        routes = routes.filter(Q(path__icontains=search_q) | Q(normalized_path__icontains=search_q) | Q(description__icontains=search_q))

    deprecated_filter = request.GET.get('deprecated')
    if deprecated_filter == '1':
        routes = routes.filter(is_deprecated=True)
    elif deprecated_filter == '0':
        routes = routes.filter(is_deprecated=False)

    paginator = Paginator(routes, 50)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    return render(request, 'inventory/detail.html', {
        'inventory': inventory,
        'page_obj': page_obj,
        'search_q': search_q,
        'deprecated_filter': deprecated_filter,
    })


@login_required
@require_POST
def inventory_delete(request, inventory_id):
    """Deletes an imported API specification and its endpoints with IDOR protection."""
    inventory = get_object_or_404(ApiInventory, id=inventory_id)
    if inventory.user is None:
        if not (request.user.is_staff or request.user.is_superuser):
            raise Http404("You do not have permission to delete this system baseline.")
    elif inventory.user != request.user:
        raise Http404("You do not have permission to delete this API inventory.")
    name = inventory.name
    inventory.delete()
    messages.success(request, f"Specification '{name}' deleted.")
    return redirect('scanner:inventory_list')


@login_required
def inventory_compare(request):
    """Compares two API inventory versions side by side and shows route differences."""
    from .modules.endpoint_classifier import compare_inventory_versions

    if request.user.is_staff or request.user.is_superuser:
        user_inventories = ApiInventory.objects.filter(
            Q(user=request.user) | Q(user__isnull=True)
        ).order_by('-imported_at')
    else:
        user_inventories = ApiInventory.objects.filter(
            user=request.user
        ).order_by('-imported_at')

    old_id = request.GET.get('old_id')
    new_id = request.GET.get('new_id')

    diff = None
    if old_id and new_id and old_id != new_id:
        old_exists = user_inventories.filter(id=old_id).exists()
        new_exists = user_inventories.filter(id=new_id).exists()
        if not (old_exists and new_exists):
            messages.error(request, "Selected inventory versions were not found or access was denied.")
        else:
            try:
                diff_result = compare_inventory_versions(int(old_id), int(new_id), user=request.user)
                if isinstance(diff_result, dict) and 'error' in diff_result:
                    messages.error(request, diff_result['error'])
                else:
                    diff = diff_result
            except Exception as e:
                messages.error(request, f"Error comparing inventories: {str(e)}")

    return render(request, 'inventory/compare.html', {
        'inventories': user_inventories,
        'old_id': int(old_id) if old_id and old_id.isdigit() else None,
        'new_id': int(new_id) if new_id and new_id.isdigit() else None,
        'diff': diff,
    })


@login_required
@require_POST
def reclassify_scan(request, scan_id):
    """Triggers lifecycle reclassification of a scan against current API inventories."""
    from .modules.endpoint_classifier import reclassify_scan_endpoints

    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    counts = reclassify_scan_endpoints(scan)
    messages.success(
        request,
        f"Reclassification complete: {counts.get('REGISTERED_API', 0)} Registered, "
        f"{counts.get('SHADOW_API', 0)} Shadow, {counts.get('ZOMBIE_API', 0)} Zombie, "
        f"{counts.get('UNVERIFIED_CANDIDATE', 0)} Candidates."
    )
    return redirect('scanner:dashboard', scan_id=scan.id)


@login_required
@require_GET
def reclassify_scan_preview(request, scan_id):
    """Returns simulated reclassification preview JSON before applying changes."""
    from .modules.endpoint_classifier import preview_reclassify_scan_endpoints

    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    preview = preview_reclassify_scan_endpoints(scan)
    return JsonResponse(preview)


@login_required
@require_GET
def endpoint_details_api(request, endpoint_id, scan_id=None):
    """
    JSON API endpoint returning complete five-section details for an endpoint:
    A: Endpoint Info, B: Lifecycle Decision & Reason Codes, C: Redacted Evidence Provenance,
    D: Comparative Fusion, E: Security Risk.
    """
    lookup = {'id': endpoint_id, 'scan__user': request.user}
    if scan_id is not None:
        lookup['scan_id'] = scan_id

    ep = get_object_or_404(
        DiscoveredEndpoint.objects.select_related('risk', 'scan').prefetch_related('evidence_items'),
        **lookup
    )
    ra = getattr(ep, 'risk', None)

    # Reconcile endpoint to obtain machine-readable reason codes & activity determination
    matcher = InventoryCorrelationMatcher.from_scan(scan=ep.scan, user=request.user)
    ep_evs = list(ep.evidence_items.all())
    engine = LifecycleReconciliationEngine(scan=ep.scan, user=request.user)
    reconciled = engine.reconcile_endpoint(
        endpoint=ep,
        evidence_records=ep_evs,
        correlation_result=None,
        matcher=matcher
    )

    # Section A: Endpoint info (centralized URL/path and metadata redaction; DB row untouched)
    verification_details = redact_evidence_metadata(getattr(ep, 'verification_details', {}) or {})
    if isinstance(verification_details, dict) and verification_details.get('redirect_url'):
        verification_details['redirect_url'] = redact_endpoint_url_or_path(verification_details['redirect_url'])

    endpoint_data = {
        'id': ep.id,
        'url': redact_endpoint_url_or_path(ep.full_url),
        'hostname': ep.hostname,
        'path': redact_endpoint_url_or_path(ep.path),
        'http_method': ep.http_method,
        'first_seen': ep.first_seen.isoformat() if ep.first_seen else None,
        'last_seen': ep.last_seen.isoformat() if ep.last_seen else None,
        'discovered_at': ep.discovered_at.isoformat() if ep.discovered_at else None,
        'is_active': ep.is_active,
        'verification_status': getattr(ep, 'verification_status', 'UNVERIFIED'),
        'verification_details': verification_details,
        'response_code': ep.response_code,
    }

    # Section B: Lifecycle decision & explainability
    lifecycle_data = {
        'category': ra.lifecycle_category if ra else reconciled.lifecycle_category,
        'explanation': redact_secrets_in_text(ra.lifecycle_explanation if (ra and ra.lifecycle_explanation) else reconciled.explanation),
        'reason_codes': reconciled.reason_codes,
        'inventory_version': getattr(ra, 'inventory_version', '') if ra else reconciled.inventory_version,
        'is_anomaly': ra.is_anomaly if ra else False,
        'is_currently_active': reconciled.is_currently_active,
        'activity_determination': reconciled.activity_determination,
        'is_in_scope': reconciled.is_in_scope,
        'scope_determination': reconciled.scope_determination,
        'inventory_coverage_status': reconciled.inventory_coverage_status,
        'matched_inventory_details': reconciled.matched_inventory_details,
        'deprecation_evidence_details': reconciled.deprecation_evidence_details,
        'conflicting_evidence': reconciled.conflicting_evidence,
        'missing_information': reconciled.missing_information,
    }

    # Section C: Redacted evidence provenance
    evidence_list = []
    for ev in ep_evs:
        evidence_list.append({
            'source_type': ev.source_type,
            'evidence_type': ev.evidence_type,
            'evidence_value': redact_secrets_in_text(ev.evidence_value),
            'source_url': redact_endpoint_url_or_path(ev.source_url),
            'source_record_id': ev.source_record_id,
            'observed_at': ev.observed_at.isoformat() if ev.observed_at else None,
            'collected_at': ev.collected_at.isoformat() if ev.collected_at else None,
            'verification_status': ev.verification_status,
            'query_status': ev.query_status,
            'quality_scores': ev.quality_scores,
            'notes': redact_secrets_in_text(ev.notes),
            'raw_metadata': redact_evidence_metadata(ev.raw_metadata),
        })

    # Section D: Comparative fusion results
    bayesian_prob = (ra.confidence_score / 100.0) if ra else 0.15
    ds_pignistic = (ra.ds_confidence_score / 100.0) if ra else 0.15
    fusion_data = {
        'bayesian': {
            'prior': 0.15,
            'p_shadow_evidence': bayesian_prob,
            'posterior_prob': ra.confidence_score if ra else 15.0,
            'log_odds': ra.bayesian_log_odds if ra else 0.0,
        },
        'dempster_shafer': {
            'betp_shadow': ds_pignistic,
            'ds_confidence_score': ra.ds_confidence_score if ra else 15.0,
            'bel_shadow': getattr(ra, 'ds_belief', 0.0) if ra else 0.0,
            'pl_shadow': getattr(ra, 'ds_plausibility', 1.0) if ra else 1.0,
            'conflict_k': ra.ds_conflict_k if ra else 0.0,
            'm_theta': ra.ds_uncertainty if ra else 0.10,
            'uncertainty_mass': ra.ds_uncertainty if ra else 0.10,
        },
        'evidence_quality_score': ra.evidence_quality_score if ra else 0.0,
        'quality_breakdown': ra.quality_breakdown if ra else {},
        'explanation': (
            "Bayesian likelihood-ratio fusion calculates cumulative posterior log-odds from observed signals, "
            "whereas Dempster-Shafer explicitly models evidential conflict K and epistemic uncertainty m(Theta), "
            "mapping to comparable pignistic probability BetP(Shadow)."
        )
    }

    # Section E: Security risk score (separated from shadow classification confidence)
    risk_data = {
        'risk_level': ra.risk_level if ra else 'LOW',
        'risk_score': ra.risk_score if ra else 0.0,
        'owasp_category': ra.owasp_category if ra else '',
        'owasp_inferred': ra.owasp_inferred if ra else False,
        'detailed_reason': redact_secrets_in_text(ra.detailed_reason) if ra else '',
        'ai_threat_report': redact_secrets_in_text(ra.ai_threat_report) if ra else '',
    }

    # Section F: Evidence Quality & Explainability (Phase 2.6-A)
    try:
        assessor = EvidenceQualityAssessor()
        quality_indicator = assessor.compute_quality_indicator(ep_evs, ep)
        dependency_res = assessor.analyze_dependencies(ep_evs)
        conflict_res = assessor.explain_conflicts_and_uncertainty(ep, ep_evs)
        freshness_res = assessor.assess_freshness(ep.last_seen, ep.first_seen, ep.source)

        evidence_quality_data = {
            'indicator_score': quality_indicator.indicator_score,
            'dimension_breakdown': quality_indicator.dimension_breakdown,
            'audit_notes': quality_indicator.audit_notes,
            'freshness': freshness_res.to_dict(),
            'dependency': dependency_res.to_dict(),
            'conflicts': conflict_res.to_dict(),
        }
    except ImproperlyConfigured:
        evidence_quality_data = {
            'indicator_score': 0.0,
            'dimension_breakdown': {},
            'audit_notes': ['Tenant token generation disabled: SECRET_KEY unconfigured or insecure.'],
            'freshness': {},
            'dependency': {},
            'conflicts': {},
        }

    return JsonResponse({
        'endpoint': endpoint_data,
        'lifecycle': lifecycle_data,
        'evidence': evidence_list,
        'fusion': fusion_data,
        'security_risk': risk_data,
        'evidence_quality': evidence_quality_data,
    })


@login_required
def endpoint_detail(request, scan_id, endpoint_id):
    """
    Dedicated Evidence Explorer detail page presenting complete 11-section breakdown:
    Canonical identity, lifecycle classification, machine-readable reason codes,
    human-readable justification, current activity evaluation, observation timeline,
    inventory matches & coverage, redacted evidence provenance, correlation relationships,
    certificate & DNS observations, historical deprecation evidence, and epistemic conflict.
    """
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    ep = get_object_or_404(
        DiscoveredEndpoint.objects.select_related('risk', 'scan').prefetch_related('evidence_items'),
        id=endpoint_id,
        scan=scan
    )
    ra = getattr(ep, 'risk', None)

    # Reconcile endpoint on-the-fly to get exact reason codes, scope, activity & correlation breakdown
    matcher = InventoryCorrelationMatcher.from_scan(scan=scan, user=request.user)
    ep_evs = list(ep.evidence_items.all())
    engine = LifecycleReconciliationEngine(scan=scan, user=request.user)
    reconciled = engine.reconcile_endpoint(
        endpoint=ep,
        evidence_records=ep_evs,
        correlation_result=None,
        matcher=matcher
    )

    # Redact evidence provenance items
    sanitized_evidence_items = []
    for ev in ep_evs:
        sanitized_evidence_items.append({
            'id': ev.id,
            'source_type': ev.source_type,
            'evidence_type': ev.evidence_type,
            'evidence_value': redact_secrets_in_text(ev.evidence_value),
            'source_url': redact_endpoint_url_or_path(ev.source_url),
            'source_record_id': ev.source_record_id,
            'observed_at': ev.observed_at,
            'collected_at': ev.collected_at,
            'verification_status': ev.verification_status,
            'query_status': ev.query_status,
            'quality_scores': ev.quality_scores,
            'notes': redact_secrets_in_text(ev.notes),
            'raw_metadata': redact_evidence_metadata(ev.raw_metadata),
        })

    # Host-level DNS & CT observations
    host_dns_evidence = EndpointEvidence.objects.filter(
        scan=scan, host__iexact=ep.hostname, source_type='dns'
    ).order_by('-collected_at')[:10]
    host_ct_evidence = EndpointEvidence.objects.filter(
        scan=scan, host__iexact=ep.hostname, source_type='ct_logs'
    ).order_by('-collected_at')[:10]

    sanitized_dns_evidence = [
        {
            'source_type': ev.source_type,
            'evidence_type': ev.evidence_type,
            'evidence_value': redact_secrets_in_text(ev.evidence_value),
            'observed_at': ev.observed_at,
            'collected_at': ev.collected_at,
            'notes': redact_secrets_in_text(ev.notes),
            'raw_metadata': redact_evidence_metadata(ev.raw_metadata),
        }
        for ev in host_dns_evidence
    ]
    sanitized_ct_evidence = [
        {
            'source_type': ev.source_type,
            'evidence_type': ev.evidence_type,
            'evidence_value': redact_secrets_in_text(ev.evidence_value),
            'observed_at': ev.observed_at,
            'collected_at': ev.collected_at,
            'notes': redact_secrets_in_text(ev.notes),
            'raw_metadata': redact_evidence_metadata(ev.raw_metadata),
        }
        for ev in host_ct_evidence
    ]

    # Reconciliation run details
    reconciler_run = ScanSourceRun.objects.filter(scan=scan, source_name='lifecycle_reconciler').first()

    # Phase 2.6-A: Evidence Quality & Explainability Assessment
    try:
        assessor = EvidenceQualityAssessor()
        quality_indicator = assessor.compute_quality_indicator(ep_evs, ep)
        dependency_analysis = assessor.analyze_dependencies(ep_evs)
        conflict_uncertainty = assessor.explain_conflicts_and_uncertainty(ep, ep_evs)
        freshness_analysis = assessor.assess_freshness(ep.last_seen, ep.first_seen, ep.source)
    except ImproperlyConfigured:
        from scanner.modules.evidence_quality_assessor import (
            EvidenceQualityIndicator,
            EvidenceFreshnessResult,
            CorrelationDependencyResult,
            ConflictUncertaintyResult,
        )
        quality_indicator = EvidenceQualityIndicator(
            indicator_score=0.0,
            provenance_score=0.0,
            timestamp_availability_score=0.0,
            freshness_score=0.0,
            structural_validity_score=0.0,
            verification_score=0.0,
            dependency_discount=1.0,
            conflict_discount=1.0,
            dimension_breakdown={},
            audit_notes=["Tenant token generation disabled: SECRET_KEY unconfigured or insecure."],
        )
        dependency_analysis = CorrelationDependencyResult(
            total_observations=len(ep_evs),
            independent_source_count=0,
            independent_classes=[],
            potential_dependencies=[],
            duplicate_count=0,
            duplicate_records=[],
            dependency_penalty=1.0,
            explanation="Dependency analysis suspended: unconfigured or insecure secret.",
        )
        conflict_uncertainty = ConflictUncertaintyResult(
            has_conflicts=False,
            conflict_count=0,
            conflicts=[],
            missing_information_count=0,
            missing_information=[],
            conflict_penalty=1.0,
            explanation="Conflict analysis suspended: unconfigured or insecure secret.",
        )
        freshness_analysis = EvidenceFreshnessResult(
            observed_at=None,
            collected_at=None,
            reference_time=timezone.now(),
            age_days=None,
            freshness_category="UNDETERMINED",
            freshness_score=0.0,
            is_undetermined=True,
            has_clock_skew=False,
            explanation="Freshness assessment suspended: unconfigured or insecure secret.",
            flags=["UNCONFIGURED_SECRET"],
        )

    # Attach in-memory redacted path/URL display values without mutating DB rows
    ep.safe_path = redact_endpoint_url_or_path(ep.path)
    redacted_full_url = redact_endpoint_url_or_path(ep.full_url)

    context = {
        'scan': scan,
        'endpoint': ep,
        'risk': ra,
        'reconciled': reconciled,
        'reason_codes': reconciled.reason_codes,
        'lifecycle_explanation': redact_secrets_in_text(ra.lifecycle_explanation if (ra and ra.lifecycle_explanation) else reconciled.explanation),
        'lifecycle_category': (ra.lifecycle_category if ra else reconciled.lifecycle_category),
        'inventory_version': (ra.inventory_version if (ra and ra.inventory_version) else reconciled.inventory_version),
        'evidence_items': sanitized_evidence_items,
        'host_dns_evidence': sanitized_dns_evidence,
        'host_ct_evidence': sanitized_ct_evidence,
        'reconciler_run': reconciler_run,
        'redacted_path': ep.safe_path,
        'redacted_full_url': redacted_full_url,
        'has_deprecation': bool(reconciled.deprecation_evidence_details),
        'conflicting_evidence': reconciled.conflicting_evidence,
        'missing_info': reconciled.missing_information,
        'quality_indicator': quality_indicator,
        'dependency_analysis': dependency_analysis,
        'conflict_uncertainty': conflict_uncertainty,
        'freshness_analysis': freshness_analysis,
    }
    return render(request, 'endpoint_detail.html', context)


@login_required
def export_endpoints_csv(request, scan_id):
    """
    Export filtered endpoint discovery and lifecycle reconciliation results to CSV.
    Enforces tenant authorization, sanitizes formulas (CWE-1236), and redacts secrets.
    """
    scan = get_object_or_404(ScanTarget, id=scan_id, user=request.user)
    endpoints_qs = DiscoveredEndpoint.objects.filter(scan=scan).select_related('risk').prefetch_related('evidence_items')

    # Apply same filters as dashboard
    search_query = request.GET.get('search', request.GET.get('q', '')).strip()
    lifecycle_filter = request.GET.get('lifecycle', request.GET.get('category', 'ALL')).strip()
    hostname_filter = request.GET.get('hostname', request.GET.get('host', 'ALL')).strip()
    method_filter = request.GET.get('method', 'ALL').strip().upper()
    activity_filter = request.GET.get('activity', request.GET.get('verification', 'ALL')).strip()
    verification_filter = activity_filter
    inventory_filter = request.GET.get('inventory', 'ALL').strip().upper()
    risk_filter = request.GET.get('risk', 'ALL').strip()
    source_filter = request.GET.get('source', 'ALL').strip()

    if search_query:
        endpoints_qs = endpoints_qs.filter(Q(path__icontains=search_query) | Q(url__icontains=search_query))
    if lifecycle_filter != 'ALL' and lifecycle_filter:
        endpoints_qs = endpoints_qs.filter(risk__lifecycle_category=lifecycle_filter)
    if hostname_filter != 'ALL' and hostname_filter:
        endpoints_qs = endpoints_qs.filter(Q(url__icontains=hostname_filter) | Q(scan__domain__icontains=hostname_filter))
    if method_filter != 'ALL' and method_filter:
        endpoints_qs = endpoints_qs.filter(http_method__iexact=method_filter)
    if activity_filter in ('VERIFIED_ACTIVE', 'ACTIVE'):
        endpoints_qs = endpoints_qs.filter(is_active=True)
    elif activity_filter in ('VERIFIED_INACTIVE', 'INACTIVE'):
        endpoints_qs = endpoints_qs.filter(is_active=False)
    elif activity_filter in ('UNCHECKED', 'UNKNOWN'):
        endpoints_qs = endpoints_qs.filter(is_active__isnull=True)

    if inventory_filter == 'MATCHED':
        endpoints_qs = endpoints_qs.filter(risk__lifecycle_category='REGISTERED_API')
    elif inventory_filter == 'UNLISTED':
        endpoints_qs = endpoints_qs.filter(risk__lifecycle_category='SHADOW_API')
    elif inventory_filter == 'DEPRECATED':
        endpoints_qs = endpoints_qs.filter(risk__lifecycle_category='ZOMBIE_API')
    elif inventory_filter in ('INCOMPLETE', 'UNAVAILABLE'):
        endpoints_qs = endpoints_qs.filter(risk__lifecycle_category='UNVERIFIED_CANDIDATE')

    if risk_filter != 'ALL' and risk_filter:
        endpoints_qs = endpoints_qs.filter(risk__risk_level=risk_filter)
    if source_filter != 'ALL' and source_filter:
        endpoints_qs = endpoints_qs.filter(
            Q(source=source_filter) | Q(evidence_items__source_type=source_filter)
        ).distinct()

    endpoints_qs = endpoints_qs.order_by('-risk__risk_score', 'id')

    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="shadowhunter_endpoints_scan_{scan.id}.csv"'

    writer = csv.writer(response)
    writer.writerow([
        'Endpoint ID',
        'Canonical Path',
        'HTTP Method',
        'Hostname',
        'Full URL',
        'Lifecycle Category',
        'Current Activity Status',
        'Lifecycle Explanation',
        'Inventory Version',
        'Risk Level',
        'Risk Score',
        'Bayesian Posterior Probability (%)',
        'Dempster-Shafer Pignistic Probability (%)',
        'Evidence Sources Count',
        'First Seen Timestamp',
        'Last Seen Timestamp',
        'Reconciliation Timestamp',
    ])

    reconciler_run = ScanSourceRun.objects.filter(scan=scan, source_name='lifecycle_reconciler').first()
    reconciled_time_str = reconciler_run.executed_at.isoformat() if reconciler_run else ''

    for ep in endpoints_qs:
        ra = getattr(ep, 'risk', None)
        activity_str = 'ACTIVE' if ep.is_active is True else ('INACTIVE' if ep.is_active is False else 'UNVERIFIED')
        redacted_path = redact_endpoint_url_or_path(ep.path)
        redacted_url = redact_endpoint_url_or_path(ep.full_url)
        redacted_explanation = redact_secrets_in_text(ra.lifecycle_explanation if ra else '')

        bayes_val = format_csv_probability(ra.confidence_score if ra else None, default="")
        ds_val = format_csv_probability(ra.ds_confidence_score if ra else None, default="")

        row = [
            ep.id,
            redacted_path,
            ep.http_method,
            ep.hostname,
            redacted_url,
            ra.lifecycle_category if ra else 'UNVERIFIED_CANDIDATE',
            activity_str,
            redacted_explanation,
            ra.inventory_version if ra else '',
            ra.risk_level if ra else 'LOW',
            f"{ra.risk_score:.1f}" if ra else '0.0',
            bayes_val,
            ds_val,
            ra.sources_count if ra else 1,
            ep.first_seen.isoformat() if ep.first_seen else (ep.discovered_at.isoformat() if ep.discovered_at else ''),
            ep.last_seen.isoformat() if ep.last_seen else '',
            reconciled_time_str or (ra.assessed_at.isoformat() if (ra and ra.assessed_at) else ''),
        ]
        sanitized_row = [sanitize_csv_cell(cell) for cell in row]
        writer.writerow(sanitized_row)

    return response

