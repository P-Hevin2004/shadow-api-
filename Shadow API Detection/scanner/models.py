import hashlib
from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone


class ScanTarget(models.Model):
    """Stores information about each scan initiated by the user."""
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('scanning', 'Scanning'),
        ('completed', 'Completed'),
        ('completed_with_warnings', 'Completed with Warnings'),
        ('failed', 'Failed'),
        ('stopped', 'Stopped'),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='scans')
    domain = models.CharField(max_length=255, help_text='Target domain to scan (e.g., example.com)')
    status = models.CharField(max_length=30, choices=STATUS_CHOICES, default='pending', db_index=True)
    started_at = models.DateTimeField(default=timezone.now)
    completed_at = models.DateTimeField(null=True, blank=True)
    total_apis_found = models.IntegerField(default=0)
    correlation_data = models.JSONField(
        default=dict, blank=True,
        help_text='Persisted correlation results from the correlation engine (path groups, multi-source counts)'
    )
    notes = models.TextField(blank=True, null=True, help_text='Optional notes about this scan')

    class Meta:
        ordering = ['-started_at']
        verbose_name = 'Scan Target'
        verbose_name_plural = 'Scan Targets'

    def __str__(self):
        return f'{self.domain} ({self.status}) - {self.started_at.strftime("%Y-%m-%d %H:%M")}'


class DiscoveredEndpoint(models.Model):
    """Stores every API endpoint found by any scanning module."""
    SOURCE_CHOICES = [
        ('wayback', 'Wayback Machine'),
        ('javascript', 'JavaScript Scraping'),
        ('ct_logs', 'Certificate Transparency'),
        ('server_log', 'Server Log Analysis'),
    ]
    METHOD_CHOICES = [
        ('GET', 'GET'),
        ('POST', 'POST'),
        ('PUT', 'PUT'),
        ('DELETE', 'DELETE'),
        ('UNKNOWN', 'UNKNOWN'),
    ]

    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, related_name='endpoints')
    url = models.URLField(max_length=2000, help_text='Full endpoint URL')
    path = models.CharField(max_length=500, help_text='The API path (e.g., /api/v1/users)')
    http_method = models.CharField(max_length=10, choices=METHOD_CHOICES, default='UNKNOWN')
    source = models.CharField(max_length=50, choices=SOURCE_CHOICES, db_index=True)
    first_seen = models.DateTimeField(null=True, blank=True, help_text='Earliest known date of this endpoint')
    last_seen = models.DateTimeField(null=True, blank=True, help_text='Most recent sighting')
    is_active = models.BooleanField(null=True, blank=True, help_text='Is the endpoint currently responding?')
    response_code = models.IntegerField(null=True, blank=True, help_text='HTTP status code if checked')
    discovered_at = models.DateTimeField(auto_now_add=True)

    VERIFICATION_MODEL_CHOICES = [
        ('CONFIRMED_ACTIVE', 'Confirmed Active'),
        ('LIKELY_ACTIVE', 'Likely Active'),
        ('INACTIVE', 'Inactive'),
        ('AMBIGUOUS', 'Ambiguous'),
        ('UNVERIFIED', 'Unverified'),
    ]
    verification_status = models.CharField(
        max_length=30,
        choices=VERIFICATION_MODEL_CHOICES,
        default='UNVERIFIED',
        db_index=True,
        help_text='Granular endpoint verification status based on multi-attribute response analysis'
    )
    verification_details = models.JSONField(
        default=dict,
        blank=True,
        help_text='Forensic details: status_code, response_signature, redirect_url, is_generic_error, explanation'
    )

    class Meta:
        ordering = ['-discovered_at']
        verbose_name = 'Discovered Endpoint'
        verbose_name_plural = 'Discovered Endpoints'

    def __str__(self):
        return f'[{self.source}] {self.path}'

    @property
    def hostname(self) -> str:
        if self.url and '://' in self.url:
            from urllib.parse import urlparse
            try:
                return urlparse(self.url).hostname or getattr(self.scan, 'domain', '')
            except ValueError:
                return getattr(self.scan, 'domain', '')
        return getattr(self.scan, 'domain', '')

    @property
    def full_url(self) -> str:
        if self.url and self.url.startswith('http'):
            return self.url
        dom = getattr(self.scan, 'domain', '')
        p = self.path if self.path.startswith('/') else f'/{self.path}'
        return f'https://{dom}{p}' if dom else p

    @property
    def is_verified_active(self) -> bool:
        if self.verification_status in ('CONFIRMED_ACTIVE', 'LIKELY_ACTIVE'):
            return True
        if self.is_active is True:
            return True
        return False


class RiskAssessment(models.Model):
    """Stores the context-aware risk analysis for each discovered Shadow API."""
    RISK_LEVELS = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]

    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, related_name='assessments')
    endpoint = models.OneToOneField(DiscoveredEndpoint, on_delete=models.CASCADE, related_name='risk')
    risk_score = models.FloatField(default=0.0, help_text='Calculated risk score (0-100)')
    risk_level = models.CharField(max_length=20, choices=RISK_LEVELS, default='LOW', db_index=True)

    # Individual component scores from the formula: Risk = aE + bA + gH + dS + eD
    exposure_score = models.FloatField(default=0.0, help_text='Exposure Evidence score (alpha * E)')
    access_score = models.FloatField(default=0.0, help_text='Access Weakness score (beta * A)')
    historical_score = models.FloatField(default=0.0, help_text='Historical Persistence score (gamma * H)')
    sensitivity_score = models.FloatField(default=0.0, help_text='Sensitivity score (delta * S)')
    discoverability_score = models.FloatField(default=0.0, help_text='Discoverability score (epsilon * D)')

    sources_count = models.IntegerField(default=1, help_text='Number of sources that found this endpoint')
    explanation = models.TextField(blank=True, help_text='Human-readable risk explanation')
    detailed_reason = models.TextField(blank=True, null=True, help_text='Comprehensive explanation of the risk vectors')
    assessed_at = models.DateTimeField(auto_now_add=True)

    # Semester 3: AI Pipeline fields
    confidence_score = models.FloatField(
        default=0.0,
        help_text='Confidence score (0-100) from the Evidence Correlation Engine (Bayesian)'
    )
    ds_confidence_score = models.FloatField(
        default=0.0,
        help_text='Confidence score (0-100) from the Evidence Correlation Engine (Dempster-Shafer)'
    )
    is_anomaly = models.BooleanField(
        default=False,
        help_text='Flagged as anomalous by the Isolation Forest behavioral model'
    )
    owasp_category = models.CharField(
        max_length=100, blank=True, default='',
        help_text='OWASP API Security Top 10 category mapping (e.g., API1:2023 BOLA)'
    )
    owasp_inferred = models.BooleanField(
        default=False,
        help_text="True if owasp_category was propagated from a sibling row's LLM report, "
                  "not directly classified for this row"
    )
    ai_threat_report = models.TextField(
        blank=True, null=True,
        help_text='AI-generated SOC Threat Report from Gemini LLM'
    )

    # Dissertation Upgrade: Evidence-Quality Aware Comparative Fusion & Lifecycle Classification
    LIFECYCLE_CHOICES = [
        ('REGISTERED_API', 'Registered API'),
        ('SHADOW_API', 'Shadow API'),
        ('ZOMBIE_API', 'Zombie API'),
        ('UNVERIFIED_CANDIDATE', 'Unverified Candidate'),
    ]
    lifecycle_category = models.CharField(
        max_length=50,
        choices=LIFECYCLE_CHOICES,
        default='UNVERIFIED_CANDIDATE',
        db_index=True,
        help_text='Formal API lifecycle classification grounded in inventory and verification'
    )
    evidence_quality_score = models.FloatField(
        default=0.0,
        help_text='Aggregate evidence quality score (0.0-1.0) synthesized across observing sources'
    )
    quality_breakdown = models.JSONField(
        default=dict,
        blank=True,
        help_text='Breakdown of individual quality dimensions: freshness, reliability, provenance, verification, corroboration'
    )
    ds_conflict_k = models.FloatField(
        default=0.0,
        help_text='Dempster-Shafer total conflict measure K (0.0 - 1.0) between evidence sources'
    )
    ds_uncertainty = models.FloatField(
        default=0.0,
        help_text='Dempster-Shafer remaining epistemic uncertainty mass m(Theta)'
    )
    ds_belief = models.FloatField(
        default=0.0,
        help_text='Dempster-Shafer belief mass Bel(S) on Shadow presence'
    )
    ds_plausibility = models.FloatField(
        default=0.0,
        help_text='Dempster-Shafer plausibility Pl(S) on Shadow presence'
    )
    inventory_version = models.CharField(
        max_length=100,
        blank=True,
        default='',
        help_text='Version of the approved API inventory evaluated for lifecycle decision'
    )
    bayesian_log_odds = models.FloatField(
        default=0.0,
        help_text='Posterior log-odds calculated via quality-discounted likelihood ratio pooling'
    )
    lifecycle_explanation = models.TextField(
        blank=True,
        default='',
        help_text='Transparent, audit-grade explanation justifying the assigned lifecycle category'
    )

    @property
    def bayesian_prob(self) -> float:
        """Normalized Bayesian posterior probability in [0.0, 1.0]."""
        return max(0.0, min(1.0, round(self.confidence_score / 100.0, 4)))

    @property
    def ds_pignistic_prob(self) -> float:
        """Normalized Dempster-Shafer pignistic probability BetP(Shadow) in [0.0, 1.0]."""
        return max(0.0, min(1.0, round(self.ds_confidence_score / 100.0, 4)))

    @property
    def ds_belief_prob(self) -> float:
        """Normalized Dempster-Shafer belief Bel(Shadow) in [0.0, 1.0]."""
        if self.ds_belief > 0.0:
            return max(0.0, min(1.0, round(self.ds_belief, 4)))
        pignistic = self.ds_confidence_score / 100.0
        return max(0.0, min(1.0, round(pignistic - 0.5 * self.ds_uncertainty, 4)))

    @property
    def ds_plausibility_prob(self) -> float:
        """Normalized Dempster-Shafer plausibility Pl(Shadow) in [0.0, 1.0]."""
        if self.ds_plausibility > 0.0:
            return max(0.0, min(1.0, round(self.ds_plausibility, 4)))
        pignistic = self.ds_confidence_score / 100.0
        return max(0.0, min(1.0, round(pignistic + 0.5 * self.ds_uncertainty, 4)))

    class Meta:
        ordering = ['-risk_score']
        verbose_name = 'Risk Assessment'
        verbose_name_plural = 'Risk Assessments'

    def __str__(self):
        return f'{self.endpoint.path} - {self.risk_level} ({self.risk_score})'


class ScanLog(models.Model):
    """Audit trail for each step of the scanning process."""
    LEVEL_CHOICES = [
        ('INFO', 'Info'),
        ('WARNING', 'Warning'),
        ('ERROR', 'Error'),
        ('SUCCESS', 'Success'),
    ]

    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, related_name='logs')
    module = models.CharField(max_length=50, help_text='Which module generated this log')
    level = models.CharField(max_length=10, choices=LEVEL_CHOICES, default='INFO')
    message = models.TextField(help_text='Log message')
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['timestamp']
        verbose_name = 'Scan Log'
        verbose_name_plural = 'Scan Logs'

    def __str__(self):
        return f'[{self.level}] {self.module}: {self.message[:80]}'


class ServerLogEntry(models.Model):
    """Stores parsed server access log entries for passive analysis.

    Supports Nginx Combined and Apache Common/Combined log formats.
    Used by the Evidence Correlation Engine and the Isolation Forest
    behavioral anomaly detector.
    """
    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, related_name='log_entries')
    ip_address = models.CharField(max_length=45, db_index=True, help_text='Client IP address')
    timestamp = models.DateTimeField(null=True, blank=True, help_text='Request timestamp from the log')
    http_method = models.CharField(max_length=10, help_text='HTTP method (GET, POST, etc.)')
    path = models.CharField(max_length=2000, db_index=True, help_text='Requested URL path')
    status_code = models.IntegerField(help_text='HTTP response status code')
    user_agent = models.TextField(blank=True, default='', help_text='Client User-Agent string')
    response_size = models.IntegerField(default=0, help_text='Response body size in bytes')
    raw_line = models.TextField(blank=True, default='', help_text='Original unparsed log line for audit')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['timestamp']
        verbose_name = 'Server Log Entry'
        verbose_name_plural = 'Server Log Entries'
        indexes = [
            models.Index(fields=['scan', 'path'], name='idx_logentry_scan_path'),
            models.Index(fields=['scan', 'ip_address'], name='idx_logentry_scan_ip'),
        ]

    def __str__(self):
        return f'{self.ip_address} {self.http_method} {self.path} [{self.status_code}]'


class EndpointEvidence(models.Model):
    """
    Evidence Provenance Observation Model.
    
    Stores every individual observation of an endpoint or host infrastructure asset
    across diverse scanning and passive sources, preserving full provenance, observation
    timestamps, raw metadata, query outcome states, and evidence quality metrics.
    """
    SOURCE_CHOICES = [
        ('wayback', 'Wayback Machine'),
        ('javascript', 'JavaScript Scraping'),
        ('ct_logs', 'Certificate Transparency'),
        ('server_log', 'Server Log Analysis'),
        ('api_inventory', 'API Inventory / Specification'),
    ]
    EVIDENCE_TYPE_CHOICES = [
        ('route_discovery', 'Route Discovery'),
        ('host_discovery', 'Host / Asset Discovery'),
        ('traffic_activity', 'Traffic Activity'),
        ('inventory_presence', 'Inventory Presence'),
        ('historical_archive', 'Historical Archive Observation'),
        ('probe_verification', 'Probe Verification'),
    ]
    VERIFICATION_STATUS_CHOICES = [
        ('UNCHECKED', 'Unchecked'),
        ('ACTIVE_2XX', 'Active (2xx Success)'),
        ('ACTIVE_4XX', 'Active Client-Gated (4xx Auth/Client)'),
        ('INACTIVE_TIMEOUT', 'Inactive / Timeout / Unreachable'),
        ('SAFE_VERIFIED', 'Verified Non-Mutating Safe Probe'),
        ('UNVERIFIED', 'Unverified'),
    ]
    QUERY_STATUS_CHOICES = [
        ('SUCCESS_WITH_RESULTS', 'Success With Results'),
        ('SUCCESS_NO_RESULTS', 'Success No Results'),
        ('FAILED', 'Failed'),
        ('SKIPPED', 'Skipped'),
        ('NOT_APPLICABLE', 'Not Applicable'),
    ]

    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, related_name='evidence_records')
    endpoint = models.ForeignKey(
        DiscoveredEndpoint,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='evidence_items',
        help_text='Related endpoint if a specific API route has been identified'
    )
    host = models.CharField(
        max_length=255,
        blank=True,
        default='',
        db_index=True,
        help_text='Discovered host or subdomain (essential for CT log asset evidence)'
    )
    source_type = models.CharField(max_length=50, choices=SOURCE_CHOICES, db_index=True)
    evidence_type = models.CharField(
        max_length=50,
        choices=EVIDENCE_TYPE_CHOICES,
        default='route_discovery',
        db_index=True
    )
    evidence_value = models.TextField(
        blank=True,
        default='',
        help_text='Recorded value (e.g. path, status code, signature, or payload summary)'
    )
    source_url = models.URLField(
        max_length=2000,
        blank=True,
        default='',
        help_text='Source URL where evidence was found (e.g. archive snapshot or JS file)'
    )
    source_record_id = models.CharField(
        max_length=255,
        blank=True,
        default='',
        help_text='Record or query identifier in upstream source'
    )
    observed_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text='Timestamp when source captured/observed this evidence'
    )
    collected_at = models.DateTimeField(
        default=timezone.now,
        help_text='Timestamp when ShadowHunter ingested this record'
    )
    verification_status = models.CharField(
        max_length=40,
        choices=VERIFICATION_STATUS_CHOICES,
        default='UNCHECKED'
    )
    query_status = models.CharField(
        max_length=40,
        choices=QUERY_STATUS_CHOICES,
        default='SUCCESS_WITH_RESULTS'
    )
    raw_metadata = models.JSONField(
        default=dict,
        blank=True,
        help_text='Safe raw metadata dictionary from ingestion module'
    )
    fingerprint = models.CharField(
        max_length=64,
        db_index=True,
        help_text='Deterministic SHA-256 fingerprint for deduplication'
    )
    quality_scores = models.JSONField(
        default=dict,
        blank=True,
        help_text='Stored quality components: freshness, reliability, provenance, verification, corroboration, overall_q'
    )
    notes = models.TextField(
        blank=True,
        default='',
        help_text='Provenance notes and contextual observations'
    )

    class Meta:
        ordering = ['-collected_at']
        verbose_name = 'Endpoint Evidence'
        verbose_name_plural = 'Endpoint Evidence Records'
        indexes = [
            models.Index(fields=['scan', 'source_type'], name='idx_evid_scan_src'),
            models.Index(fields=['scan', 'host'], name='idx_evid_scan_host'),
            models.Index(fields=['fingerprint'], name='idx_evid_fingerprint'),
        ]

    def __str__(self):
        target = self.endpoint.path if self.endpoint else (self.host or 'Asset')
        return f'[{self.source_type} / {self.evidence_type}] {target} (Status: {self.query_status})'


class ScanSourceRun(models.Model):
    """
    Tracks the execution and query status of each scanner source for a scan.
    
    Distinguishes:
        - SUCCESS_WITH_RESULTS
        - SUCCESS_NO_RESULTS
        - FAILED
        - SKIPPED
        - NOT_APPLICABLE
    """
    STATUS_CHOICES = [
        ('SUCCESS_WITH_RESULTS', 'Success With Results'),
        ('SUCCESS_NO_RESULTS', 'Success No Results'),
        ('FAILED', 'Failed'),
        ('SKIPPED', 'Skipped'),
        ('NOT_APPLICABLE', 'Not Applicable'),
    ]

    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, related_name='source_runs')
    source_name = models.CharField(
        max_length=50,
        help_text='Name of the source module (wayback, js_scraper, ct_logs, server_log, api_inventory)'
    )
    status = models.CharField(max_length=40, choices=STATUS_CHOICES, default='SUCCESS_WITH_RESULTS')
    items_found = models.IntegerField(default=0)
    error_message = models.TextField(blank=True, default='')
    executed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['executed_at']
        unique_together = ('scan', 'source_name')
        verbose_name = 'Scan Source Run'
        verbose_name_plural = 'Scan Source Runs'

    def __str__(self):
        return f'{self.scan.domain} - {self.source_name}: {self.status} ({self.items_found} items)'


class ApiInventory(models.Model):
    """
    Stores registered API specifications and deprecation catalogs.
    Used for rigorous, evidence-based lifecycle classification (REGISTERED_API vs ZOMBIE_API).
    """
    SPEC_TYPES = [
        ('openapi_v3', 'OpenAPI 3.x Specification'),
        ('swagger_v2', 'Swagger 2.0 Specification'),
        ('manual_inventory', 'Manual / CSV Inventory'),
        ('deprecation_list', 'Deprecated Endpoint Catalog'),
    ]

    user = models.ForeignKey(
        User, on_delete=models.CASCADE, null=True, blank=True,
        related_name='api_inventories',
        help_text='User who uploaded or owns this API inventory'
    )
    scan = models.ForeignKey(ScanTarget, on_delete=models.CASCADE, null=True, blank=True, related_name='inventories')
    name = models.CharField(max_length=255, help_text='Inventory or specification identifier')
    version = models.CharField(max_length=50, blank=True, default='1.0')
    spec_type = models.CharField(max_length=50, choices=SPEC_TYPES, default='openapi_v3')
    target_domain = models.CharField(
        max_length=255, blank=True, default='', db_index=True,
        help_text='Domain or host this specification applies to (e.g. hadoop.apache.org). Blank for global.'
    )
    endpoint_count = models.IntegerField(default=0, help_text='Total endpoints extracted from specification')
    raw_content = models.TextField(blank=True, default='', help_text='Raw JSON or YAML specification')
    imported_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-imported_at']
        verbose_name = 'API Inventory'
        verbose_name_plural = 'API Inventories'

    def __str__(self):
        return f'{self.name} v{self.version} ({self.spec_type})'


class InventoryEndpoint(models.Model):
    """
    Individual routes documented inside an approved API inventory or deprecation catalog.
    """
    inventory = models.ForeignKey(ApiInventory, on_delete=models.CASCADE, related_name='endpoints')
    path = models.CharField(max_length=500, db_index=True)
    normalized_path = models.CharField(max_length=500, blank=True, default='', db_index=True)
    http_method = models.CharField(max_length=10, default='GET')
    is_deprecated = models.BooleanField(
        default=False,
        help_text='Marked as deprecated in specification or historical snapshot'
    )
    deprecated_since = models.DateTimeField(null=True, blank=True)
    description = models.TextField(blank=True, default='')

    class Meta:
        ordering = ['path']
        unique_together = ('inventory', 'path', 'http_method')
        verbose_name = 'Inventory Endpoint'
        verbose_name_plural = 'Inventory Endpoints'

    def __str__(self):
        dep_str = ' [DEPRECATED]' if self.is_deprecated else ''
        return f'{self.http_method} {self.path}{dep_str}'

