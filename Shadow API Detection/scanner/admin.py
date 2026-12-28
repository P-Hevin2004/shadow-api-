from django.contrib import admin
from .models import ScanTarget, DiscoveredEndpoint, RiskAssessment, ScanLog, ServerLogEntry


class DiscoveredEndpointInline(admin.TabularInline):
    model = DiscoveredEndpoint
    extra = 0
    readonly_fields = ('url', 'path', 'http_method', 'source', 'is_active', 'response_code', 'discovered_at')
    can_delete = False

@admin.register(ScanTarget)
class ScanTargetAdmin(admin.ModelAdmin):
    list_display = ('domain', 'user', 'status', 'total_apis_found', 'started_at', 'completed_at')
    list_filter = ('status',)
    search_fields = ('domain', 'user__username')
    readonly_fields = ('started_at', 'completed_at', 'total_apis_found')
    inlines = [DiscoveredEndpointInline]


@admin.register(DiscoveredEndpoint)
class DiscoveredEndpointAdmin(admin.ModelAdmin):
    list_display = ('path', 'source', 'http_method', 'is_active', 'response_code', 'discovered_at')
    list_filter = ('source', 'http_method', 'is_active')
    search_fields = ('path', 'url')


@admin.register(RiskAssessment)
class RiskAssessmentAdmin(admin.ModelAdmin):
    list_display = ('endpoint', 'risk_score', 'risk_level', 'confidence_score', 'is_anomaly', 'owasp_category', 'owasp_inferred', 'sources_count', 'assessed_at')
    list_filter = ('risk_level', 'is_anomaly', 'owasp_category', 'owasp_inferred')
    search_fields = ('endpoint__path', 'owasp_category')


@admin.register(ScanLog)
class ScanLogAdmin(admin.ModelAdmin):
    list_display = ('module', 'level', 'message', 'timestamp')
    list_filter = ('level', 'module')
    search_fields = ('message',)


@admin.register(ServerLogEntry)
class ServerLogEntryAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'http_method', 'path', 'status_code', 'timestamp', 'scan')
    list_filter = ('http_method', 'status_code')
    search_fields = ('ip_address', 'path', 'user_agent')
    readonly_fields = ('created_at',)
