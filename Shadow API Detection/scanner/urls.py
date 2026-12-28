from django.urls import path
from django.contrib.auth.views import PasswordChangeView, PasswordChangeDoneView
from . import views

app_name = 'scanner'

urlpatterns = [
    # Main pages
    path('', views.index, name='index'),
    path('scan/<int:scan_id>/', views.scan_progress, name='scan_progress'),
    path('scan/<int:scan_id>/results/', views.dashboard, name='dashboard'),
    path('about/', views.about, name='about'),
    path('history/', views.scan_history, name='scan_history'),

    # Passive Analysis & Connector Evidence Ingestion
    path('logs/upload/', views.upload_logs, name='upload_logs'),
    path('evidence/', views.upload_evidence, name='upload_evidence'),
    path('evidence/upload/', views.upload_connector_evidence, name='upload_connector_evidence'),
    path('scan/<int:scan_id>/traffic/', views.traffic_flow, name='traffic_flow'),


    # Authentication
    path('accounts/login/', views.login_view, name='login'),
    path('accounts/register/', views.register_view, name='register'),
    path('accounts/logout/', views.logout_view, name='logout'),

    # User profile
    path('profile/', views.user_profile, name='profile'),

    # Password change
    path('accounts/password/change/',
         PasswordChangeView.as_view(
             template_name='password_change.html',
             success_url='/accounts/password/change/done/',
         ),
         name='password_change'),
    path('accounts/password/change/done/',
         PasswordChangeDoneView.as_view(
             template_name='password_change_done.html',
         ),
         name='password_change_done'),

    # API endpoints
    path('api/scan/<int:scan_id>/status/', views.scan_status_api, name='scan_status_api'),
    path('api/scan/<int:scan_id>/stop/', views.stop_scan, name='stop_scan'),

    # API Governance / Inventory
    path('inventory/', views.inventory_list, name='inventory_list'),
    path('inventory/upload/', views.inventory_upload, name='inventory_upload'),
    path('inventory/<int:inventory_id>/', views.inventory_detail, name='inventory_detail'),
    path('inventory/<int:inventory_id>/delete/', views.inventory_delete, name='inventory_delete'),
    path('inventory/compare/', views.inventory_compare, name='inventory_compare'),
    path('scan/<int:scan_id>/reclassify/', views.reclassify_scan, name='reclassify_scan'),
    path('scan/<int:scan_id>/reclassify/preview/', views.reclassify_scan_preview, name='reclassify_scan_preview'),
    path('scan/<int:scan_id>/lifecycle/', views.dashboard, name='lifecycle_dashboard'),
    path('scan/<int:scan_id>/endpoint/<int:endpoint_id>/', views.endpoint_detail, name='endpoint_detail'),
    path('api/endpoint/<int:endpoint_id>/details/', views.endpoint_details_api, name='endpoint_details_api'),
    path('api/scan/<int:scan_id>/endpoint/<int:endpoint_id>/details/', views.endpoint_details_api, name='scan_endpoint_details_api'),

    # Scan management
    path('scan/<int:scan_id>/delete/', views.delete_scan, name='delete_scan'),

    # Report & Data export
    path('scan/<int:scan_id>/download/', views.download_report, name='download_report'),
    path('scan/<int:scan_id>/export/csv/', views.export_endpoints_csv, name='export_endpoints_csv'),
]
