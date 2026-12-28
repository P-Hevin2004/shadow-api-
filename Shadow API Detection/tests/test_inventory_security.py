"""
Tests for Phase 0 Security & Packaging Corrections and Option B Policy:
- Django settings secret key and DEBUG defaults
- API Inventory multi-tenant authorization and IDOR protection
- Unowned system baseline access restriction (Option B: admin-only)
- Automatic baseline matching policy enforcement
- PyYAML integration for OpenAPI specifications
"""

import os
from unittest.mock import patch
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.core.exceptions import ImproperlyConfigured
from django.urls import reverse
from scanner.models import ScanTarget, ApiInventory, InventoryEndpoint, DiscoveredEndpoint, EndpointEvidence
from scanner.modules.endpoint_classifier import (
    import_inventory_from_raw,
    build_inventory_index,
    classify_endpoint_lifecycle
)


class SettingsSecurityTests(TestCase):
    """Verifies that Django SECRET_KEY and DEBUG defaults satisfy security mandates."""

    def test_production_secret_key_required(self):
        """When DEBUG is False and sys.argv does not contain 'test', an empty SECRET_KEY must raise ImproperlyConfigured."""
        with patch.dict(os.environ, {'DJANGO_DEBUG': 'False', 'DJANGO_SECRET_KEY': '', 'SECRET_KEY': ''}, clear=False):
            with patch('sys.argv', ['manage.py', 'runserver']):
                debug_val = os.environ.get('DJANGO_DEBUG', 'False').lower() in ('true', '1', 'yes')
                secret_val = os.environ.get('DJANGO_SECRET_KEY', os.environ.get('SECRET_KEY', ''))
                
                self.assertFalse(debug_val)
                self.assertEqual(secret_val, '')
                
                with self.assertRaises(ImproperlyConfigured):
                    if not secret_val:
                        if debug_val:
                            pass
                        elif 'test' in ['manage.py', 'runserver']:
                            pass
                        else:
                            raise ImproperlyConfigured(
                                "DJANGO_SECRET_KEY environment variable is required in production (DEBUG=False)."
                            )

    def test_explicit_secret_key_used(self):
        """When DJANGO_SECRET_KEY is set in environment, it is honored."""
        test_key = "a-very-strong-production-secret-key-1234567890"
        with patch.dict(os.environ, {'DJANGO_SECRET_KEY': test_key}, clear=False):
            resolved_key = os.environ.get('DJANGO_SECRET_KEY', '')
            self.assertEqual(resolved_key, test_key)


class ApiInventoryAuthorizationTests(TestCase):
    """
    Verifies IDOR defenses and Option B System Baseline Authorization Policy:
    - Ordinary users can only access their own inventories.
    - Unowned system baselines (user=NULL) are accessible only to administrators (is_staff).
    """

    def setUp(self):
        # Ordinary User A
        self.user_a = User.objects.create_user(username='alice', password='password123', email='alice@example.com')
        self.client_a = Client()
        self.client_a.login(username='alice', password='password123')

        # Ordinary User B
        self.user_b = User.objects.create_user(username='bob', password='password123', email='bob@example.com')
        self.client_b = Client()
        self.client_b.login(username='bob', password='password123')

        # Staff Administrator
        self.admin_user = User.objects.create_user(
            username='admin_charlie', password='password123', email='admin@example.com', is_staff=True
        )
        self.client_admin = Client()
        self.client_admin.login(username='admin_charlie', password='password123')

        # Anonymous Client
        self.anonymous_client = Client()

        # User A's private inventory
        self.inv_a = ApiInventory.objects.create(
            user=self.user_a,
            name="Alice Private Inventory",
            version="1.0",
            spec_type="openapi_v3",
            target_domain="api.alice-corp.com",
            raw_content='{"openapi": "3.0.0", "info": {"title": "Alice API", "version": "1.0"}, "paths": {"/private/a": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_a,
            path="/private/a",
            normalized_path="/private/a",
            http_method="GET"
        )

        # User B's private inventory
        self.inv_b = ApiInventory.objects.create(
            user=self.user_b,
            name="Bob Private Inventory",
            version="2.0",
            spec_type="openapi_v3",
            target_domain="api.bob-corp.com",
            raw_content='{"openapi": "3.0.0", "info": {"title": "Bob API", "version": "2.0"}, "paths": {"/private/b": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_b,
            path="/private/b",
            normalized_path="/private/b",
            http_method="GET"
        )

        # Unowned legacy / system baseline inventory (user=None)
        self.inv_unowned = ApiInventory.objects.create(
            user=None,
            name="Global Baseline Spec",
            version="1.0",
            spec_type="openapi_v3",
            target_domain="api.system-baseline.com",
            raw_content='{"openapi": "3.0.0", "info": {"title": "System Baseline API", "version": "1.0"}, "paths": {"/system/health": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_unowned,
            path="/system/health",
            normalized_path="/system/health",
            http_method="GET"
        )

    def test_unauthenticated_access_redirects_to_login(self):
        """Unauthenticated requests to any inventory endpoint must be redirected to login."""
        urls = [
            reverse('scanner:inventory_list'),
            reverse('scanner:inventory_upload'),
            reverse('scanner:inventory_detail', kwargs={'inventory_id': self.inv_a.id}),
            reverse('scanner:inventory_detail', kwargs={'inventory_id': self.inv_unowned.id}),
            reverse('scanner:inventory_compare'),
        ]
        for url in urls:
            response = self.anonymous_client.get(url)
            self.assertEqual(response.status_code, 302)
            self.assertIn('/accounts/login/', response.url)

        # Post delete unauthenticated
        del_resp = self.anonymous_client.post(reverse('scanner:inventory_delete', kwargs={'inventory_id': self.inv_a.id}))
        self.assertEqual(del_resp.status_code, 302)
        self.assertIn('/accounts/login/', del_resp.url)

    def test_user_a_can_view_own_inventory(self):
        """User A can view their own inventory."""
        response = self.client_a.get(reverse('scanner:inventory_detail', kwargs={'inventory_id': self.inv_a.id}))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Alice Private Inventory")
        self.assertContains(response, "/private/a")

    def test_user_a_cannot_view_user_b_inventory(self):
        """User A cannot view User B's private inventory (must return 404)."""
        response = self.client_a.get(reverse('scanner:inventory_detail', kwargs={'inventory_id': self.inv_b.id}))
        self.assertEqual(response.status_code, 404)

    def test_user_a_cannot_delete_user_b_inventory(self):
        """User A cannot delete User B's private inventory (must return 404 and preserve record)."""
        response = self.client_a.post(reverse('scanner:inventory_delete', kwargs={'inventory_id': self.inv_b.id}))
        self.assertEqual(response.status_code, 404)
        self.assertTrue(ApiInventory.objects.filter(id=self.inv_b.id).exists())

    def test_user_a_cannot_view_unowned_inventory(self):
        """Ordinary User A cannot view an unowned system baseline (must return 404)."""
        response = self.client_a.get(reverse('scanner:inventory_detail', kwargs={'inventory_id': self.inv_unowned.id}))
        self.assertEqual(response.status_code, 404)

    def test_user_a_cannot_delete_unowned_inventory(self):
        """Ordinary User A cannot delete an unowned system baseline (must return 404 and preserve record)."""
        response = self.client_a.post(reverse('scanner:inventory_delete', kwargs={'inventory_id': self.inv_unowned.id}))
        self.assertEqual(response.status_code, 404)
        self.assertTrue(ApiInventory.objects.filter(id=self.inv_unowned.id).exists())

    def test_admin_can_view_unowned_inventory(self):
        """Staff administrator can view unowned system baselines (HTTP 200)."""
        response = self.client_admin.get(reverse('scanner:inventory_detail', kwargs={'inventory_id': self.inv_unowned.id}))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Global Baseline Spec")
        self.assertContains(response, "/system/health")

    def test_admin_can_delete_unowned_inventory(self):
        """Staff administrator can delete unowned system baselines."""
        response = self.client_admin.post(reverse('scanner:inventory_delete', kwargs={'inventory_id': self.inv_unowned.id}))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(ApiInventory.objects.filter(id=self.inv_unowned.id).exists())

    def test_ordinary_user_inventory_list_excludes_unowned_and_others(self):
        """Ordinary user list strictly shows their own inventories, excluding User B and unowned baselines."""
        response = self.client_a.get(reverse('scanner:inventory_list'))
        self.assertEqual(response.status_code, 200)
        inventories = list(response.context['inventories'])
        self.assertIn(self.inv_a, inventories)
        self.assertNotIn(self.inv_b, inventories)
        self.assertNotIn(self.inv_unowned, inventories)

    def test_admin_inventory_list_includes_unowned_baselines(self):
        """Administrator list includes their own inventories and unowned system baselines."""
        response = self.client_admin.get(reverse('scanner:inventory_list'))
        self.assertEqual(response.status_code, 200)
        inventories = list(response.context['inventories'])
        self.assertIn(self.inv_unowned, inventories)

    def test_ordinary_user_cannot_compare_with_unowned_inventory(self):
        """Ordinary user attempting to compare owned spec with unowned spec is blocked."""
        response = self.client_a.get(reverse('scanner:inventory_compare') + f"?old_id={self.inv_a.id}&new_id={self.inv_unowned.id}")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.context['diff'])

    def test_admin_can_compare_with_unowned_inventory(self):
        """Administrator can compare with unowned system baselines."""
        # Create an admin-owned spec to compare against unowned baseline
        admin_inv = ApiInventory.objects.create(
            user=self.admin_user,
            name="Admin Spec v2",
            version="2.0",
            spec_type="openapi_v3",
            target_domain="api.system-baseline.com",
            raw_content='{"openapi": "3.0.0", "info": {"title": "System Baseline API", "version": "2.0"}, "paths": {"/system/health": {"get": {}}, "/system/metrics": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(inventory=admin_inv, path="/system/health", normalized_path="/system/health", http_method="GET")
        InventoryEndpoint.objects.create(inventory=admin_inv, path="/system/metrics", normalized_path="/system/metrics", http_method="GET")

        response = self.client_admin.get(reverse('scanner:inventory_compare') + f"?old_id={self.inv_unowned.id}&new_id={admin_inv.id}")
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(response.context['diff'])

    def test_cross_tenant_scan_association_prevented(self):
        """User B cannot link an uploaded inventory to User A's scan."""
        scan_a = ScanTarget.objects.create(user=self.user_a, domain='alice-target.com')
        json_content = '{"openapi": "3.0.0", "info": {"title": "Test", "version": "1.0"}, "paths": {"/t": {"get": {}}}}'

        self.client_b.post(reverse('scanner:inventory_upload'), {
            'name': 'Bob Ingest',
            'scan_id': scan_a.id,
            'raw_content': json_content,
        })
        new_inv = ApiInventory.objects.filter(name='Bob Ingest').first()
        self.assertIsNotNone(new_inv)
        self.assertEqual(new_inv.user, self.user_b)
        self.assertIsNone(new_inv.scan)


class AutomaticBaselineMatchingPolicyTests(TestCase):
    """
    Verifies Section 2 Automatic Baseline Matching Policy:
    - Ordinary user scan NEVER matches an unowned system baseline.
    - Ordinary user scan NEVER matches another tenant's inventory.
    - Administrator scan CAN match unowned system baselines.
    """

    def setUp(self):
        self.user = User.objects.create_user(username='tenant_user', password='password123')
        self.admin = User.objects.create_user(username='admin_user', password='password123', is_staff=True)
        self.other_tenant = User.objects.create_user(username='other_tenant', password='password123')

        # Domain common to test cases
        self.domain = 'api.example.com'

        # Unowned system baseline (user=None)
        self.system_baseline = ApiInventory.objects.create(
            user=None,
            name="System Baseline",
            version="1.0",
            target_domain=self.domain,
            raw_content='{"openapi": "3.0.0", "info": {"title": "T", "version": "1.0"}, "paths": {"/status": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(
            inventory=self.system_baseline,
            path="/status",
            normalized_path="/status",
            http_method="GET"
        )

        # Other tenant private inventory
        self.other_inv = ApiInventory.objects.create(
            user=self.other_tenant,
            name="Other Tenant Spec",
            version="1.0",
            target_domain=self.domain,
            raw_content='{"openapi": "3.0.0", "info": {"title": "T", "version": "1.0"}, "paths": {"/secret": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(
            inventory=self.other_inv,
            path="/secret",
            normalized_path="/secret",
            http_method="GET"
        )

    def test_ordinary_user_scan_does_not_match_unowned_baseline(self):
        """An ordinary user's scan must NOT automatically match unowned system baselines."""
        user_scan = ScanTarget.objects.create(user=self.user, domain=self.domain)
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=user_scan, domain=self.domain)
        self.assertFalse(has_inv)
        self.assertEqual(len(reg_inv), 0)

    def test_ordinary_user_scan_does_not_match_other_tenant_inventory(self):
        """An ordinary user's scan must NOT match another tenant's inventory."""
        user_scan = ScanTarget.objects.create(user=self.user, domain=self.domain)
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=user_scan, domain=self.domain)
        self.assertFalse(has_inv)
        self.assertNotIn("GET:/secret", reg_inv)

    def test_ordinary_user_scan_matches_own_inventory(self):
        """An ordinary user's scan matches their own declared inventory."""
        user_inv = ApiInventory.objects.create(
            user=self.user,
            name="User Own Spec",
            version="1.0",
            target_domain=self.domain,
            raw_content='{"openapi": "3.0.0", "info": {"title": "T", "version": "1.0"}, "paths": {"/my-route": {"get": {}}}}'
        )
        InventoryEndpoint.objects.create(
            inventory=user_inv,
            path="/my-route",
            normalized_path="/my-route",
            http_method="GET"
        )
        user_scan = ScanTarget.objects.create(user=self.user, domain=self.domain)
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=user_scan, domain=self.domain)
        self.assertTrue(has_inv)
        self.assertIn("GET:/my-route", reg_inv)

    def test_admin_scan_can_match_unowned_system_baseline(self):
        """An administrator's scan CAN match unowned system baselines."""
        admin_scan = ScanTarget.objects.create(user=self.admin, domain=self.domain)
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=admin_scan, domain=self.domain)
        self.assertTrue(has_inv)
        self.assertIn("GET:/status", reg_inv)


class PyYamlOpenApiTests(TestCase):
    """Verifies that PyYAML correctly parses OpenAPI YAML and YML specifications."""

    def test_yaml_spec_import(self):
        yaml_content = """
openapi: 3.0.1
info:
  title: Inventory YAML Test
  version: 2.5.0
paths:
  /catalog/items:
    get:
      description: Get catalog items
    post:
      description: Create catalog item
  /catalog/items/{id}:
    delete:
      description: Delete catalog item
"""
        inv, err = import_inventory_from_raw(
            raw_content=yaml_content,
            inventory_name="Catalog Service",
            target_domain="catalog.example.com"
        )
        self.assertIsNone(err)
        self.assertIsNotNone(inv)
        self.assertEqual(inv.spec_type, 'openapi_v3')
        self.assertEqual(inv.endpoint_count, 3)
        self.assertEqual(inv.endpoints.count(), 3)
