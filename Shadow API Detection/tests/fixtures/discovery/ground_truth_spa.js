// Ground Truth Single-Page Application Sample (Frontend + Admin Bundle)
// Contains 25 known API endpoints across various patterns + realistic noise

import axios from 'axios';

// Noise & library code
const APP_VERSION = '2.5.0';
const CSS_CLASS = 'header-fixed-top';
const REGEX_EMAIL = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

// 1. Axios Instance with baseURL
const apiClient = axios.create({
    baseURL: 'https://api.example.com/v1',
    timeout: 5000,
    headers: { 'X-Custom-Header': 'foobar' }
});

// 2. Fetch standard calls
export async function loadUserProfile(userId) {
    // Endpoint: GET /api/v1/users/{param}
    const response = await fetch(`/api/v1/users/${userId}`, {
        method: 'GET',
        headers: { 'Accept': 'application/json' }
    });
    return response.json();
}

export async function createTenantProject(data) {
    // Endpoint: POST /api/v1/projects
    return fetch('/api/v1/projects', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
}

// 3. Axios method calls
export function updateUserSettings(userId, settings) {
    // Endpoint: PUT /api/v1/users/{param}/settings
    return apiClient.put(`/users/${userId}/settings`, settings);
}

export function deleteTenantProject(projectId) {
    // Endpoint: DELETE /api/v1/projects/{param}
    return apiClient.delete(`/projects/${projectId}`);
}

export function fetchSystemStatus() {
    // Endpoint: GET https://status.example.com/api/v2/health
    return axios.get('https://status.example.com/api/v2/health');
}

export function patchBillingPlan(planId, payload) {
    // Endpoint: PATCH /api/v1/billing/plans/{param}
    return axios.patch(`/api/v1/billing/plans/${planId}`, payload);
}

// 4. XMLHttpRequest
export function legacyAuditExport(exportId, callback) {
    // Endpoint: GET /api/v1/legacy/export/{param}
    const xhr = new XMLHttpRequest();
    xhr.open('GET', `/api/v1/legacy/export/${exportId}`, true);
    xhr.onload = function() {
        if (xhr.status === 200) callback(JSON.parse(xhr.responseText));
    };
    xhr.send();
}

export function uploadDiagnosticsLog(formData) {
    // Endpoint: POST /api/v1/diagnostics/upload
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/v1/diagnostics/upload');
    xhr.send(formData);
}

// 5. WebSockets
export function connectRealtimeTelemetry() {
    // WebSocket Endpoint: wss://stream.example.com/v1/events
    const socket = new WebSocket('wss://stream.example.com/v1/events');
    socket.onmessage = (event) => console.log('Telemetry:', event.data);
    return socket;
}

export function connectNotificationsWs() {
    // WebSocket Endpoint: ws://localhost:8080/ws/notifications
    return new WebSocket('ws://localhost:8080/ws/notifications');
}

// 6. Router Definition Routes
export const routes = [
    {
        path: '/admin/dashboard',
        component: () => import('./views/AdminDashboard.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/api/v1/internal/config',
        name: 'InternalConfig',
        handler: 'fetchConfig'
    },
    {
        path: '/api/v2/organizations/:orgId/members',
        name: 'OrgMembers',
        handler: 'listMembers'
    }
];

// 7. Template Literals & Colon Parameters
export async function getDocumentVersion(docId, versionTag) {
    // Endpoint: GET /api/v1/documents/{param}/versions/{param}
    return fetch(`/api/v1/documents/${docId}/versions/${versionTag}`);
}

export async function lookupCatalogItem(sku) {
    // Endpoint: GET /api/v1/catalog/items/:sku
    return axios.get(`/api/v1/catalog/items/${sku}`);
}

// 8. Static API Route Arrays & Objects
export const API_ENDPOINTS = {
    AUTH_LOGIN: '/api/v1/auth/token',
    AUTH_LOGOUT: '/api/v1/auth/revoke',
    SESSION_CHECK: '/api/v1/auth/session',
    EXPORT_METRICS: '/api/v1/reports/export.csv',
    WEBHOOK_SUBSCRIPTIONS: '/api/v1/webhooks/subscriptions'
};

// 9. Additional realistic API patterns
export async function getOrderHistory(page = 1, limit = 50) {
    // Endpoint: GET /api/v1/orders
    const query = `?page=${page}&limit=${limit}&sort=desc`;
    return fetch('/api/v1/orders' + query);
}

export async function submitFeedback(feedback) {
    // Endpoint: POST /api/v1/feedback/submit
    return fetch('/api/v1/feedback/submit', {
        method: 'POST',
        body: JSON.stringify(feedback)
    });
}

export async function getApiVersionManifest() {
    // Endpoint: GET /api/2025-01/manifest
    return axios.get('/api/2025-01/manifest');
}

// 10. Non-API Noise strings (must NOT be extracted as API endpoints)
const UI_STRINGS = [
    '/assets/images/logo.png',
    '/static/css/main.bundle.css',
    '/static/js/vendor.js',
    '/fonts/inter.woff2',
    'https://cdn.example.com/libs/jquery.min.js',
    'https://fonts.googleapis.com/css?family=Roboto',
    'Click here to proceed: /login',
    'Version info: v1.0.4',
    'Documentation is located at https://docs.example.com'
];
