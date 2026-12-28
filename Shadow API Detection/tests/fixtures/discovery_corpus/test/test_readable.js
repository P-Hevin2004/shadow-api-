// Held-Out Test Partition: Complex Readable Multi-Module Frontend (test_readable.js)
import axios from 'axios';

// Environment-based API Gateway Base URL
const API_BASE = process.env.REACT_APP_API_URL || 'https://api.cloud.example.com/v1';

const apiClient = axios.create({
    baseURL: API_BASE,
    timeout: 10000
});

// 1. Nested template literals & complex parameter expressions
export async function getTenantWorkspaceMember(tenantId, workspaceId, memberId) {
    // Nested template literal
    return fetch(`/api/v1/tenants/${tenantId}/workspaces/${workspaceId}/members/${memberId}`, {
        method: 'GET'
    });
}

// 2. Chained Axios calls with custom options
export function updateWorkspaceBilling(workspaceId, planCode) {
    return apiClient.patch(`/workspaces/${workspaceId}/billing`, { plan: planCode });
}

export function terminateWorkspace(workspaceId) {
    return apiClient.delete(`/workspaces/${workspaceId}`);
}

// 3. Dynamic route constant map
export const SYSTEM_ENDPOINTS = {
    DISCOVERY_STATUS: '/api/v1/system/discovery/status',
    SECURITY_METRICS: '/api/v1/system/metrics/security',
    AUDIT_EXPORT_CSV: '/api/v1/system/export/audit.csv'
};

// 4. WebSocket live cluster streaming
export function connectClusterTelemetry(clusterId) {
    return new WebSocket(`wss://telemetry.cloud.example.com/v2/clusters/${clusterId}/events`);
}

// 5. Native XHR with complex headers
export function sendBeaconPing(traceId) {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/v1/telemetry/beacon', true);
    xhr.setRequestHeader('X-Trace-ID', traceId);
    xhr.send('{"ping": true}');
}
