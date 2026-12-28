// Development Partition: Basic SPA Source (dev_spa.js)
import axios from 'axios';

// Fetch standard calls
export async function getDashboardData() {
    const res = await fetch('/api/v1/dashboard/stats', { method: 'GET' });
    return res.json();
}

export async function submitRegistration(payload) {
    return fetch('/api/v1/users/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
}

// Axios standard calls
export function getProductDetails(productId) {
    return axios.get(`/api/v1/products/${productId}`);
}

export function deleteProduct(productId) {
    return axios.delete(`/api/v1/products/${productId}`);
}

// Router definitions
export const devRoutes = [
    { path: '/api/v1/health', handler: 'statusCheck' },
    { path: '/api/v2/telemetry/:channelId', handler: 'streamTelemetry' }
];

// WebSocket reference
export function initLiveFeed() {
    return new WebSocket('wss://stream.dev.local/v1/feed');
}

// Static asset noise
const ASSETS = [
    '/assets/img/spinner.gif',
    '/static/css/theme.css'
];
