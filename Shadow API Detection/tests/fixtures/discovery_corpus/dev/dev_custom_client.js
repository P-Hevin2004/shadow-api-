// Development Partition: Custom HTTP Client Wrappers (dev_custom_client.js)

class ApiClient {
    constructor(baseUrl = '/api/v1') {
        this.baseUrl = baseUrl;
    }

    async get(path, params) {
        return fetch(`${this.baseUrl}${path}`);
    }

    async post(path, body) {
        return fetch(`${this.baseUrl}${path}`, { method: 'POST', body: JSON.stringify(body) });
    }
}

const httpClient = new ApiClient();

export function fetchUserProfile(id) {
    return httpClient.get(`/users/${id}`);
}

export function createAuditLog(entry) {
    return httpClient.post('/audit/logs', entry);
}

// XHR legacy client
export function legacyUpload(file) {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', '/api/v1/storage/upload');
    xhr.send(file);
}
