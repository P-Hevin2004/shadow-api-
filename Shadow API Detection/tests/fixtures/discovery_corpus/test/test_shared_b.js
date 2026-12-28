// Held-Out Test Partition: Multi-File Shared Routes (Module B - test_shared_b.js)
import axios from 'axios';

// Shared routes accessed by Module B (Same endpoint as Module A, identical method)
export function checkInventoryStock(catalogId) {
    return axios.get(`/api/v1/shared/inventory/${catalogId}`);
}

// Shared route with DIFFERENT method (Conflict / Method Separation Scenario)
export function releaseInventoryItem(itemId) {
    return fetch(`/api/v1/shared/inventory/${itemId}/reserve`, { method: 'DELETE' });
}

// Module B private route
export function getModuleBConfig() {
    return fetch('/api/v1/modules/beta/config');
}
