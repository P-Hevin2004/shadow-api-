// Held-Out Test Partition: Multi-File Shared Routes (Module A - test_shared_a.js)
import axios from 'axios';

// Shared routes accessed by Module A
export function getSharedInventory(catalogId) {
    return axios.get(`/api/v1/shared/inventory/${catalogId}`);
}

export function reserveInventoryItem(itemId) {
    return fetch(`/api/v1/shared/inventory/${itemId}/reserve`, { method: 'POST' });
}

// Module A private route
export function getModuleAConfig() {
    return fetch('/api/v1/modules/alpha/config');
}
