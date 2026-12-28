// Held-Out Test Partition: Adversarial Noise Sample (test_adversarial_noise.js)
// Contains dead code, comments, documentation strings, regexes, math - NO ACTIVE ROUTES!

// 1. Single-line commented-out API references (Dead Code)
// fetch('/api/v1/dead/commented/endpoint', { method: 'POST' });
// const badRoute = axios.get('/api/v1/deprecated/users/old');
// new WebSocket('wss://dead.example.com/ws');

// 2. Multi-line block commented-out API references
/*
export function removeLegacyFeature() {
    return fetch('/api/v1/dead/block/feature', { method: 'DELETE' });
}
const OBSOLETE_ENDPOINTS = [
    '/api/v1/dead/array/endpoint_1',
    '/api/v1/dead/array/endpoint_2'
];
*/

// 3. Documentation string examples (must NOT be extracted as endpoints)
const DOC_STRING_A = "To query the catalog, call the endpoint: GET /api/v1/docs/example/search";
const DOC_STRING_B = "Deprecated route: Please migrate from /api/v0/obsolete to /api/v1/v2";

// 4. Regular expressions and math expressions
const API_PATH_REGEX = /^\/api\/v[0-9]+\/[a-zA-Z0-9_\-]+$/;
const FORMULA = (a, b) => a / b / 100;

// 5. Non-API local string paths
const LOCAL_PATHS = [
    '/etc/shadow',
    'C:\\Windows\\System32\\drivers',
    '../components/Button.jsx',
    './styles/main.scss',
    'file:///home/user/data.json'
];
