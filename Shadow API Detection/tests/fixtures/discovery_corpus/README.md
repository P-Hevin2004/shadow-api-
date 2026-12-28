# ShadowHunter — Static API Discovery Evaluation Corpus (Phase 2.5-B)
========================================================================

## 1. Corpus Purpose & Strict Research Charter
This corpus provides an independent, version-controlled ground truth benchmark for evaluating
passive static JavaScript and HTML API endpoint discovery within ShadowHunter.

**Strict Dissertation Invariant Title:**
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"

## 2. Partitioning Philosophy
To avoid data contamination and evaluate generalization, the corpus is strictly divided into two disjoint partitions:

- **Development Partition (`dev/`):**
  Used during extractor development, pattern calibration, and unit testing.
  - `dev_spa.js`: Typical single-page app patterns (Fetch, Axios, basic Router).
  - `dev_portal.html`: Basic HTML forms, meta tags, and data attributes.
  - `dev_custom_client.js`: Custom HTTP client wrappers (`httpClient.get`, `requestService.post`).
  - `dev_manifest.json`: Ground-truth expected endpoints and negative samples for dev.

- **Held-Out Test Partition (`test/`):**
  Strictly isolated from initial pattern engineering to provide an uncompromised evaluation:
  - `test_readable.js`: Complex multi-module code with nested templates, environment-based base URLs (`process.env.API_URL`), router maps.
  - `test_minified.js`: High-density minified/uglified bundle (whitespace-stripped, mangled identifiers).
  - `test_shared_a.js` & `test_shared_b.js`: Multi-file scenarios testing cross-file route deduplication and consistency.
  - `test_portal_advanced.html`: Complex HTML featuring nested forms, relative paths, external APIs, multiple script blocks, malformed markup.
  - `test_adversarial_noise.js`: Adversarial samples containing dead code, commented-out API paths, documentation examples, regexes, math.
  - `test_adversarial_noise.html`: Standard web navigation (`<a>`), stylesheets, tracking pixels, favicon, SVG icons.
  - `test_manifest.json`: Complete ground-truth labels for all test fixtures.

## 3. Ground-Truth Annotation Taxonomy
Every ground-truth entry defines:
- `path`: Canonical expected endpoint route template (e.g. `/api/v1/users/{userId}`).
- `method`: HTTP verb (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `WEBSOCKET`, or `UNKNOWN`).
- `category`: Classification category (`API_ENDPOINT`, `STATIC_ASSET`, `NAVIGATION_LINK`, `COMMENTED_CODE`, `DOC_EXAMPLE`).
- `source_file`: Originating fixture file.
- `is_websocket`: Boolean flag distinguishing WebSocket protocols.
- `api_version`: Expected semantic API version (`v1`, `v2`, etc.).
