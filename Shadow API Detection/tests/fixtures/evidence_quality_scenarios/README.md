# SHADOWHUNTER — EVIDENCE QUALITY EVALUATION SCENARIOS
## INDEPENDENT BENCHMARK SUITE (PHASE 2.6-A)

**Strict Dissertation Invariant Title:**  
`Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods`

**Academic Program:** Master of Engineering / Cyber Security  
**Milestone:** Phase 2.6-A: Evidence Quality Assessment & Explainability Framework  
**Research Freeze Reference:** `a632a23` (0 diff lines)

---

## 1. Overview & Evaluation Principles

This evaluation suite defines 15 distinct, independently labelled evidence scenarios designed to validate the six core dimensions of the Phase 2.6-A explainability framework:
1. Freshness estimation and missing timestamp handling.
2. Provenance traceability and secret redaction.
3. Verification state boundaries (preventing false active claims from static code or DNS).
4. Correlation-aware dependency analysis (detecting HAR/PCAP coupled telemetry and duplicate observations).
5. Factual conflict detection (method conflicts, host divergence, inventory version conflicts).
6. Composite quality indicator calculation with explicit penalties.

---

## 2. 15 Labelled Scenarios Inventory

| ID | Scenario Key | Category | Core Characteristics & Challenge | Expected Outcome |
| :---: | :--- | :--- | :--- | :--- |
| **01** | `scenario_fresh_http` | Freshness | Server log timestamped 2 days prior to reference time. | `VERY_FRESH`, $Q_{\text{fresh}} \ge 0.90$. |
| **02** | `scenario_historical_http` | Freshness | Server log timestamped 400 days prior. | `HISTORICAL`, $Q_{\text{fresh}} \le 0.20$. |
| **03** | `scenario_missing_timestamp` | Freshness | Evidence record missing `observed_at`. | `UNDETERMINED`, `missing_observed_at` flagged. |
| **04** | `scenario_incomplete_pcap` | Verification | Truncated TCP payload (`is_truncated=True`). | Verification state: `INCOMPLETE`. |
| **05** | `scenario_dns_only` | Verification | DNS A-record observation on hostname. | Verification state: `STRUCTURALLY_VALIDATED` (no route proof). |
| **06** | `scenario_ct_only` | Verification | Certificate Transparency log for subdomain. | Verification state: `STRUCTURALLY_VALIDATED` (asset only). |
| **07** | `scenario_js_only` | Verification | Static JS regex discovery. | `is_active=False`, `STRUCTURALLY_VALIDATED`. |
| **08** | `scenario_html_only` | Verification | HTML form action discovery. | `is_active=False`, `STRUCTURALLY_VALIDATED`. |
| **09** | `scenario_har_pcap_duplicate` | Dependency | Identical HTTP transaction in both HAR and PCAP. | Coupled telemetry detected, dependency penalty applied. |
| **10** | `scenario_multi_source_independent` | Dependency | Server log + OpenAPI spec + CT log. | 3 independent classes, 0 dependency penalty. |
| **11** | `scenario_conflicting_methods` | Conflict | Source A reports GET, Source B reports DELETE. | `has_conflicts=True`, `CONFLICTING_HTTP_METHODS`. |
| **12** | `scenario_inventory_version_conflict` | Conflict | Active traffic on route marked deprecated in inventory. | `has_conflicts=True`, `DEPRECATED_SPEC_YET_ACTIVE_TRAFFIC`. |
| **13** | `scenario_stale_js_reference` | Stale | JS reference with `@deprecated` tag and `/v0/` path. | Flagged `is_stale=True`, reason recorded. |
| **14** | `scenario_missing_provenance` | Provenance | Missing source URL, record ID, and fingerprint. | Low provenance score $\le 0.35$. |
| **15** | `scenario_malformed_evidence` | Robustness | Malformed raw URI with invalid percent encoding. | Rejected or sanitized without crash. |
