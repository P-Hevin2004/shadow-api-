# API Inventory Import & Governance User Guide

---

## 1. Grounding API Lifecycle Classification

In the ShadowHunter framework, declaring an endpoint as **Registered**, **Shadow**, or **Zombie** fundamentally requires comparing empirical traffic/discovery observations against an approved baseline specification:

- **Registered API:** An active endpoint explicitly documented in an approved OpenAPI/Swagger specification and not marked as deprecated.
- **Shadow API:** An active endpoint responding in production that is absent from all approved specifications.
- **Zombie API:** An active endpoint responding in production that is present in the inventory but explicitly marked `deprecated: true`.
- **Unverified Candidate:** An endpoint identified via historical OSINT (e.g. Wayback snapshots) that has not yet been verified active on the live network, or for which no approved catalog baseline exists.

Without an imported specification, the system intentionally preserves epistemic integrity by classifying discovered endpoints as `UNVERIFIED_CANDIDATE` rather than fabricating false-positive Shadow alerts.

---

## 2. Supported Specification Formats

The ingestion engine (`scanner/modules/endpoint_classifier.py:import_inventory_from_raw`) accepts:
1. **OpenAPI 3.0.x / 3.1.x:** JSON and YAML formats.
   - Extracts server URLs from `servers[].url`.
   - Ingests all operations under `paths`.
   - Recognizes parameter templates (e.g., `/{userId}`, `/{orderId}`).
   - Detects `deprecated: true` at both operation and path levels.
2. **Swagger 2.0:** JSON and YAML formats.
   - Extracts host from `host` and `basePath`.
   - Ingests HTTP operations under `paths`.
   - Detects `deprecated: true`.

---

## 3. Route Template Normalization

Runtime requests often target concrete parameter values (e.g. `/api/v1/orders/849204` or `/users/d4e5f6-7890`), whereas API specifications document abstract templates (e.g. `/api/v1/orders/{orderId}` or `/users/:userId`).

ShadowHunter applies route normalization (`normalize_api_route`):
1. **UUID Replacement:** Standard 36-character hexadecimal GUIDs/UUIDs are collapsed into `{param}`.
2. **Numeric ID Replacement:** Integer sequences in path segments are collapsed into `{param}`.
3. **OpenAPI Parameter Brackets:** `{variableName}` is mapped to `{param}`.
4. **Express/Colon Syntax:** `:variableName` is mapped to `{param}`.
5. **Hexadecimal Hashes:** SHA/MD5 token hashes are collapsed into `{param}`.

*Example:*  
Specification: `GET /api/v1/users/{userId}/invoices` $\rightarrow$ `GET:/api/v1/users/{param}/invoices`  
Discovered URL: `GET https://target.com/api/v1/users/49102/invoices` $\rightarrow$ `GET:/api/v1/users/{param}/invoices`  
Result: **Exact Match $\rightarrow$ REGISTERED_API**.

---

## 4. Step-by-Step Import Walkthrough

### Step 1: Open the Import Interface
- In the sidebar navigation under **API Governance**, click **Import OpenAPI** (or click the **Import OpenAPI Baseline** button on any Scan Results page).

### Step 2: Configure Metadata & Scope
- **Specification Name:** Enter a descriptive name (e.g., *Apache Hadoop YARN REST Specification*).
- **Version:** Specify version (e.g. `3.3.4`), or leave blank to auto-extract from `info.version`.
- **Target Host / Domain:** Enter the domain this catalog governs (e.g., `hadoop.apache.org`). Leave blank to apply this baseline globally across all scans.

### Step 3: Provide Specification Content
- **Option A (File Upload):** Choose a `.json`, `.yaml`, or `.yml` specification file.
- **Option B (Direct Paste):** Paste raw JSON or YAML text into the editor.

### Step 4: Reclassify Linked Scan
- If arriving from a Scan Results page, the form automatically pre-links the `scan_id`.
- Ensure the toggle **Immediately reclassify Scan #X endpoints against this specification** is enabled.
- Click **Parse & Import Specification**.

Upon completion, all endpoints for that scan are evaluated against the imported catalog, converting candidates into Registered, Shadow, or Zombie APIs.

---

## 5. Comparing Specification Versions (Spec Diff)

To track API drift and detect newly deprecated routes:
1. Navigate to **API Governance $\rightarrow$ Spec Diff**.
2. Select **Version A** (Baseline / Older specification) and **Version B** (Updated specification).
3. Click **Diff Specs**.

The engine computes a four-part differential:
- **Added Routes:** Endpoints introduced in Version B.
- **Removed Routes:** Endpoints dropped from Version B.
- **Retained Routes:** Routes persisting across both versions.
- **Newly Deprecated Routes:** Routes marked active in Version A that are newly marked `deprecated: true` in Version B. These represent high-priority **Zombie API** candidates if observed in production traffic.

