# ShadowHunter DP2 — Shadow API Detection

**Shadow API Discovery, Multi-Source Evidence Correlation, and Lifecycle Risk Scoring Platform**

ShadowHunter DP2 is a Django-based cybersecurity web application that discovers, correlates, verifies, and classifies API endpoints—identifying **Registered APIs**, undocumented **Shadow APIs**, deprecated-but-active **Zombie APIs**, and **Unverified Candidates** against an approved OpenAPI/Swagger baseline inventory.

All application source code, templates, connectors, Docker assets, and test suites live under [`Shadow API Detection/`](Shadow%20API%20Detection/).

---

## 1. Cybersecurity Purpose

Modern API estates expand across gateways, microservices, client frontends, and legacy deployments, leaving undocumented ("Shadow") and deprecated ("Zombie") endpoints exposed outside centralized governance. ShadowHunter DP2 ingests passive network captures, server logs, static JavaScript/HTML bundles, Certificate Transparency (CT) logs, DNS records, and approved API specifications, then reconciles endpoint activity using a 90-day UTC observation window and multi-source evidence fusion.

---

## 2. Main Application Features

- **Multi-Source Evidence Ingestion (`Shadow API Detection/scanner/connectors/`):** Built-in upload and parsing connectors for HAR archives, PCAP/PCAPNG captures (`pcap_connector.py`, `pcap_parser.py`), Apache/Nginx server logs, DNS records, Certificate Transparency (`ct_connector.py`), static JavaScript bundles, and HTML documents.
- **Static Route Extraction (`Shadow API Detection/scanner/discovery/`):** Extracts parameterized API routes, WebSocket references, form actions, and `@deprecated` / legacy `/v0/` stale route markers from JS and HTML without executing untrusted scripts.
- **Cross-Source Correlation & Dependency Control (`Shadow API Detection/scanner/correlation/`, `scanner/modules/correlation_engine.py`):** Groups evidence by canonical host/method/path, normalizes naive and aware timestamps to UTC, detects coupled telemetry (e.g., HAR + PCAP within a narrow window, duplicate CT providers), and prevents duplicate confidence inflation.
- **Evidence Quality & Comparative Risk Fusion (`Shadow API Detection/scanner/modules/`):** Combines five-factor explanatory quality assessment (`EvidenceQualityAssessor` in `evidence_quality_assessor.py`) with quality-discounted Bayesian log-odds (`evidence_fusion.py`) and Dempster-Shafer belief combination (`evidence_fusion_ds.py`), plus context-aware risk scoring (`risk_scorer.py`).
- **90-Day API Lifecycle Reconciliation & Spec Diff (`Shadow API Detection/scanner/reconciliation/`, `inventory_*`):** Evaluates discovered endpoints against imported OpenAPI 3.x / Swagger 2.0 catalogs (`ApiInventory`), highlights newly deprecated routes via Spec Diff (`/inventory/compare/`), and classifies endpoints into `REGISTERED_API`, `SHADOW_API`, `ZOMBIE_API`, or `UNVERIFIED_CANDIDATE`.
- **Authenticated Multi-Tenant Web UI & Exports (`Shadow API Detection/scanner/views.py`, `templates/`):** Tenant-isolated scan management, evidence upload dashboard (`/evidence/`, `/logs/upload/`), lifecycle dashboards (`/scan/<id>/results/`), JSON detail APIs, PDF security reports (`ReportLab`), and CSV formula-safe exports (`/scan/<id>/export/csv/`).
- **Asynchronous Background Execution (`Shadow API Detection/shadow_hunter/celery.py`, `scanner/tasks.py`):** Dispatches scans, evidence correlation, and lifecycle reconciliation tasks to Celery workers over Redis using JSON-only serialization.

---

## 3. Application Architecture

1. **Web & Governance Layer (`shadow_hunter/`, `scanner/views.py`, `templates/`):** Handles user authentication, tenant ownership checks, OpenAPI inventory uploads, passive evidence ingestion, and interactive scan dashboards.
2. **Ingestion & Discovery Layer (`scanner/connectors/`, `scanner/discovery/`):** Normalizes heterogeneous traffic and static artifacts into canonical `EndpointEvidence` records with SHA-256 fingerprints and automatic header/query-secret redaction.
3. **Correlation & Evidence Fusion Layer (`scanner/correlation/`, `scanner/modules/`):** Links multi-source records, tracks provenance and conflict flags, discounts evidence by reliability/quality, and stores fused risk scores (`RiskAssessment`).
4. **Reconciliation & Orchestration Layer (`scanner/reconciliation/`, `scanner/orchestrator.py`, `scanner/tasks.py`):** Runs end-to-end scan pipelines synchronously or asynchronously via Celery/Redis and applies 90-day UTC activity lifecycle precedence rules.

---

## 4. Technology Stack

- **Backend Framework:** Python 3.12+, Django 5.x (`Django>=5.0,<6.0`)
- **Task Queue & Broker:** Celery 5.x (`celery>=5.3.0`), Redis 7 (`redis>=5.0.0`)
- **Databases:** SQLite 3 (local development/testing) or PostgreSQL 16 (`psycopg2-binary>=2.9.9`)
- **Scientific & Risk Computation:** NumPy (`>=1.24.0`), SciPy (`>=1.10.0`), scikit-learn (`>=1.3.0`)
- **Parsing, Reporting & Serving:** Requests, BeautifulSoup4, PyYAML, ReportLab, cryptography, python-dotenv, Gunicorn, WhiteNoise
- **Optional Threat Reporting Client:** `google-generativeai` (used only if `GEMINI_API_KEY` is configured)

---

## 5. Prerequisites

- **Python:** 3.12 or later (with `pip` and `venv`)
- **PowerShell:** Windows PowerShell 5.1+ (or POSIX shell on Linux/macOS)
- **Optional Containerized Stack:** Docker Desktop / Docker Engine with Docker Compose v2 (for isolated PostgreSQL 16 + Redis 7 + Gunicorn + Celery worker deployment)

---

## 6. Installation Instructions (Windows PowerShell)

All application commands run from inside the `Shadow API Detection` folder:

```powershell
# 1. Enter the application folder
Set-Location "Shadow API Detection"

# 2. Create and activate an isolated Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install Python dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## 7. Environment Configuration

Inside `Shadow API Detection/`, copy `.env.example` to `.env` before running locally or via Docker Compose:

```powershell
Copy-Item .env.example .env
```

Review key variables in `.env` (see `Shadow API Detection/.env.example` for full definitions):

- `DJANGO_SECRET_KEY`: Set a strong random key (**must not** begin with `django-insecure-` when validating production keys). Required when `DJANGO_DEBUG=False`.
- `DJANGO_DEBUG`: `False` by default. Enabling `True` permits `localhost`/development mode.
- `DJANGO_ALLOWED_HOSTS`: Comma-separated allowed hostnames (`localhost,127.0.0.1,web`).
- `DB_ENGINE` / `USE_POSTGRES`: Defaults to `sqlite` when unset in local Django commands; set `DB_ENGINE=postgres` and `USE_POSTGRES=true` with `POSTGRES_*` credentials for PostgreSQL 16.
- `REDIS_HOST` / `REDIS_PORT` / `REDIS_DB`: Redis broker coordinates (`localhost:6379` locally, `redis:6379` inside Compose).
- `CELERY_TASK_ALWAYS_EAGER`: Set `true` for synchronous single-process execution without a separate Celery worker, or `false` when running Redis + Celery.
- `ALLOW_LOCAL_TARGETS` / `APPROVED_LOCAL_TARGETS` / `ALLOW_INSECURE_SSL`: Disabled (`False`) by default to block SSRF and TLS downgrades (see Section 13).
- `GEMINI_API_KEY` / `CERTSPOTTER_API_KEY`: Optional; leave blank for offline operation.

---

## 8. Database Setup and Migrations

From inside `Shadow API Detection/`, using SQLite for local development (PowerShell):

```powershell
$env:DJANGO_DEBUG = "True"
$env:DB_ENGINE = "sqlite"
python manage.py check
python manage.py migrate
python manage.py createsuperuser
```

---

## 9. Starting the Django Application

From inside `Shadow API Detection/`:

```powershell
$env:DJANGO_DEBUG = "True"
$env:DB_ENGINE = "sqlite"
$env:CELERY_TASK_ALWAYS_EAGER = "true"
python manage.py runserver 127.0.0.1:8000
```

Then open `http://127.0.0.1:8000/accounts/login/` in your browser.

---

## 10. Starting Background Workers (Redis + Celery)

From inside `Shadow API Detection/`, when running asynchronous distributed scans (`CELERY_TASK_ALWAYS_EAGER=false`) against a running Redis broker:

```powershell
$env:CELERY_TASK_ALWAYS_EAGER = "false"
celery -A shadow_hunter worker -Q scans --loglevel=info --concurrency=2
```

Notice in environments without the `celery` package installed, `shadow_hunter/celery.py` falls back to an eager `MockCeleryApp` shim for local single-process testing.

---

## 11. Running Application Tests

Run the application test suite from inside `Shadow API Detection/` using an isolated temporary SQLite test database (PowerShell):

```powershell
Set-Location "Shadow API Detection"
$env:DB_ENGINE = "sqlite"
$env:USE_POSTGRES = "false"
$env:DJANGO_SECRET_KEY = "test-suite-ephemeral-secret-key-value-not-for-prod"
$env:CELERY_TASK_ALWAYS_EAGER = "true"
python manage.py test tests
```

---

## 12. Docker Setup

`Shadow API Detection/Dockerfile` builds a non-root Python 3.12 multi-stage container running Gunicorn with WhiteNoise static asset serving, and `Shadow API Detection/docker-compose.yml` wires PostgreSQL 16, Redis 7, `web`, and `celery_worker` bound strictly to loopback (`127.0.0.1`).

Because `docker-compose.yml` uses `image: shadowhunter-dp2-web:2.4` with `pull_policy: never`, build the image inside `Shadow API Detection/` before starting Compose:

```powershell
Set-Location "Shadow API Detection"
Copy-Item .env.example .env
# Edit .env to set strong DJANGO_SECRET_KEY and POSTGRES_PASSWORD values

docker build -t shadowhunter-dp2-web:2.4 .
docker compose up -d
```

Default Compose host bindings:

- Web UI: `http://127.0.0.1:8001` (`PORT=8001` in `.env.example`)
- PostgreSQL 16: `127.0.0.1:5433`
- Redis 7: `127.0.0.1:6380`

Apply migrations inside the running web container if initializing a fresh PostgreSQL volume:

```powershell
docker compose exec web python manage.py migrate
docker compose exec web python manage.py createsuperuser
```

---

## 13. Important Security Considerations

- **Secret Management:** Never commit `.env`, real `DJANGO_SECRET_KEY` values, database passwords, or third-party API keys. With `DJANGO_DEBUG=False`, startup fails closed (`ImproperlyConfigured`) if `DJANGO_SECRET_KEY` is missing.
- **SSRF & Target-Scope Enforcement (`scanner/utils/network.py`, `scanner/modules/http_client.py`):** Private, loopback, link-local, CGNAT, and cloud metadata IPs are blocked by default (`ALLOW_LOCAL_TARGETS=False`), including DNS resolution and redirect validation. Explicit local lab scanning requires setting `APPROVED_LOCAL_TARGETS` / `APPROVED_LOCAL_CIDRS`.
- **TLS Verification:** Strict certificate verification is enabled by default (`ALLOW_INSECURE_SSL=False`); silent downgrade retries are disabled.
- **Secret Redaction & CSV Safety:** Captured authorization headers, cookies, query secrets (`token`, `api_key`, `access_token`, `secret`, `password`, `authorization`), dashboard rows, JSON API responses, and CSV exports apply centralized redaction and CSV formula-injection neutralization (`'`).
- **JSON-Only Celery Serialization:** Workers explicitly accept `json` only (`CELERY_ACCEPT_CONTENT = ['json']`) to prevent unsafe deserialization.

---

## 14. Troubleshooting

- **`ImproperlyConfigured: DJANGO_SECRET_KEY environment variable is required`:** Set `DJANGO_SECRET_KEY` in `.env` or your shell environment, or set `DJANGO_DEBUG=True` strictly for local development.
- **`Celery` connection refused on Redis:** Ensure Redis is running on `REDIS_HOST:REDIS_PORT`, or set `CELERY_TASK_ALWAYS_EAGER=true` for local synchronous testing.
- **Docker Compose fails with image `shadowhunter-dp2-web:2.4` not found:** Run `docker build -t shadowhunter-dp2-web:2.4 .` inside `Shadow API Detection/` before `docker compose up -d`.
- **Local scan target rejected as out-of-scope / private IP:** Outbound requests block private/loopback addresses by design; approve authorized test hosts explicitly via `ALLOW_LOCAL_TARGETS` and `APPROVED_LOCAL_TARGETS`.

---

## 15. Project Directory Structure

```text
shadow-api-/
├── README.md
├── .gitignore
├── docs/
│   └── API_INVENTORY_IMPORT_GUIDE.md
└── Shadow API Detection/
    ├── manage.py
    ├── requirements.txt
    ├── Dockerfile
    ├── docker-compose.yml
    ├── .dockerignore
    ├── .env.example
    ├── shadow_hunter/          # Django settings, root URLs, ASGI/WSGI, Celery app
    ├── scanner/
    │   ├── ai/                 # Structural, behavioral anomaly, and threat reporter modules
    │   ├── connectors/         # HAR, PCAP/PCAPNG, server logs, DNS, CT, JS, HTML ingestion
    │   ├── correlation/        # Cross-source matching and route/evidence normalization
    │   ├── discovery/          # Static JS/HTML endpoint and stale-route extractors
    │   ├── migrations/         # Django schema migrations (0001 - 0015)
    │   ├── modules/            # Classifier, HTTP verifier, EvidenceQuality, Bayesian/DS fusion, RiskScorer
    │   ├── reconciliation/     # 90-day UTC lifecycle evaluation engine and policy types
    │   ├── utils/              # SSRF/network target scope guards
    │   └── models.py, views.py, forms.py, orchestrator.py, tasks.py, urls.py, admin.py
    ├── templates/              # Django HTML templates (dashboard, governance, uploads, auth)
    ├── static/                 # CSS and frontend JS assets
    ├── scripts/                # Runtime E2E and security validation helper scripts
    └── tests/                  # Django application, connector, discovery, security, and integration tests
```

---

## 16. License and Attribution

- **Project License Status:** **No explicit open-source reuse license has been selected at the repository root.** Unless a separate license file is added by the repository owner, all rights to original source files remain reserved by the author.
- **Documentation Reference:** See [`docs/API_INVENTORY_IMPORT_GUIDE.md`](docs/API_INVENTORY_IMPORT_GUIDE.md) for OpenAPI/Swagger baseline import and specification comparison workflows.
