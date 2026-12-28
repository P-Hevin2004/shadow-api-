# ==============================================================================
# ShadowHunter — Production Multi-Stage Dockerfile (Phase 2.1)
# ==============================================================================

# ─── Stage 1: Base Runtime Environment ───────────────────────────────────────
FROM python:3.12-slim-bookworm AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    PORT=8000

WORKDIR /app

# Install runtime system libraries (libpq for postgres, curl for health checks)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

# ─── Stage 2: Dependency Builder ─────────────────────────────────────────────
FROM base AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency specifications
COPY requirements.txt /app/

# Build and install Python packages
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --prefix=/install -r requirements.txt

# ─── Stage 3: Production Runner ──────────────────────────────────────────────
FROM base AS runner

# Create non-privileged system user and group with valid home directory
RUN addgroup --system --gid 10001 appgroup && \
    adduser --system --uid 10001 --gid 10001 --home /home/appuser appuser && \
    mkdir -p /home/appuser && chown -R appuser:appgroup /home/appuser

ENV HOME=/home/appuser

# Copy installed Python packages from builder stage
COPY --from=builder /install /usr/local

# Copy application source code with proper ownership
COPY --chown=appuser:appgroup . /app/

ARG GIT_REVISION=unknown
ENV APP_GIT_REVISION=${GIT_REVISION}
LABEL org.opencontainers.image.title="ShadowHunter DP2" \
      org.opencontainers.image.revision="${GIT_REVISION}"

# Prepare persistent and static directories and collect production static assets
RUN mkdir -p /app/media /app/staticfiles /app/logs && \
    DJANGO_SECRET_KEY=collectstatic-build-placeholder DB_ENGINE=sqlite python manage.py collectstatic --noinput && \
    chown -R appuser:appgroup /app/media /app/staticfiles /app/logs

# Switch to non-root user
USER appuser

# Expose internal HTTP port
EXPOSE 8000

# Container health check probing authentication endpoint
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8000/accounts/login/ || exit 1

# Default application server invocation
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "3", "--timeout", "120", "shadow_hunter.wsgi:application"]

