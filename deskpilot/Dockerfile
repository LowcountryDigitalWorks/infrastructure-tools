# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f deskpilot/Dockerfile -t deskpilot-pilot:local .
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY deskpilot-hub /build/deskpilot-hub
COPY deskpilot /build/deskpilot
RUN pip install --upgrade pip \
    && pip install /build/deskpilot-hub /build/deskpilot


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    DESKPILOT_PILOT_HOST=0.0.0.0 \
    DESKPILOT_PILOT_PORT=8080 \
    DESKPILOT_IDENTITY_CONFIG=/app/config/identity.example.json \
    DESKPILOT_TENANTS_CONFIG=/app/config/tenants.example.json \
    DESKPILOT_HUB_CONFIG_DIR=/data/hub \
    DESKPILOT_START_HUB=0 \
    DESKPILOT_DEPLOYMENT_MODE=self-hosted \
    DESKPILOT_PLANS_CONFIG=/app/config/plans.example.json \
    DESKPILOT_ENTITLEMENTS_CONFIG=/app/config/entitlements.example.json \
    DESKPILOT_GOOGLE_CLIENT_ID=replace-with-google-oauth-client-id \
    DESKPILOT_GOOGLE_CLIENT_SECRET=replace-with-google-oauth-client-secret \
    DESKPILOT_GITHUB_CLIENT_ID=replace-with-github-oauth-client-id \
    DESKPILOT_GITHUB_CLIENT_SECRET=replace-with-github-oauth-client-secret \
    DESKPILOT_OIDC_CLIENT_ID=replace-with-oidc-client-id \
    DESKPILOT_OIDC_CLIENT_SECRET=replace-with-oidc-client-secret

RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin deskpilot \
    && mkdir -p /app/config /data/hub \
    && chown -R deskpilot:deskpilot /app /data

COPY --from=builder /opt/venv /opt/venv
COPY --chown=deskpilot:deskpilot deskpilot/config /app/config
COPY --chown=deskpilot:deskpilot deskpilot/packaging/entrypoint.sh /app/entrypoint.sh
RUN chmod 755 /app/entrypoint.sh

USER deskpilot
WORKDIR /app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"

ENTRYPOINT ["/app/entrypoint.sh"]
