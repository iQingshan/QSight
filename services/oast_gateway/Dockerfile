# syntax=docker/dockerfile:1
#
# Standalone QSight OAST Gateway image.
# Build context is THIS directory only (services/oast_gateway); no main QSight
# code, web assets, prompts or data are copied into the image:
#
#   docker build -t qsight-oast-gateway services/oast_gateway
#
# In the deployment compose file this is:
#   build: { context: ../../services/oast_gateway, dockerfile: Dockerfile }
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    OAST_GATEWAY_HOST=0.0.0.0 \
    OAST_GATEWAY_PORT=8080 \
    OAST_GATEWAY_DB_PATH=/data/oast_gateway.sqlite3

WORKDIR /app

# Dedicated unprivileged user for the gateway process.
RUN groupadd --system --gid 10001 gateway \
    && useradd --system --uid 10001 --gid gateway --no-create-home --home-dir /app --shell /usr/sbin/nologin gateway

# Dependencies first for better layer caching.
COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

# Only the gateway package itself (module name `oast_gateway` inside the image).
COPY . /app/oast_gateway
RUN rm -rf /app/oast_gateway/__pycache__ \
    && mkdir -p /data \
    && chown -R gateway:gateway /app /data

USER 10001:10001

# SQLite database lives on the /data volume (WAL + SHM files are created there).
VOLUME ["/data"]
# Not published to the host by the compose file; Caddy reaches it on the
# internal network as gateway:8080.
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).read()"]

# __main__ validates OAST_GATEWAY_API_KEY / port and runs uvicorn with access
# logging disabled (callback URLs/tokens must not be logged).
CMD ["python", "-m", "oast_gateway"]
