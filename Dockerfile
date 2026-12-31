# 语法：docker build -t qsight:local .
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    QS_HOST=0.0.0.0 \
    QS_PORT=8787 \
    QS_DATA_DIR=/data

# agent 真正会用到的基础工具（按需增删）
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl jq ca-certificates nmap dnsutils iproute2 \
        ripgrep vim-tiny less \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 qsight
WORKDIR /app

COPY pyproject.toml README.md ./
COPY qsight ./qsight
RUN pip install --no-cache-dir -e .

# 前端静态产物（构建前先在宿主机执行 cd web && npm ci && npm run build，产物在 web/out）
COPY web/out ./web/out

RUN mkdir -p /data/skills && chown -R qsight:qsight /app /data
USER qsight

ENV QS_SKILLS_DIR=/data/skills

EXPOSE 8787
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/api/health || exit 1

CMD ["python", "-m", "qsight"]
