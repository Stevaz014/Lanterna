FROM python:3.12-slim

LABEL org.opencontainers.image.title="Lanterna Agent" \
      org.opencontainers.image.description="Lightweight Media Agent for Lanterna Multi-Node Docker Backups" \
      org.opencontainers.image.source="https://github.com/Stevaz014/Lanterna" \
      org.opencontainers.image.licenses="MIT" \
      lanterna.skip="true"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LANTERNA_HOST_ROOT=/host/rootfs \
    LANTERNA_AGENT_STAGING=/tmp/lanterna-agent-staging \
    TZ=Europe/Rome

RUN apt-get update && apt-get install -y --no-install-recommends \
      restic \
      ca-certificates \
      curl \
      tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/lanterna-agent

COPY agent/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY app/__init__.py ./app/__init__.py
COPY app/docker_service.py ./app/docker_service.py
COPY agent/main.py ./agent/main.py

RUN mkdir -p /tmp/lanterna-agent-staging

EXPOSE 8091

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8091/health || exit 1

CMD ["uvicorn", "agent.main:app", "--host", "0.0.0.0", "--port", "8091"]
