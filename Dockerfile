FROM python:3.12-slim

LABEL org.opencontainers.image.title="Lanterna" \
      org.opencontainers.image.description="Docker Container & Volume Data Protection powered by Restic" \
      org.opencontainers.image.source="https://github.com/Stevaz014/Lanterna" \
      org.opencontainers.image.licenses="MIT" \
      lanterna.skip="true"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LANTERNA_DATA_DIR=/data \
    LANTERNA_HOST_ROOT=/host/rootfs \
    TZ=Europe/Rome

RUN apt-get update && apt-get install -y --no-install-recommends \
      restic \
      ca-certificates \
      curl \
      tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/lanterna

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN mkdir -p /data /backups /restore

VOLUME ["/data", "/backups", "/restore"]
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8090/api/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8090"]
