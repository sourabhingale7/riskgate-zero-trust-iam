# RiskGate Policy Engine -- layer 5 of the eight-layer architecture.
#
# Pinned base image so the container is reproducible. The configuration is NOT
# copied in: it is bind-mounted read-only at /config/risk_config.yaml by the
# Compose file, so the container and the .NET engine provably read the same file.

FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="RiskGate Policy Engine" \
      org.opencontainers.image.description="PKI-backed risk-adaptive IAM Policy Engine (NIST SP 800-207)" \
      org.opencontainers.image.authors="Sourabh Narayan Ingale" \
      org.opencontainers.image.version="1.0.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    RISKGATE_CONFIG=/config/risk_config.yaml \
    RISKGATE_AUDIT_PATH=/var/log/riskgate/audit.jsonl

WORKDIR /srv/riskgate

# Dependencies first, so a source change does not invalidate the layer cache.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY tests ./tests
COPY pytest.ini ./

# The latency benchmark. It was absent from the image, so the command its own
# docstring documents could not run and the three Python boundaries thesis S6.7
# reports had no exported evidence behind them.
COPY bench_latency.py ./

# Run as an unprivileged user. The audit directory is the one writable path.
RUN useradd --system --create-home --shell /usr/sbin/nologin riskgate \
 && mkdir -p /var/log/riskgate \
 && chown -R riskgate:riskgate /var/log/riskgate /srv/riskgate

USER riskgate

EXPOSE 8000

# The engine is useless if it is answering but mis-configured, so the health check
# asks the application, not the socket.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
    CMD python -c "import urllib.request,sys,json; \
b=json.load(urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)); \
sys.exit(0 if b.get('status')=='ok' and abs(b.get('weights_sum',0)-1.0)<1e-9 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
