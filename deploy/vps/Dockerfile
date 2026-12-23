# TALON INVESTIGATOR on a VPS (docker compose + Caddy). Build from the repository root:
#   docker compose -f deploy/vps/docker-compose.yml up -d --build

# 1. The six frozen model files, from the v12 release, checked against their known hash.
FROM python:3.11-slim AS models
ARG MODELS_URL=https://github.com/MOUSTAFA82005/AI-ATTACK-INVESTIGATOR/releases/download/v12.0-final-test/talon-models-v12.zip
ARG MODELS_SHA256=173e8b0674cf71c42da8a873e7dd0db12e05827968bc6e293b935f59eadd688c
ADD ${MODELS_URL} /tmp/models.zip
RUN echo "${MODELS_SHA256}  /tmp/models.zip" | sha256sum -c - \
 && python -c "import zipfile; zipfile.ZipFile('/tmp/models.zip').extractall('/tmp/m')"

# 2. The app.
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AAI_BEHIND_PROXY=1 AAI_DB=/data/app.db
RUN useradd -m -u 1000 app && mkdir -p /data && chown app /data
WORKDIR /home/app/site
COPY deploy/requirements.txt deploy/requirements.txt
RUN pip install --no-cache-dir -r deploy/requirements.txt
# Owned by root: the app can read its own code and models but never change them.
COPY backend backend
COPY ml ml
COPY frontend frontend
COPY --from=models /tmp/m/models/ models/
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"
# One worker on purpose: logins and limits are kept in memory (see the beta plan).
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
