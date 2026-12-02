# Single-tenant, long-lived REA backend. Persistent data mounts at /var/forge.
# Project owner needs only an Android or Windows browser.
FROM python:3.12-trixie
RUN apt-get update && apt-get install -y --no-install-recommends clang cmake libllvm19 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY web/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
WORKDIR /opt/rea-seed
COPY . .
ENV RF_SEED_DIR=/opt/rea-seed \
    RF_PROJECT_ROOT=/var/forge/project \
    RF_DATA_DIR=/var/forge/runtime \
    PYTHONUNBUFFERED=1
RUN chmod 755 /opt/rea-seed/web/start.sh && mkdir -p /var/forge
EXPOSE 8000
CMD ["/opt/rea-seed/web/start.sh"]