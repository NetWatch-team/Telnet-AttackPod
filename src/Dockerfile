# Stage 1: Common hardened runtime base
FROM python:3.15-slim AS runtime-base

# Patch base OS packages and create non-root user + runtime directories
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r appuser \
    && useradd -r -g appuser -m -d /home/appuser appuser \
    && mkdir -p /home/appuser/code /var/lib/netwatch /opt/netwatch/builtin \
    && chown -R appuser:appuser /home/appuser /var/lib/netwatch /opt/netwatch

WORKDIR /home/appuser/code

# Install dependencies as root and harden pip/setuptools/ensurepip for Trivy
COPY requirements.txt /tmp/requirements.txt
# hadolint ignore=DL3013,DL3042
RUN /usr/local/bin/python -m pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" "wheel>=0.46.2" \
    && pip install --no-cache-dir -r /tmp/requirements.txt \
    && pip uninstall -y setuptools \
    && rm -rf /usr/local/lib/python3.*/ensurepip /root/.cache /tmp/requirements.txt

# Container-scoped bind address for Docker port mapping (23:2323); monitor.py defaults to 127.0.0.1
ENV TELNET_BIND_HOST=0.0.0.0
ENV TELNET_INTERNAL_PORT=2323

# Expose the internal non-privileged port
EXPOSE 2323

# hadolint ignore=DL3025
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, socket; s = socket.create_connection(('127.0.0.1', int(os.getenv('TELNET_INTERNAL_PORT', '2323'))), timeout=3); s.close()" || exit 1

# Stage 2: LTS self-updating appliance target (Ed25519 A/B supervisor as PID 1)
FROM runtime-base AS lts

ARG SENSOR_VERSION=2.0.0

WORKDIR /opt/netwatch
USER appuser

ENV SENSOR_TYPE=telnet
ENV SENSOR_VARIANT=lts
ENV NETWATCH_SENSOR_VARIANT=lts
ENV SENSOR_CHANNEL=lts
ENV SENSOR_ABI=python-3.12
ENV SENSOR_HEALTH_PORTS=2323
ENV SENSOR_ENTRYPOINT=monitor.py
ENV NETWATCH_BASE_IMAGE_VERSION=${SENSOR_VERSION}

COPY --chown=appuser:appuser lts_supervisor.py release_pubkey.pem /opt/netwatch/
COPY --chown=appuser:appuser monitor.py sensor_core.py /opt/netwatch/builtin/

RUN printf '{"version":"%s","sensor_type":"telnet","abi":"python-3.12"}\n' "${SENSOR_VERSION}" > /opt/netwatch/builtin/manifest.json

VOLUME ["/var/lib/netwatch"]

CMD ["python", "/opt/netwatch/lts_supervisor.py"]

# Stage 3: Standard immutable Docker target (default build target for backward compatibility)
FROM runtime-base AS standard

WORKDIR /home/appuser/code
USER appuser

ENV SENSOR_TYPE=telnet
ENV SENSOR_VARIANT=standard
ENV NETWATCH_SENSOR_VARIANT=standard

COPY --chown=appuser:appuser monitor.py sensor_core.py /home/appuser/code/

CMD ["python", "monitor.py"]
