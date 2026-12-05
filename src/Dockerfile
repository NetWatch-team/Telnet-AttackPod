FROM python:3.12-slim

# Patch base OS packages and create a non-root user
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r appuser \
    && useradd -r -g appuser -m appuser

WORKDIR /home/appuser/code

# Install dependencies as root, then switch
COPY requirements.txt .
# hadolint ignore=DL3013,DL3042
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY monitor.py .
RUN chown -R appuser:appuser /home/appuser/code

USER appuser

# Container-scoped bind address for Docker port mapping (23:2323); monitor.py defaults to 127.0.0.1
ENV TELNET_BIND_HOST=0.0.0.0

# Expose the internal non-privileged port
EXPOSE 2323

# hadolint ignore=DL3025
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import socket; s = socket.socket(); s.settimeout(3); s.connect(('127.0.0.1', 2323)); s.close()" || exit 1

CMD ["python", "monitor.py"]