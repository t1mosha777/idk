FROM python:3.14.11-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt requirements-docker.txt ./
RUN pip install --no-cache-dir -r requirements-docker.txt \
    && mkdir -p /var/lib/vector /var/lib/vector-mail \
    && chown 10001:10001 /var/lib/vector /var/lib/vector-mail \
    && chmod 0700 /var/lib/vector /var/lib/vector-mail

COPY *.py ./
COPY static ./static
COPY templates ./templates

USER 10001:10001
CMD ["gunicorn", "app:app", "--bind=0.0.0.0:8000", "--workers=1", "--threads=4", "--worker-connections=64", "--backlog=64", "--timeout=30", "--limit-request-line=4094", "--limit-request-fields=64", "--limit-request-field_size=4096", "--worker-tmp-dir=/tmp", "--forwarded-allow-ips=", "--no-control-socket"]
