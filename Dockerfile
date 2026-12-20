# Root Justice / Artex Antidote — Zero-Dependency Defensive Shield Container
# Runs as an unprivileged non-root user on pure Python stdlib.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --shell /usr/sbin/nologin rootjustice
WORKDIR /app

COPY pyproject.toml README.md ./
COPY artex_antidote ./artex_antidote

RUN pip install --no-cache-dir --no-deps . \
    && mkdir -p /data \
    && chown -R rootjustice:rootjustice /app /data

USER rootjustice

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)" || exit 1

ENTRYPOINT ["root-justice"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080", "--evidence", "/data/evidence.jsonl"]
