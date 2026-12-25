FROM python:3.12-slim

ARG INSTALL_SECGEMINI=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROBER_HOST=0.0.0.0 \
    PROBER_PORT=8090 \
    PROBER_CACHE_DB=/data/prober_cache.sqlite3 \
    TIKTOKEN_CACHE_DIR=/app/.tiktoken_cache

WORKDIR /app

# Install runtime dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && if [ "$INSTALL_SECGEMINI" = "1" ]; then pip install --no-cache-dir sec-gemini; fi

# Pre-warm tiktoken encodings so container works even in restricted/offline networks
RUN mkdir -p /app/.tiktoken_cache /data \
    && python -c "import tiktoken; tiktoken.get_encoding('o200k_base'); tiktoken.get_encoding('cl100k_base')" || true

# Copy ONLY core runtime source files (never .env or eval datasets)
COPY config.py library.py prober.py prober_server.py ./

# Run as non-root user
RUN useradd --create-home --shell /usr/sbin/nologin prober \
    && chown -R prober:prober /app /data
USER prober

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)" || exit 1

# Default: HTTP microservice (override command for one-shot CLI usage: `python prober.py --cve ...`)
CMD ["gunicorn", "--bind", "0.0.0.0:8090", "--workers", "2", "--threads", "4", "--timeout", "300", "prober_server:app"]
