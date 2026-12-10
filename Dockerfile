FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY . .

ARG GH_TOKEN=""
RUN set -e; \
    if [ -n "$GH_TOKEN" ]; then \
      git config --global url."https://x-access-token:${GH_TOKEN}@github.com/".insteadOf "https://github.com/"; \
    fi; \
    pip install --no-cache-dir ".[server]"; \
    if [ -n "$GH_TOKEN" ]; then \
      git config --global --unset-all url."https://x-access-token:${GH_TOKEN}@github.com/".insteadOf || true; \
    fi

ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "eval \"$(python -c 'from dotenv import dotenv_values; import shlex; [print(f\"export {k}={shlex.quote(v or str())}\") for k, v in dotenv_values(\".env\").items()]')\" && alembic upgrade head && exec python -m uvicorn os_acm.main:app --host 0.0.0.0 --port ${PORT:-8000} --root-path /backend/lets/acm --proxy-headers --forwarded-allow-ips='*'"]
