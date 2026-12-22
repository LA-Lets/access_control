# syntax=docker/dockerfile:1
FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY . .

# Private dependencies need a GitHub token. It is passed as a BuildKit secret so that it never
# reaches the image, its history or the build arguments:
#   docker build --secret id=gh_token,env=GH_TOKEN .
RUN --mount=type=secret,id=gh_token set -e; \
    if [ -s /run/secrets/gh_token ]; then \
      export GIT_CONFIG_COUNT=1; \
      export GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/gh_token)@github.com/.insteadOf"; \
      export GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi; \
    pip install --no-cache-dir ".[server]"

EXPOSE 8000

# FORWARDED_ALLOW_IPS lists the proxies whose X-Forwarded-For header is believed. The default
# covers Docker's own networks; set it to the gateway's address to narrow it further.
CMD ["python", "docker_entrypoint.py", "sh", "-c", "alembic upgrade head && exec python -m uvicorn os_acm.main:app --host 0.0.0.0 --port ${PORT:-8000} --root-path /backend/lets/acm --proxy-headers --forwarded-allow-ips=${FORWARDED_ALLOW_IPS:-127.0.0.1,172.16.0.0/12,192.168.0.0/16}"]
