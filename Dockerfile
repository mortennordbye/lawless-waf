# syntax=docker/dockerfile:1

# ---- ui: build the SPA. Only the `app` stage needs this, so `dev` (tests, `make up`) never
#      pays for a node install — the dev UI is served by Vite from a bind mount instead.
FROM node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS ui
WORKDIR /fe
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ---- base: API runtime (lean) ----------------------------------------------
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS base

# Azure CLI: the app reuses the operator's ambient `az login` session (mounted at runtime).
# git: read a waf-exclusions.tf from a mounted repo at a chosen branch/ref (EXCLUSIONS_ROOT).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git \
    && curl -sL https://aka.ms/InstallAzureCLIDeb | bash \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Install the locked set, so the image runs the versions CI tested.
COPY pyproject.toml uv.lock ./
COPY src ./src
# uv is mounted, not copied: nothing installs at runtime, so it stays out of the image.
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    uv export --frozen --no-dev --no-emit-project -o /tmp/requirements.txt \
 && uv pip install --system --no-cache -r /tmp/requirements.txt \
 && uv pip install --system --no-cache --no-deps .

ENV DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8000

CMD ["uvicorn", "lawless_waf.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "3"]

# ---- dev: adds test/lint tools, editable install so mounted src is live -----
FROM base AS dev
COPY tests ./tests
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    uv export --frozen --extra dev --no-dev --no-emit-project -o /tmp/requirements-dev.txt \
 && uv pip install --system --no-cache -r /tmp/requirements-dev.txt \
 && uv pip install --system --no-cache --no-deps -e .

# ---- app: base + the built UI, served by the API itself. This is the published image:
#      one `docker run`, whole app on :8000, no clone and no compose.
FROM base AS app
COPY --from=ui /fe/dist ./static
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["uvicorn", "lawless_waf.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "3"]
