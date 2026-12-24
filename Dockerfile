# mailcow-mcp. Build: docker build --build-arg VERSION=1.2.3 .

# Tag 3.13.18-alpine3.25. Change tag and digest together.
FROM python:3.13.18-alpine3.25@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS base


FROM base AS build
# Tag 0.13.6
COPY --from=ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON=/usr/local/bin/python3 UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock LICENSE ./
# Exactly the versions and hashes in uv.lock, and only ready-made packages: nothing is compiled.
RUN uv sync --locked --no-dev --no-install-project --no-build
COPY src ./src
# Offline: uv builds this package itself, so nothing without a hash in uv.lock can get in.
RUN uv sync --locked --no-dev --no-editable --offline
# The container cannot write byte code later, because its file system is read-only.
RUN python3 -m compileall -q -j 0 --invalidation-mode unchecked-hash .venv/lib


FROM base
ARG VERSION=dev
LABEL org.opencontainers.image.title="mailcow-mcp" \
      org.opencontainers.image.description="Remote MCP server that gives AI clients access to a mailcow mailbox" \
      org.opencontainers.image.source="https://github.com/JoeRu/mailcow-mcp" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION"
# Security updates that are newer than the base image. So builds differ from day to day.
RUN apk upgrade --no-cache
# No pip, and no program that gives more rights to whoever starts it.
# New volumes take owner and mode of /data and /secret.
RUN rm -rf /usr/local/lib/python3.13/site-packages/* /usr/local/lib/python3.13/ensurepip \
        /usr/local/bin/pip* \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && python3 -m compileall -q -j 0 --invalidation-mode unchecked-hash /usr/local/lib/python3.13 \
    && install -d -o 10211 -g 10211 -m 0700 /data /secret
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10211:10211
VOLUME ["/data", "/secret"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s --retries=3 \
    CMD ["python3", "-c", "from http.client import HTTPConnection as C; c = C('127.0.0.1', 8080, timeout=4); c.request('GET', '/healthz'); raise SystemExit(c.getresponse().status != 200)"]
ENTRYPOINT ["python3", "-m", "mailcow_mcp"]
