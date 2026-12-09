# zap-mcp-server container (round 6). Non-root, read-only root filesystem friendly, deps
# installed only from the hash-pinned lock. ZAP runs in its own container (dedicated ZAP,
# API key from the secrets manager); this image holds zap-mcp only.
#   docker build -f deploy/Dockerfile -t zap-mcp:0.6.6 .
# Round 6f: both stages use the same base image pinned by digest (the
# multi-platform index of python:3.13-slim, Python 3.13.18 on Debian trixie, read from
# Docker Hub on 2026-12-08). To update: read the new index digest (docker buildx
# imagetools inspect python:3.13-slim), change both FROM lines together, rebuild, re-test.
# Mirror the image into your registry and pin the same digest there.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
WORKDIR /src
COPY requirements.lock requirements-build.lock pyproject.toml README.md ./
COPY zap_mcp ./zap_mcp
# Round 6e (publish scan I-P2): a python:3.13 venv has no setuptools, and the build runs
# without isolation, so the build backend comes from its own hash-pinned lock (setuptools
# only; removed again after the build so the runtime venv holds only requirements.lock).
# Round 6f (Sentinel I-6e-7): pip itself is pinned by hash too. The venv starts with the
# pip bundled in the base image; the first install replaces it with the pinned pip from
# requirements-build.lock, so every later install runs the pinned version.
RUN python -m venv /opt/zap-mcp \
 && /opt/zap-mcp/bin/python -m pip install --no-cache-dir --require-hashes --no-deps -r requirements-build.lock \
 && /opt/zap-mcp/bin/pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock \
 && /opt/zap-mcp/bin/pip install --no-cache-dir --no-deps --no-build-isolation . \
 && /opt/zap-mcp/bin/pip uninstall --yes setuptools \
 && /opt/zap-mcp/bin/pip check

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN groupadd --system --gid 10001 zapmcp \
 && useradd --system --uid 10001 --gid zapmcp --home-dir /var/lib/zap-mcp --shell /usr/sbin/nologin zapmcp \
 && mkdir -p /etc/zap-mcp /var/lib/zap-mcp /var/log/zap-mcp \
 && chown zapmcp:zapmcp /var/lib/zap-mcp /var/log/zap-mcp \
 && chmod 0750 /var/lib/zap-mcp /var/log/zap-mcp
COPY --from=build /opt/zap-mcp /opt/zap-mcp
ENV PATH=/opt/zap-mcp/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# /etc/zap-mcp/policy.json (system policy) is mounted read-only, owned by root; the config
# and secrets come from mounted files / the orchestrator's secret store, never the image.
USER 10001:10001
EXPOSE 8765
# Liveness: the orchestrator probes GET /healthz ({"status":"ok"}, no detail). /metrics needs
# the metrics bearer token (config "metrics").
ENTRYPOINT ["zap-mcp", "--config", "/etc/zap-mcp/config.json"]
