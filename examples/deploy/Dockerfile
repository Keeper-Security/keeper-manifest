# Pinned by multi-arch index digest; replace with a freshly scanned digest for production builds.
FROM python:3.11.11-slim-bookworm@sha256:081075da77b2b55c23c088251026fb69a7b2bf92471e491ff5fd75c192fd38e5
WORKDIR /opt/keeper-manifest
COPY pyproject.toml ./
COPY src/keeper_manifest ./src/keeper_manifest
# For production, replace requirements-pinned.txt with a minimal runtime-only
# hash-locked lockfile and install with:
#   pip install --isolated --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/req.lock
COPY examples/deploy/requirements-pinned.txt /tmp/req.txt
RUN pip install --isolated --no-cache-dir --only-binary=:all: -r /tmp/req.txt \
 && pip install --isolated --no-cache-dir --no-build-isolation --no-deps .
RUN useradd -r -u 10001 keeper
USER 10001
ENTRYPOINT ["keeper-manifest"]
CMD ["--help"]
