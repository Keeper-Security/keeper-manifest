FROM python:3.11-slim
WORKDIR /opt/keeper-manifest
COPY pyproject.toml ./
COPY keeper_manifest ./keeper_manifest
COPY deploy/requirements-pinned.txt /tmp/req.txt
RUN pip install --no-cache-dir -U pip \
 && pip install --no-cache-dir -r /tmp/req.txt \
 && pip install --no-cache-dir -e .
RUN useradd -r -u 10001 keeper
USER 10001
ENTRYPOINT ["keeper-manifest"]
CMD ["--help"]
