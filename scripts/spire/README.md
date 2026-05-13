Run a local SPIRE stack so Keeper Manifest can validate SPIFFE identities offline.

## Prerequisites

- Docker
- Docker Compose

## Quick start

```bash
cd scripts/spire
bash bootstrap.sh
```

## What it creates

- SPIRE server with the federation JWKS endpoint on `http://localhost:8081`
- SPIRE agent with its workload API socket at `/tmp/spire-agent/api.sock`
- Demo workload registration entry for `spiffe://acme.com/ns/prod/sa/ci-runner`
- `.join_token` containing the short-lived agent join token
- `.test_jwt_svid` containing a minted JWT-SVID for local tests

## Use with Keeper Manifest

```bash
keeper-manifest spiffe-verify --jwt-file .test_jwt_svid --manifest manifests/spiffe-rules.yaml
```

## Teardown

```bash
docker compose down -v
```
