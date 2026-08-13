#!/usr/bin/env bash
set -euo pipefail
umask 077

info() {
  printf '[INFO] %s\n' "$*"
}

compose() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

TRUST_DOMAIN="${TRUST_DOMAIN:-acme.com}"
SPIFFE_ID="${SPIFFE_ID:-spiffe://${TRUST_DOMAIN}/ns/prod/sa/ci-runner}"
AUDIENCE="${AUDIENCE:-keeper-manifest}"

info "starting SPIRE server"
compose up -d spire-server

server_cid="$(compose ps -q spire-server)"
info "waiting for spire-server healthcheck"
for _ in {1..60}; do
  status="$(docker inspect --format '{{.State.Health.Status}}' "${server_cid}" 2>/dev/null || true)"
  if [[ "${status}" == "healthy" ]]; then
    break
  fi
  sleep 2
done

status="$(docker inspect --format '{{.State.Health.Status}}' "${server_cid}" 2>/dev/null || true)"
if [[ "${status}" != "healthy" ]]; then
  info "spire-server did not become healthy"
  exit 1
fi

info "creating join token"
token_output="$(compose exec -T spire-server /opt/spire/bin/spire-server token generate -ttl 600)"
join_token="$(printf '%s\n' "${token_output}" | awk '/Token:/ {print $2; exit}')"
if [[ -z "${join_token}" ]]; then
  info "could not parse join token"
  exit 1
fi
printf '%s\n' "${join_token}" > .join_token

info "starting SPIRE agent"
JOIN_TOKEN="${join_token}" compose up -d --force-recreate spire-agent

info "waiting for spire-agent workload API"
for _ in {1..60}; do
  if compose exec -T spire-agent /opt/spire/bin/spire-agent healthcheck -socketPath /tmp/spire-agent/api.sock >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

if ! compose exec -T spire-agent /opt/spire/bin/spire-agent healthcheck -socketPath /tmp/spire-agent/api.sock >/dev/null 2>&1; then
  info "spire-agent did not become healthy"
  exit 1
fi

parent_id="spiffe://${TRUST_DOMAIN}/spire/agent/join_token/${join_token}"
info "creating demo workload registration entry"
compose exec -T spire-server /opt/spire/bin/spire-server entry create \
  -parentID "${parent_id}" \
  -spiffeID "${SPIFFE_ID}" \
  -selector unix:uid:0 \
  -jwtSVIDTTL 600 >/dev/null

info "minting test JWT-SVID"
jwt_output="$(compose exec -T spire-agent /opt/spire/bin/spire-agent api fetch jwt \
  -socketPath /tmp/spire-agent/api.sock \
  -audience "${AUDIENCE}" \
  -spiffeID "${SPIFFE_ID}")"
printf '%s\n' "${jwt_output}" | awk '/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/ {print; exit}' > .test_jwt_svid

if [[ ! -s .test_jwt_svid ]]; then
  info "could not parse minted JWT-SVID"
  exit 1
fi

info "JWKS ready at http://localhost:8081/v1/jwks/${TRUST_DOMAIN}"
info "JWT-SVID saved to ${SCRIPT_DIR}/.test_jwt_svid"
