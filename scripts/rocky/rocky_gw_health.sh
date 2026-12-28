#!/usr/bin/env bash
# NOTE: DNS-fix logic duplicated in keeper-gw-selfheal.sh - keep in sync.
# rocky_gw_health.sh - check + auto-fix Keeper gateway on Rocky (EC2)
#
# Usage:
#   bash scripts/rocky_gw_health.sh [--fix] [--ssh-host HOST] [--ssh-user USER]
#
# Defaults: SSH host=REPLACE_WITH_ROCKY_HOST, user=ec2-user (PAM tunnel must be active)
# --fix applies all repairs automatically; without it, report only.
#
# Protected KSM UIDs (never delete):
#   <lab-gw-app-uid> - lab GW KSM application
#   <lab-gw-config-uid> - LW Gateway Configuration record

set -euo pipefail

ROCKY_HOST="${ROCKY_HOST:-REPLACE_WITH_ROCKY_HOST}"
ROCKY_USER="${ROCKY_USER:-ec2-user}"
FIX=false
VPC_DNS="${KEEPER_GW_DOCKER_DNS_PRIMARY:-REPLACE_WITH_VPC_DNS}"
if [[ "$VPC_DNS" == "REPLACE_WITH_VPC_DNS" ]]; then
  echo "ERROR: set KEEPER_GW_DOCKER_DNS_PRIMARY before running" >&2
  exit 78
fi
if ! python3 -I -c "import ipaddress, sys; ipaddress.ip_address(sys.argv[1])" "$VPC_DNS" 2>/dev/null; then
  echo "ERROR: KEEPER_GW_DOCKER_DNS_PRIMARY must be a valid IP address" >&2
  exit 78
fi
DOCKER_DNS="$(python3 -I -c "import json, sys; print(json.dumps({'dns': [sys.argv[1], '1.1.1.1']}))" "$VPC_DNS")"
GW_CONTAINER_NAME="${GW_CONTAINER_NAME:-keeper-gateway}"
# Pin an immutable image digest instead of :latest.
GW_IMAGE="${GW_IMAGE:-keepersecurity/keeper-gateway@sha256:REPLACE_WITH_VERIFIED_GATEWAY_DIGEST}"
PROBE_IMAGE="${PROBE_IMAGE:-alpine@sha256:REPLACE_WITH_VERIFIED_ALPINE_DIGEST}"
ERRORS=0
FIXES=0

while [[ $# -gt 0 ]]; do
  case $1 in
    --fix) FIX=true ;;
    --ssh-host) ROCKY_HOST="$2"; shift ;;
    --ssh-user) ROCKY_USER="$2"; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
  shift
done

SSH=(ssh -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes "${ROCKY_USER}@${ROCKY_HOST}")
REMOTE_GW_CONTAINER=$(printf '%q' "$GW_CONTAINER_NAME")
REMOTE_PROBE_IMAGE=$(printf '%q' "$PROBE_IMAGE")

log()  { echo "[$(date +%H:%M:%S)] $*"; }
ok()   { echo "[$(date +%H:%M:%S)] ✓ $*"; }
warn() { echo "[$(date +%H:%M:%S)] ⚠ $*"; ERRORS=$((ERRORS+1)); }
fix()  { echo "[$(date +%H:%M:%S)] 🔧 $*"; FIXES=$((FIXES+1)); }

# ── 1. SSH reachability ────────────────────────────────────────────────────
log "CHECK: SSH to ${ROCKY_USER}@${ROCKY_HOST}"
if ! "${SSH[@]}" "echo ok" >/dev/null 2>&1; then
  warn "SSH unreachable - is PAM tunnel active?"
  echo ""
  echo "To start tunnel:"
  echo "  python3 keeper-vault-rbi-pam-testenv/scripts/pam_tunnel_from_ksm.py start"
  exit 2
fi
ok "SSH reachable"

# ── 2. Docker running ──────────────────────────────────────────────────────
log "CHECK: Docker daemon"
if ! "${SSH[@]}" "systemctl is-active docker" >/dev/null 2>&1; then
  warn "Docker not running"
  if $FIX; then
    fix "Starting Docker"
    "${SSH[@]}" "sudo systemctl start docker"
  fi
else
  ok "Docker running"
fi

# ── 3. Docker DNS config ───────────────────────────────────────────────────
log "CHECK: Docker DNS (/etc/docker/daemon.json)"
CURRENT_DNS=$("${SSH[@]}" "cat /etc/docker/daemon.json 2>/dev/null || echo '{}'" )
if echo "$CURRENT_DNS" | python3 -I -c "import json,sys; d = json.load(sys.stdin); dns = d.get('dns', []); sys.exit(0 if sys.argv[1] in dns and '1.1.1.1' in dns else 1)" "$VPC_DNS" 2>/dev/null; then
  ok "Docker DNS configured (${VPC_DNS}, 1.1.1.1)"
else
  warn "Docker DNS missing or wrong (got: ${CURRENT_DNS})"
  if $FIX; then
    fix "Writing /etc/docker/daemon.json"
    printf '%s\n' "$DOCKER_DNS" | "${SSH[@]}" "set -euo pipefail; sudo mkdir -p /etc/docker; t=\$(sudo mktemp /etc/docker/.daemon.json.XXXXXX); sudo tee \"\$t\" > /dev/null; sudo chmod 0644 \"\$t\"; sudo mv -f \"\$t\" /etc/docker/daemon.json"
    fix "Restarting Docker"
    "${SSH[@]}" "sudo systemctl restart docker"
    sleep 5
  fi
fi

# ── 4. DNS resolution from inside Docker ──────────────────────────────────
log "CHECK: DNS resolution (connect.keepersecurity.com from alpine)"
if "${SSH[@]}" "sudo docker run --rm ${REMOTE_PROBE_IMAGE} nslookup connect.keepersecurity.com" >/dev/null 2>&1; then
  ok "Docker DNS resolves keepersecurity.com"
else
  warn "Docker DNS cannot resolve keepersecurity.com"
  if $FIX && ! "${SSH[@]}" "cat /etc/docker/daemon.json 2>/dev/null" | grep -qF -- "$VPC_DNS"; then
    fix "DNS not yet fixed - re-applying daemon.json patch"
    printf '%s\n' "$DOCKER_DNS" | "${SSH[@]}" "set -euo pipefail; sudo mkdir -p /etc/docker; t=\$(sudo mktemp /etc/docker/.daemon.json.XXXXXX); sudo tee \"\$t\" > /dev/null; sudo chmod 0644 \"\$t\"; sudo mv -f \"\$t\" /etc/docker/daemon.json && sudo systemctl restart docker"
    sleep 5
  fi
fi

# ── 5. Gateway container running ──────────────────────────────────────────
log "CHECK: Gateway container (${GW_CONTAINER_NAME})"
GW_STATUS=$("${SSH[@]}" "sudo docker inspect --format='{{.State.Status}}' ${REMOTE_GW_CONTAINER} 2>/dev/null || echo 'missing'")
if [[ "$GW_STATUS" == "running" ]]; then
  ok "Gateway container running"
else
  warn "Gateway container status: ${GW_STATUS}"
  if $FIX; then
    if [[ "$GW_STATUS" == "exited" || "$GW_STATUS" == "created" ]]; then
      fix "Restarting existing gateway container"
      "${SSH[@]}" "sudo docker start ${REMOTE_GW_CONTAINER}"
    else
      warn "Container missing - cannot auto-start without a token. Mint a one-time token:"
      echo "  keeper pam gateway add --name ${GW_CONTAINER_NAME} --one-time-token"
      echo "  Then: sudo docker run -d --name ${GW_CONTAINER_NAME} --restart unless-stopped -e TOKEN=<token> ${GW_IMAGE}"
    fi
  fi
fi

# ── 6. Gateway container logs (last 5 lines) ──────────────────────────────
log "INFO: Gateway container recent logs"
"${SSH[@]}" "sudo docker logs --tail 5 ${REMOTE_GW_CONTAINER} 2>/dev/null" | sed 's/^/  /' || true

# ── 7. Check Keeper gateway online via Commander ──────────────────────────
log "CHECK: Keeper gateway status (keeper pam gateway list)"
GW_LIST=$(keeper pam gateway list 2>/dev/null | grep -iF -- "${GW_CONTAINER_NAME}" | head -3 || true)
if echo "$GW_LIST" | grep -qi "online\|connected"; then
  ok "Keeper reports gateway ONLINE"
elif [[ -n "$GW_LIST" ]]; then
  warn "Keeper reports gateway NOT online: ${GW_LIST}"
else
  warn "Gateway not found in 'keeper pam gateway list'"
fi

# ── Summary ───────────────────────────────────────────────────────────────
echo ""
echo "══════════════════════════════════════════"
if [[ $ERRORS -eq 0 ]]; then
  echo "✓ All checks passed. Rocky gateway healthy."
else
  echo "⚠  ${ERRORS} issue(s) found."
  if $FIX; then
    echo "🔧 ${FIXES} fix(es) applied."
  else
    echo "   Re-run with --fix to auto-repair."
  fi
fi
echo "══════════════════════════════════════════"
exit $ERRORS
