#!/usr/bin/env bash
# NOTE: DNS-fix logic duplicated in rocky_gw_health.sh - keep in sync.
# /usr/local/bin/keeper-gw-selfheal.sh
# Runs on Rocky itself - no external SSH needed.
# Checks and auto-fixes Docker DNS + Keeper gateway container.
# Install: systemd timer (keeper-gw-selfheal.timer) every 5 minutes.

set -euo pipefail

GW_CONTAINER="${KEEPER_GW_CONTAINER:-keeper-gateway}"
# Pin immutable image digests instead of :latest.
GW_IMAGE="${KEEPER_GW_IMAGE:-keepersecurity/keeper-gateway@sha256:REPLACE_WITH_VERIFIED_GATEWAY_DIGEST}"
PROBE_IMAGE="${KEEPER_PROBE_IMAGE:-alpine@sha256:REPLACE_WITH_VERIFIED_ALPINE_DIGEST}"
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
LOG="/var/log/keeper-gw-selfheal.log"
FIXED=0

write_daemon_json() {
  mkdir -p /etc/docker
  local tmp_cfg
  tmp_cfg="$(mktemp /etc/docker/.daemon.json.XXXXXX)"
  printf '%s\n' "$DOCKER_DNS" > "$tmp_cfg"
  chmod 0644 "$tmp_cfg"
  mv -f "$tmp_cfg" "$DAEMON_JSON"
}

log()  { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG"; }
fixed(){ echo "[$(date '+%Y-%m-%d %H:%M:%S')] FIX: $*" | tee -a "$LOG"; FIXED=$((FIXED+1)); }

# Refuse symlinked log path before rotating/appending as root
if [ -L "$LOG" ]; then
  echo "ERROR: refusing symlinked log file: $LOG" >&2
  exit 1
fi

# Rotate log if >5MB
[ -f "$LOG" ] && [ "$(stat -c%s "$LOG" 2>/dev/null || echo 0)" -gt 5242880 ] && \
  mv "$LOG" "${LOG}.1" && touch "$LOG"

log "--- selfheal run ---"

# ── 1. Docker daemon DNS ──────────────────────────────────────────────────
DAEMON_JSON="/etc/docker/daemon.json"
DNS_OK=false
if [ -f "$DAEMON_JSON" ] && [ ! -L "$DAEMON_JSON" ]; then
  if python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); dns=d.get('dns', []); sys.exit(0 if sys.argv[2] in dns and '1.1.1.1' in dns else 1)" "$DAEMON_JSON" "$VPC_DNS" 2>/dev/null; then
    DNS_OK=true
  fi
fi

if ! $DNS_OK; then
  fixed "Writing $DAEMON_JSON with VPC DNS"
  write_daemon_json
  systemctl restart docker
  sleep 8
fi

# ── 2. Docker running ─────────────────────────────────────────────────────
if ! systemctl is-active docker >/dev/null 2>&1; then
  fixed "Starting Docker"
  systemctl start docker
  sleep 5
fi

# ── 3. DNS resolution test ────────────────────────────────────────────────
if ! docker run --rm --pull never "$PROBE_IMAGE" nslookup connect.keepersecurity.com >/dev/null 2>&1; then
  # Pull pinned probe image if missing, then retry
  docker pull "$PROBE_IMAGE" >/dev/null 2>&1 || true
  if ! docker run --rm "$PROBE_IMAGE" nslookup connect.keepersecurity.com >/dev/null 2>&1; then
    fixed "DNS still broken - re-applying daemon.json and restarting Docker"
    write_daemon_json
    systemctl restart docker
    sleep 8
  fi
fi

# ── 4. Gateway container ──────────────────────────────────────────────────
CONTAINER_STATUS=$(docker inspect --format='{{.State.Status}}' "$GW_CONTAINER" 2>/dev/null || echo "missing")

case "$CONTAINER_STATUS" in
  running)
    log "Gateway container: running ✓"
    ;;
  exited|paused|dead)
    fixed "Gateway container was '$CONTAINER_STATUS' - restarting"
    docker start "$GW_CONTAINER"
    sleep 5
    NEW_STATUS=$(docker inspect --format='{{.State.Status}}' "$GW_CONTAINER" 2>/dev/null || echo "unknown")
    log "Gateway container after restart: $NEW_STATUS"
    ;;
  missing)
    log "WARN: Gateway container '$GW_CONTAINER' not found - needs manual token to recreate"
    log "      Run: docker run -d --name $GW_CONTAINER --restart unless-stopped -e TOKEN=<one-time-token> $GW_IMAGE"
    ;;
  *)
    log "WARN: Gateway container status unknown: $CONTAINER_STATUS"
    ;;
esac

# ── 5. Ensure container has restart policy ────────────────────────────────
RESTART_POLICY=$(docker inspect --format='{{.HostConfig.RestartPolicy.Name}}' "$GW_CONTAINER" 2>/dev/null || echo "none")
if [[ "$RESTART_POLICY" != "unless-stopped" && "$RESTART_POLICY" != "always" ]]; then
  fixed "Setting restart policy to unless-stopped"
  docker update --restart unless-stopped "$GW_CONTAINER" 2>/dev/null || true
fi

# ── Summary ───────────────────────────────────────────────────────────────
if [ $FIXED -gt 0 ]; then
  log "Selfheal complete: $FIXED fix(es) applied"
else
  log "All healthy - no fixes needed"
fi
