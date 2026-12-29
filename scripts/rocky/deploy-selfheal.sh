#!/usr/bin/env bash
# deploy-selfheal.sh - push keeper-gw-selfheal onto Rocky and enable the timer
#
# Usage (run from your Mac, PAM tunnel must be active):
#   bash scripts/rocky/deploy-selfheal.sh
#
# Or with a custom tunnel port:
#   ROCKY_PORT=2222 bash scripts/rocky/deploy-selfheal.sh

set -euo pipefail

ROCKY_HOST="${ROCKY_HOST:-REPLACE_WITH_ROCKY_HOST}"
ROCKY_USER="${ROCKY_USER:-ec2-user}"
ROCKY_PORT="${ROCKY_PORT:-22}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/REPLACE_WITH_ROCKY_KEY}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SSH=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -p "$ROCKY_PORT" "${ROCKY_USER}@${ROCKY_HOST}")
SCP=(scp -i "$SSH_KEY" -o StrictHostKeyChecking=yes -P "$ROCKY_PORT")

echo "Deploying Keeper gateway self-heal to ${ROCKY_USER}@${ROCKY_HOST}:${ROCKY_PORT}"
echo ""

# Test connectivity
if ! "${SSH[@]}" "echo ok" >/dev/null 2>&1; then
  echo "ERROR: Cannot reach Rocky. Ensure PAM tunnel is active."
  echo ""
  echo "  keeper pam tunnel start <tunnel-uid>"
  echo "  OR set ROCKY_HOST=127.0.0.1 ROCKY_PORT=2222 if tunneled locally"
  exit 1
fi

echo "✓ SSH reachable"

# Stage uploads in a private per-run directory rather than predictable /tmp paths.
REMOTE_STAGE="$("${SSH[@]}" "umask 077 && mktemp -d -t km-selfheal.XXXXXX")"
if [[ -z "$REMOTE_STAGE" || "$REMOTE_STAGE" != /* ]]; then
  echo "ERROR: failed to create remote staging directory" >&2
  exit 1
fi
trap '"${SSH[@]}" "rm -rf -- $(printf "%q" "$REMOTE_STAGE")" >/dev/null 2>&1 || true' EXIT

"${SCP[@]}" "$DIR/keeper-gw-selfheal.sh" "${ROCKY_USER}@${ROCKY_HOST}:${REMOTE_STAGE}/keeper-gw-selfheal.sh"
"${SCP[@]}" "$DIR/keeper-gw-selfheal.service" "${ROCKY_USER}@${ROCKY_HOST}:${REMOTE_STAGE}/keeper-gw-selfheal.service"
"${SCP[@]}" "$DIR/keeper-gw-selfheal.timer" "${ROCKY_USER}@${ROCKY_HOST}:${REMOTE_STAGE}/keeper-gw-selfheal.timer"

echo "✓ Files uploaded"

# Install
STAGE_Q="$(printf '%q' "$REMOTE_STAGE")"
"${SSH[@]}" "
  set -euo pipefail
  for f in keeper-gw-selfheal.sh keeper-gw-selfheal.service keeper-gw-selfheal.timer; do
    test -f ${STAGE_Q}/\$f && test ! -L ${STAGE_Q}/\$f
  done
  sudo install -m 0755 -o root -g root ${STAGE_Q}/keeper-gw-selfheal.sh /usr/local/bin/keeper-gw-selfheal.sh
  sudo install -m 0644 -o root -g root ${STAGE_Q}/keeper-gw-selfheal.service /etc/systemd/system/keeper-gw-selfheal.service
  sudo install -m 0644 -o root -g root ${STAGE_Q}/keeper-gw-selfheal.timer /etc/systemd/system/keeper-gw-selfheal.timer
  sudo systemctl daemon-reload
  sudo systemctl enable --now keeper-gw-selfheal.timer
  sudo systemctl list-timers keeper-gw-selfheal.timer --no-pager
"

echo ""
echo "✓ Selfheal timer installed and enabled on Rocky"
echo "  Runs every 5 minutes. Logs: /var/log/keeper-gw-selfheal.log"
echo ""
echo "To check manually on Rocky:"
echo "  sudo /usr/local/bin/keeper-gw-selfheal.sh"
echo "  sudo journalctl -u keeper-gw-selfheal.service -n 20"
