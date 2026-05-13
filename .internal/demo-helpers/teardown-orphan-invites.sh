#!/usr/bin/env bash
# ============================================================
# teardown-orphan-invites.sh
#
# Pre-bootstrap teardown of the 5 invited orphan admin users that linger
# from the rejected email-invite path (Phase D, evidence 16-*). After
# teardown, the corresponding 01-mc-admin-bootstraps manifests will plan
# as CREATE rather than NOOP, enabling the G4 bootstrap demo flow.
#
# Authored by subagent-g3-2026-05-14. NOT auto-executed by G3 — invoke from
# G4 (live execution dispatch) only.
#
# Usage:
#   .internal/demo-helpers/teardown-orphan-invites.sh           # LIVE (deletes)
#   .internal/demo-helpers/teardown-orphan-invites.sh --dry-run # prints intent
#
# Exit codes:
#   0 — all 5 orphans deleted successfully (or already absent)
#   non-0 — at least one deletion failed; check stderr
#
# Prerequisites (G4 will verify before invoking):
#   - ~/.keeper/ksm-config.json bound to lab KSM app (wxNn0UfiavpSDehFzg8Mig)
#   - KSM record gu9SvWBHRlPsmRhtjvRX9A is the MSP admin's
#     "Lab Master ADMIN msawczyn+msplab@acme-demo.com"
#   - keepercommander >= the version used by keeper_manifest is importable
#     (verified: python3 -c "import keepercommander, keeper_manifest.auth")
#   - The MSP admin's device is approved against keepersecurity.com (L063
#     auto-retry mitigates TOTP rotation race; see Phase F evidence 27-*).
#
# Wire model:
#   1. with-msp-auth.sh exports KEEPER_MANIFEST_LOGIN_HELPER=ksm and points
#      at the lab KSM record.
#   2. This script invokes python3 with a small inline driver that uses
#      keeper_manifest.auth.KsmLoginHelper to log in once → KeeperParams.
#   3. For each (target_mc_id, email) — orphans live in MSP-parent scope,
#      so delete WITHOUT switching to MC scope:
#        a. EnterpriseUserCommand(email, delete=True, force=True).
#        b. 6-second sleep between deletes per L063 mitigation.
#      Earlier revisions of this helper wrapped the delete in
#      SwitchToMc/SwitchToMsp; that returned `User not found: Skipping`
#      because the orphans were created at MSP-parent scope by Phase D and
#      never moved into any MC's enterprise. See evidence/63 RCA.
#   4. The same KsmLoginHelper auto-retry covers a TOTP race during the
#      initial login (Phase F, commit 379cade).
#
# The enterprise warmup after login (api.query_enterprise) primes the
# MSP-parent enterprise dict so EnterpriseUserCommand can resolve the
# orphan emails to user identities — same pattern documented in L062 /
# evidence 55.
# ============================================================

set -euo pipefail

# Resolve repo root: script lives at .internal/demo-helpers/<this>.sh → two levels up.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

# (mc_enterprise_id, email) tuples — order matches the inventory table in
# the G3 dispatch and the bootstrap manifests in 01-mc-admin-bootstraps/.
# enterprise_ids verified against demo/msp-lab/manifests/00-msp-environment.yaml
# and 01-mc-admin-bootstraps/<slug>.yaml (target_mc:).
ORPHANS=(
  "329108|msawczyn+acme-corp-admin@augenblik.eu"
  "329110|msawczyn+acme-pam-admin@augenblik.eu"
  "329111|msawczyn+acme-policy-admin@augenblik.eu"
  "329109|msawczyn+acme-msp-child-admin@augenblik.eu"
  "329107|msawczyn+acme-agents-admin@augenblik.eu"
)

echo "== teardown-orphan-invites.sh =="
echo "Date:     $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "Mode:     $([ "${DRY_RUN}" -eq 1 ] && echo DRY-RUN || echo LIVE)"
echo "Targets:  ${#ORPHANS[@]} orphan(s) across 5 MCs"
echo

if [[ "${DRY_RUN}" -eq 1 ]]; then
  for row in "${ORPHANS[@]}"; do
    mc="${row%%|*}"
    email="${row#*|}"
    echo "would: enterprise-user --delete ${email} --force (mc tag: ${mc}, scope: MSP-parent)"
  done
  echo
  echo "== done (DRY-RUN — no Commander calls issued) =="
  exit 0
fi

# LIVE path — drive via keeper_manifest.auth.KsmLoginHelper. The
# with-msp-auth.sh wrapper exports the KEEPER_MANIFEST_* env vars and
# enforces the KSM config presence.
exec demo/msp-lab/scripts/with-msp-auth.sh python3 - "$@" <<'PYEOF'
"""
Inline driver for teardown-orphan-invites.sh — LIVE path.

Logs in once via KsmLoginHelper, warms the MSP-parent enterprise dict, and
deletes each orphan via EnterpriseUserCommand at MSP-parent scope (no
SwitchToMc — orphans were created at MSP-parent scope by Phase D).
"""
from __future__ import annotations

import logging
import os
import sys
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("teardown-orphan-invites")

# Mirror the ORPHANS list from bash — kept here as the single source of
# truth for the LIVE python path so the wire is auditable in-process.
ORPHANS: list[tuple[str, str]] = [
    ("329108", "msawczyn+acme-corp-admin@augenblik.eu"),
    ("329110", "msawczyn+acme-pam-admin@augenblik.eu"),
    ("329111", "msawczyn+acme-policy-admin@augenblik.eu"),
    ("329109", "msawczyn+acme-msp-child-admin@augenblik.eu"),
    ("329107", "msawczyn+acme-agents-admin@augenblik.eu"),
]

INTER_MC_SLEEP_SECONDS = 6  # L063 TOTP rotation race mitigation between switches.


def main() -> int:
    try:
        from keeper_manifest.auth.helper import KsmLoginHelper
    except ImportError as exc:
        log.error("cannot import keeper_manifest.auth.helper: %s", exc)
        log.error("install keeper-manifest in editable mode: pip install -e .")
        return 65

    try:
        from keepercommander.commands.enterprise import EnterpriseUserCommand
    except ImportError as exc:
        log.error("cannot import keepercommander commands: %s", exc)
        log.error("install keepercommander: pip install keepercommander")
        return 66

    helper = KsmLoginHelper()
    creds = helper.load_keeper_creds()
    log.info("KSM creds loaded for %s", creds.get("email", "<unknown>"))
    params = helper.keeper_login(**creds)

    # Warm the enterprise dict so EnterpriseUserCommand can resolve the
    # orphan emails to user identities at MSP-parent scope. Pattern mirrors
    # keeper_manifest/providers/_commander_mixins/msp.py:_with_mc_context
    # (L062 / evidence 55 + 63).
    from keepercommander import api as _api_warmup
    if getattr(params, "enterprise", None) is None:
        _api_warmup.query_enterprise(params)

    log.info("MSP login OK; starting orphan deletions at MSP-parent scope")

    delete_user = EnterpriseUserCommand()

    failures: list[tuple[str, str, str]] = []
    # All 5 orphans live in MSP-parent enterprise scope (created by Phase D
    # apply at MSP-parent context). Delete at MSP-parent scope; SwitchToMc
    # is wrong here because the orphans aren't OWNED by any MC. The mc_id
    # is retained in the log line for audit traceability only.
    # See .internal/evidence/msp-lab/63-g4retry-blocker-teardown-mc-scope-mismatch-2026-05-14.md.
    for idx, (mc_id, email) in enumerate(ORPHANS, start=1):
        log.info(
            "[%d/%d] enterprise-user --delete %s (mc tag: %s, scope: MSP-parent)",
            idx,
            len(ORPHANS),
            email,
            mc_id,
        )
        try:
            delete_user.execute(
                params,
                email=[email],
                delete=True,
                force=True,
            )
            log.info("[%d/%d] deleted %s (mc tag: %s)", idx, len(ORPHANS), email, mc_id)
        except Exception as exc:  # noqa: BLE001
            log.error(
                "[%d/%d] delete FAILED for %s (mc tag: %s): %s",
                idx,
                len(ORPHANS),
                email,
                mc_id,
                exc,
            )
            failures.append((mc_id, email, str(exc)))
        if idx < len(ORPHANS):
            time.sleep(INTER_MC_SLEEP_SECONDS)

    if failures:
        log.error("teardown completed with %d failure(s):", len(failures))
        for mc_id, email, reason in failures:
            log.error("  mc=%s email=%s reason=%s", mc_id, email, reason)
        return 1

    log.info("teardown completed cleanly — %d orphan(s) removed", len(ORPHANS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
PYEOF
