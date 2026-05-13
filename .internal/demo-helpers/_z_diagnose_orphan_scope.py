"""
Diagnostic — subagent Z (G4-retry-retry).

After KSM login + enterprise warmup, scan multiple scopes (MSP-parent default,
each MC switched-into) and report:
- Total user count in params.enterprise['users']
- Whether each orphan email appears (yes / no + status field)

Strictly read-only. No mutations. Captures evidence of where the invited
orphans actually live, beyond the two hypotheses S already disproved.

Output: JSON-shaped dict to stdout per scope. Captured to evidence file by caller.
"""
from __future__ import annotations

import json
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("z-diagnose-orphan-scope")


ORPHANS = [
    ("329108", "msawczyn+acme-corp-admin@augenblik.eu"),
    ("329110", "msawczyn+acme-pam-admin@augenblik.eu"),
    ("329111", "msawczyn+acme-policy-admin@augenblik.eu"),
    ("329109", "msawczyn+acme-msp-child-admin@augenblik.eu"),
    ("329107", "msawczyn+acme-agents-admin@augenblik.eu"),
]


def _scan_scope(params, label):
    enterprise = getattr(params, "enterprise", None) or {}
    users = enterprise.get("users") or []
    user_count = len(users)
    by_email_status = {}
    by_email_lower = {(u.get("username") or "").lower(): u for u in users if isinstance(u, dict)}
    for _mc, email in ORPHANS:
        match = by_email_lower.get(email.lower())
        if match is None:
            by_email_status[email] = {"found": False}
        else:
            by_email_status[email] = {
                "found": True,
                "status": match.get("status"),
                "enterprise_user_id": match.get("enterprise_user_id"),
                "node_id": match.get("node_id"),
                "lock": match.get("lock"),
            }
    return {
        "scope": label,
        "user_count": user_count,
        "orphans": by_email_status,
    }


def main() -> int:
    from keeper_manifest.auth.helper import KsmLoginHelper
    from keepercommander import api as _api
    from keepercommander.commands.msp import SwitchToMcCommand, SwitchToMspCommand

    helper = KsmLoginHelper()
    creds = helper.load_keeper_creds()
    params = helper.keeper_login(**creds)

    if getattr(params, "enterprise", None) is None:
        _api.query_enterprise(params)

    results = []
    results.append(_scan_scope(params, "MSP-parent (post-warmup)"))

    switch_mc = SwitchToMcCommand()
    switch_msp = SwitchToMspCommand()

    for mc_id, _email in ORPHANS:
        try:
            switch_mc.execute(params, mc=str(mc_id))
            # After SwitchToMc, enterprise dict is the MC's scope already
            results.append(_scan_scope(params, f"MC switched (mc={mc_id})"))
        except Exception as exc:  # noqa: BLE001
            results.append({"scope": f"MC switched (mc={mc_id})", "error": f"{type(exc).__name__}: {exc}"})
        finally:
            try:
                switch_msp.execute(params)
            except Exception as exc:  # noqa: BLE001
                log.warning("SwitchToMsp failed after mc=%s: %s", mc_id, exc)

    print(json.dumps(results, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
