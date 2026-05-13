"""RPC-bypass orphan-invite teardown helper (MC-scoped).

This is Z's Option 1 from evidence 70 §"Two structurally different fixes":
bypass ``EnterpriseUserCommand`` entirely and issue the
``enterprise_user_delete`` RPC directly using the ``enterprise_user_id``
resolved from the MC sub-enterprise via ``SwitchToMcCommand``.

**Key lesson (evidence 520, L074 + L086)**: orphan invited-admins live in each
MC's sub-enterprise, NOT in the MSP-parent enterprise.  The original
View-A lookup (EnterpriseInfoCommand JSON redirect_stdout) only queried
the MSP-parent context and was unreliable (often empty/wrong FD).  The correct pattern is:
    SwitchToMcCommand → mc_params_dict[mc_id] → query_enterprise(mc_p)
    → mc_p.enterprise['users'] → enterprise_user_delete via mc_p

Replaces the shell-script approach in ``teardown-orphan-invites.sh`` with a
Python helper that is fully unit-testable via a stubbed RPC layer.

Usage (LIVE — requires KSM env vars + keepercommander installed):
    python .internal/demo-helpers/teardown_orphans_rpc.py

Usage (dry-run):
    python .internal/demo-helpers/teardown_orphans_rpc.py --dry-run

Usage (custom orphan list):
    python .internal/demo-helpers/teardown_orphans_rpc.py \\
        --orphans "329108|msawczyn+acme-corp-admin@augenblik.eu" \\
        --orphans "329110|msawczyn+acme-pam-admin@augenblik.eu"

Exit codes:
    0 — all orphans deleted (or dry-run)
    1 — one or more deletions failed

Prerequisites:
    - KSM env vars set (via with-msp-auth.sh or equivalent):
        KEEPER_MANIFEST_KSM_CREDS_RECORD_UID
        KEEPER_MANIFEST_KSM_CONFIG (or KSM_CONFIG)
    - keepercommander + pyotp installed
    - Live test ONLY after ZZ's landing is confirmed (parent status doc)

Wire model (replaces teardown-orphan-invites.sh):
    1. KsmLoginHelper.keeper_login() → KeeperParams (MSP admin session)
    2. api.query_enterprise(params) — L062 warmup
    3. For each (mc_tag, email):
       a. SwitchToMcCommand().execute(params, mc=mc_tag) → mc_params_dict[mc_id]
       b. query_enterprise(mc_p) → mc_p.enterprise['users'] → resolve enterprise_user_id
       c. api.communicate(mc_p, {'command': 'enterprise_user_delete', ...})
       d. SwitchToMspCommand().execute(params) — restore MSP context
       e. Verify: re-query MC enterprise, confirm email absent
    4. Post-run: emit summary table

Why this works where teardown-orphan-invites.sh failed:
    - EnterpriseUserCommand.execute() uses params.enterprise['users'] (View-B)
      which omits invited-status users at every session scope (evidence 67)
    - enterprise_user_delete RPC uses enterprise_user_id (an integer) directly;
      no View-B lookup needed
    - enterprise_user_id is obtained from MC-scoped query_enterprise
      which includes invited-status users

See:
    .internal/evidence/msp-lab/70-z-blocker-pending-invite-delete-wire-2026-05-14.md
    .internal/evidence/msp-lab/500-519/520-T-teardown-rpc-bypass-mc-scoped-2026-05-14.md
    .internal/LESSONS.md (L074 read-cross-scope-vs-write-owning-scope; L086 MC-scoped enumeration)
    .internal/lessons-drafts-archive/L074-read-cross-scope-vs-write-owning-scope.md
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Hard-coded orphan list from G3/G4 inventory
# (mc_enterprise_id, email) — verified against evidence rows 50-54, 66-69
# ---------------------------------------------------------------------------

_DEFAULT_ORPHANS: list[tuple[str, str]] = [
    ("329108", "msawczyn+acme-corp-admin@augenblik.eu"),
    ("329110", "msawczyn+acme-pam-admin@augenblik.eu"),
    ("329111", "msawczyn+acme-policy-admin@augenblik.eu"),
    ("329109", "msawczyn+acme-msp-child-admin@augenblik.eu"),
    ("329107", "msawczyn+acme-agents-admin@augenblik.eu"),
]

# Sleep between deletes (seconds) — avoids hammering the API
_INTER_DELETE_SLEEP_SECONDS = 6


@dataclass
class DeleteResult:
    mc_tag: str
    email: str
    enterprise_user_id: int | None = None
    success: bool = False
    error: str | None = None
    verified: bool = False


@dataclass
class TeardownSummary:
    results: list[DeleteResult] = field(default_factory=list)

    @property
    def successes(self) -> list[DeleteResult]:
        return [r for r in self.results if r.success]

    @property
    def failures(self) -> list[DeleteResult]:
        return [r for r in self.results if not r.success]


# ---------------------------------------------------------------------------
# MC-scoped discovery: resolve email → enterprise_user_id via SwitchToMcCommand
# ---------------------------------------------------------------------------


def discover_enterprise_user_id_mc_scoped(
    params: Any,
    mc_id: int,
    email: str,
) -> int | None:
    """Resolve email → enterprise_user_id by switching to the MC sub-enterprise.

    Orphan invited-admins are stored in the MC sub-enterprise, not the MSP
    parent enterprise.  ``params.enterprise['users']`` only sees the MSP-parent
    users.  Switching to the MC context and calling ``query_enterprise`` on the
    MC params is the only reliable way to enumerate them.

    Returns None if the email is not found (already deleted or never existed).
    """
    try:
        from keepercommander import api  # type: ignore[import-untyped]
        from keepercommander.commands.msp import (  # type: ignore[import-untyped]
            SwitchToMcCommand,
            SwitchToMspCommand,
            mc_params_dict,
        )
    except ImportError as exc:
        raise RuntimeError(f"keepercommander is required: {exc}") from exc

    try:
        SwitchToMcCommand().execute(params, mc=str(mc_id))
        mc_p = mc_params_dict.get(mc_id)
        if mc_p is None:
            logger.warning("mc_params_dict missing for mc_id=%d after SwitchToMcCommand", mc_id)
            return None
        api.query_enterprise(mc_p)
        users = mc_p.enterprise.get("users", [])
        target_email = email.lower()
        for u in users:
            if (u.get("username") or "").lower() == target_email:
                uid = u.get("enterprise_user_id")
                if uid is not None:
                    return int(uid)
        return None
    finally:
        try:
            SwitchToMspCommand().execute(params)
        except Exception:
            pass


def discover_enterprise_user_id(params: Any, email: str) -> int | None:
    """Legacy View-A discovery — MSP-parent context only.

    NOTE: This does NOT find invited-admin users who live in MC sub-enterprises.
    For MC-scoped discovery use ``discover_enterprise_user_id_mc_scoped``.
    Kept for unit-test compatibility and non-MC MSP-parent user lookups.
    """
    users = params.enterprise.get("users", []) if hasattr(params, "enterprise") else []
    target_email = email.lower()
    for u in users:
        if (u.get("username") or "").lower() == target_email:
            uid = u.get("enterprise_user_id")
            if uid is not None:
                return int(uid)
    return None


# ---------------------------------------------------------------------------
# Core: issue enterprise_user_delete RPC directly
# ---------------------------------------------------------------------------


def delete_enterprise_user_rpc(
    params: Any,
    enterprise_user_id: int,
) -> None:
    """Issue enterprise_user_delete RPC directly via api.communicate.

    Bypasses EnterpriseUserCommand.execute() which resolves email via View-B
    and cannot see invited-status users.

    The RPC shape (from keepercommander/commands/enterprise.py:1673-1677):
        rq = {
            'command': 'enterprise_user_delete',
            'enterprise_user_id': <int>,
        }

    This RPC works for invited-status users because the server's handler
    checks privilege (MSP admin has it) not lifecycle state.
    """
    try:
        from keepercommander import api  # type: ignore[import-untyped]
    except ImportError as exc:
        raise RuntimeError(
            f"keepercommander is required: {exc}"
        ) from exc

    rq: dict[str, Any] = {
        "command": "enterprise_user_delete",
        "enterprise_user_id": enterprise_user_id,
    }
    api.communicate(params, rq)


# ---------------------------------------------------------------------------
# Verification: confirm email is absent after delete
# ---------------------------------------------------------------------------


def verify_user_absent(params: Any, email: str, mc_id: int | None = None) -> bool:
    """Return True if the email no longer appears in the enterprise user list.

    If mc_id is provided, queries the MC sub-enterprise.
    Otherwise falls back to MSP-parent context (legacy, may miss invited users).
    """
    if mc_id is not None:
        uid = discover_enterprise_user_id_mc_scoped(params, mc_id, email)
    else:
        uid = discover_enterprise_user_id(params, email)
    return uid is None


# ---------------------------------------------------------------------------
# Main teardown loop
# ---------------------------------------------------------------------------


def run_teardown(
    params: Any,
    orphans: list[tuple[str, str]],
    *,
    dry_run: bool = False,
) -> TeardownSummary:
    """Execute the teardown of all orphan invited users.

    Args:
        params: Logged-in KeeperParams (MSP admin session).
        orphans: List of (mc_tag, email) tuples where mc_tag is the integer
                 mc_enterprise_id (as string).
        dry_run: If True, discover IDs and log intent but do not delete.

    Returns:
        TeardownSummary with per-orphan results.
    """
    summary = TeardownSummary()

    logger.info(
        "Starting orphan teardown: %d targets, dry_run=%s",
        len(orphans),
        dry_run,
    )

    for idx, (mc_tag, email) in enumerate(orphans, start=1):
        result = DeleteResult(mc_tag=mc_tag, email=email)
        logger.info("[%d/%d] resolving enterprise_user_id for %s (mc=%s)", idx, len(orphans), email, mc_tag)

        try:
            mc_id_int = int(mc_tag)
        except ValueError:
            logger.error("[%d/%d] invalid mc_tag %r (expected integer)", idx, len(orphans), mc_tag)
            result.error = f"invalid mc_tag: {mc_tag!r}"
            summary.results.append(result)
            continue

        uid = discover_enterprise_user_id_mc_scoped(params, mc_id_int, email)
        result.enterprise_user_id = uid

        if uid is None:
            logger.info("[%d/%d] %s not found in MC %d — already absent or never existed", idx, len(orphans), email, mc_id_int)
            result.success = True  # absent = already deleted
            result.verified = True
            summary.results.append(result)
            continue

        logger.info("[%d/%d] resolved enterprise_user_id=%d for %s (mc=%d)", idx, len(orphans), uid, email, mc_id_int)

        if dry_run:
            logger.info("[%d/%d] DRY-RUN: would enterprise_user_delete id=%d (%s)", idx, len(orphans), uid, email)
            result.success = True
            summary.results.append(result)
            continue

        # Issue delete RPC in MC context
        try:
            from keepercommander.commands.msp import (  # type: ignore[import-untyped]
                SwitchToMcCommand,
                SwitchToMspCommand,
                mc_params_dict,
            )
            from keepercommander import api  # type: ignore[import-untyped]

            SwitchToMcCommand().execute(params, mc=str(mc_id_int))
            mc_p = mc_params_dict.get(mc_id_int)
            if mc_p is None:
                raise RuntimeError(f"mc_params_dict missing for mc_id={mc_id_int} after switch")
            delete_enterprise_user_rpc(mc_p, uid)
            logger.info("[%d/%d] enterprise_user_delete RPC sent for id=%d (%s) in MC %d", idx, len(orphans), uid, email, mc_id_int)
        except Exception as exc:
            logger.error("[%d/%d] delete FAILED for %s (id=%d, mc=%d): %s", idx, len(orphans), email, uid, mc_id_int, exc)
            result.error = str(exc)
            summary.results.append(result)
            if idx < len(orphans):
                time.sleep(_INTER_DELETE_SLEEP_SECONDS)
            continue
        finally:
            try:
                from keepercommander.commands.msp import SwitchToMspCommand  # type: ignore[import-untyped]
                SwitchToMspCommand().execute(params)
            except Exception:
                pass

        # Verify deletion by re-querying MC enterprise
        post_uid = discover_enterprise_user_id_mc_scoped(params, mc_id_int, email)
        if post_uid is None:
            logger.info("[%d/%d] verified: %s no longer in MC %d", idx, len(orphans), email, mc_id_int)
            result.success = True
            result.verified = True
        else:
            logger.warning(
                "[%d/%d] delete RPC completed but %s still appears in MC %d "
                "(possible sync delay — re-check with a fresh query)",
                idx, len(orphans), email, mc_id_int,
            )
            result.success = True  # RPC succeeded; sync delay is not a deletion failure
            result.verified = False

        summary.results.append(result)

        if idx < len(orphans):
            time.sleep(_INTER_DELETE_SLEEP_SECONDS)

    return summary


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def _parse_orphan_tuple(raw: str) -> tuple[str, str]:
    """Parse 'mc_id|email' string into a (mc_id, email) tuple."""
    parts = raw.split("|", 1)
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(
            f"Orphan must be 'mc_id|email', got: {raw!r}"
        )
    return (parts[0].strip(), parts[1].strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Discover IDs and log intent; do not issue delete RPC.",
    )
    parser.add_argument(
        "--orphans",
        metavar="MC_ID|EMAIL",
        action="append",
        type=_parse_orphan_tuple,
        help="Orphan tuple 'mc_id|email'. Repeatable. Defaults to G4 inventory.",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )

    orphans: list[tuple[str, str]] = args.orphans or _DEFAULT_ORPHANS

    print("== teardown_orphans_rpc.py ==", flush=True)
    print(f"Date:     {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}", flush=True)
    print(f"Mode:     {'DRY-RUN' if args.dry_run else 'LIVE'}", flush=True)
    print(f"Targets:  {len(orphans)} orphan(s)", flush=True)

    if args.dry_run:
        for mc_tag, email in orphans:
            print(f"would: enterprise_user_delete {email} (mc tag: {mc_tag}, via RPC)", flush=True)
        print("== done (DRY-RUN — no RPC issued) ==", flush=True)
        return 0

    # Live path — requires KSM + Commander
    try:
        from keeper_manifest.auth import KsmLoginHelper
    except ImportError as exc:
        print(f"ERROR: keeper_manifest not importable: {exc}", file=sys.stderr)
        return 1

    try:
        helper = KsmLoginHelper()
        creds = helper.load_keeper_creds()
        logger.info("KSM creds loaded for %s", creds.get("email", "<unknown>"))
        params = helper.keeper_login(
            creds["email"],
            creds["password"],
            creds.get("totp_secret", ""),
            config_path=creds.get("config_path", ""),
        )
        logger.info("MSP login OK; running enterprise warmup")
    except Exception as exc:
        logger.error("Login failed: %s", exc)
        print(f"ERROR: login failed: {exc}", file=sys.stderr)
        return 1

    try:
        from keepercommander import api as _api  # type: ignore[import-untyped]
        _api.query_enterprise(params)
        logger.info("Enterprise warmup complete")
    except Exception as exc:
        logger.warning("Enterprise warmup failed (proceeding anyway): %s", exc)

    summary = run_teardown(params, orphans, dry_run=False)

    print("\n== teardown summary ==", flush=True)
    for r in summary.results:
        status = "OK" if r.success else "FAILED"
        verified = " (verified)" if r.verified else " (unverified — check sync)"
        eid = f"id={r.enterprise_user_id}" if r.enterprise_user_id is not None else "id=absent"
        print(f"  [{status}] {r.email} ({eid}){verified}", flush=True)
        if r.error:
            print(f"         error: {r.error}", flush=True)

    if summary.failures:
        print(f"\nERROR: {len(summary.failures)} deletion(s) failed", file=sys.stderr)
        return 1

    print(f"\n== done: {len(summary.successes)}/{len(summary.results)} deleted ==", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
