#!/usr/bin/env python3
"""One-shot remediation: pre-enrol TOTP on demoview's existing stash record.

Why this exists
===============

The MSP-target-admin-bootstrap.v1 family is **bootstrap-only**: the diff engine
emits ``CREATE``/``NOOP``/``CONFLICT`` rows only, never ``UPDATE``. Demoview
(``demoview@augenblik.eu``, stash record UID ``bKJ3p5UdopFeVT7w54qaVw``) was
provisioned BEFORE the TOTP-at-creation patch landed — so the stash record
carries ``login`` + ``password`` but no ``oneTimeCode``. A standard
``keeper-manifest apply`` against ``01-bootstrap-craig-admin.yaml`` will emit
``NOOP`` for demoview (user already exists) and therefore never touches the
stash record.

This script is the **explicit re-runnable remediation path**: it loads the
stash record, generates a fresh base32 TOTP secret, builds the standard
``otpauth://`` URI, writes it into the record's ``oneTimeCode`` typed field,
and pushes the update via ``record_management.update_record``. Re-running is
safe — the helper replaces an existing ``oneTimeCode`` rather than appending
a duplicate.

Auth
====

Uses the KSM-bus auth helper (``KsmLoginHelper``) — same surface every other
keeper-manifest live command uses. The MSP admin's vault holds the stash
record (it was created in the MSP admin's vault during the original
``CreateEnterpriseUserCommand`` run); we do NOT need to switch into the MC
context to mutate the record itself, since the record lives in the MSP
admin's personal vault.

Evidence
========

Outputs an evidence JSON to
``.internal/craig-review/evidence/applied-stash-record-post-totp.json``
describing the post-state — exists check on ``oneTimeCode``, NOT the secret
value itself.

Usage
=====

    export KEEPER_MANIFEST_LOGIN_HELPER=ksm
    export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=gu9SvWBHRlPsmRhtjvRX9A
    export KEEPER_MANIFEST_KSM_CONFIG="$HOME/.keeper/ksm-config.json"

    python3 .internal/craig-review/scripts/remediate_demoview_totp.py

Exit codes:
* 0  — remediation succeeded (or NOOP — record already has oneTimeCode)
* 2  — record not found in vault
* 3  — auth failure
* 1  — any other unexpected error
"""

from __future__ import annotations

import json
import logging
import os
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
EVIDENCE_DIR = REPO_ROOT / ".internal" / "craig-review" / "evidence"
DEFAULT_RECORD_UID = "bKJ3p5UdopFeVT7w54qaVw"
DEFAULT_EMAIL = "demoview@augenblik.eu"
DEFAULT_ISSUER = "Keeper Manifest"

LOGGER = logging.getLogger("remediate_demoview_totp")


def _evidence_path() -> Path:
    return EVIDENCE_DIR / "applied-stash-record-post-totp.json"


def _now_iso() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_otpauth_uri(*, issuer: str, email: str, secret_base32: str) -> str:
    from urllib.parse import quote

    label = quote(f"{issuer}:{email}", safe="")
    issuer_q = quote(issuer, safe="")
    return f"otpauth://totp/{label}?secret={secret_base32}&issuer={issuer_q}"


def _record_has_one_time_code(record) -> bool:
    """Inspect a vault.KeeperRecord for an existing oneTimeCode typed field."""
    for field in getattr(record, "fields", []) or []:
        if str(getattr(field, "type", "") or "").lower() == "onetimecode":
            value = getattr(field, "value", None)
            if isinstance(value, list) and value and value[0]:
                return True
    return False


def remediate(
    *,
    record_uid: str = DEFAULT_RECORD_UID,
    email: str = DEFAULT_EMAIL,
    issuer: str = DEFAULT_ISSUER,
    evidence_path: Path | None = None,
) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    evidence_path = evidence_path or _evidence_path()

    try:
        from keeper_manifest.auth import KsmLoginHelper
        from keepercommander import api, record_management, vault
    except ImportError as exc:
        LOGGER.error("Missing runtime dep: %s", exc)
        return 1

    try:
        import pyotp
    except ImportError:
        LOGGER.error("pyotp is required for TOTP secret generation")
        return 1

    # KSM auth resolution — same shape as every other live command.
    helper = KsmLoginHelper()
    try:
        creds = helper.load_keeper_creds()
        LOGGER.info("KSM auth resolved for %s", creds["email"])
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("KSM auth failed: %s", exc)
        return 3

    # Build a Commander session via the standard helper path. ``keeper_login``
    # honours TOTP-window safety + device approval + session_token guard, so
    # we never end up at an interactive prompt.
    try:
        params = helper.keeper_login(
            email=creds["email"],
            password=creds["password"],
            totp_secret=creds.get("totp_secret", ""),
        )
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("Commander login failed: %s\n%s", exc, traceback.format_exc())
        return 3

    LOGGER.info("Commander session established; syncing vault")
    api.sync_down(params)

    # Locate the stash record. It MUST be in the MSP operator's vault (it
    # was created there by CreateEnterpriseUserCommand back in G2).
    if record_uid not in (params.record_cache or {}):
        LOGGER.error(
            "Stash record %s not found in operator vault — was demoview "
            "ever provisioned through keeper-manifest?",
            record_uid,
        )
        return 2

    record = vault.KeeperRecord.load(params, record_uid)
    if record is None:
        LOGGER.error("vault.KeeperRecord.load returned None for %s", record_uid)
        return 2

    already_enrolled = _record_has_one_time_code(record)
    if already_enrolled:
        LOGGER.info(
            "Stash record %s already carries a oneTimeCode field — NOOP "
            "(remediation idempotent)",
            record_uid,
        )
        # Idempotent re-run: still capture an evidence file so operators
        # have a fresh timestamp.
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(
            json.dumps(
                {
                    "stash_record_uid": record_uid,
                    "user": email,
                    "totp_enrolled_server_side": False,
                    "oneTimeCode_field_populated": True,
                    "remediation_action": "noop_already_enrolled",
                    "captured_at": _now_iso(),
                    "captured_via": (
                        "remediate_demoview_totp.py against MSP operator vault "
                        "via KSM-bus auth"
                    ),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    # Fresh seed. Never logged at any level, never returned through the
    # script's surface — lives only inside the stash record.
    secret_base32 = pyotp.random_base32()
    otpauth_uri = _build_otpauth_uri(
        issuer=issuer, email=email, secret_base32=secret_base32
    )

    # Drop any partial pre-existing oneTimeCode (defence-in-depth) and
    # append the fresh field. Matches the provider's _write_totp_to_stash_record
    # invariant: exactly one oneTimeCode field on the record.
    record.fields = [
        f for f in (record.fields or [])
        if str(getattr(f, "type", "") or "").lower() != "onetimecode"
    ]
    otp_field = vault.TypedField.new_field("oneTimeCode", otpauth_uri)
    record.fields.append(otp_field)

    LOGGER.info("Writing oneTimeCode field to stash record %s", record_uid)
    record_management.update_record(params, record)
    api.sync_down(params)

    # Confirm post-state — load again, check the field is present.
    record_after = vault.KeeperRecord.load(params, record_uid)
    populated = bool(record_after and _record_has_one_time_code(record_after))

    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(
        json.dumps(
            {
                "stash_record_uid": record_uid,
                "user": email,
                "totp_enrolled_server_side": False,
                "oneTimeCode_field_populated": populated,
                "remediation_action": "added_otpauth_uri",
                "totp_issuer": issuer,
                "captured_at": _now_iso(),
                "captured_via": (
                    "remediate_demoview_totp.py against MSP operator vault "
                    "via KSM-bus auth"
                ),
                "operator_next_step": (
                    "Use Keeper One-Time Share on this record to deliver the "
                    "master password AND the oneTimeCode (otpauth URI) to "
                    "demoview. She enrols the seed in her authenticator app at "
                    "first login, then the account is TOTP-protected."
                ),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    LOGGER.info(
        "Remediation complete — evidence at %s",
        evidence_path.relative_to(REPO_ROOT),
    )
    return 0 if populated else 1


def main() -> int:
    return remediate()


if __name__ == "__main__":
    sys.exit(main())
