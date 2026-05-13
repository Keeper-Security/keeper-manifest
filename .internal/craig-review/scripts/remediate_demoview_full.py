#!/usr/bin/env python3
"""Full live remediation for demoview@augenblik.eu — Phase 1 of dogfood-e2e.

Drives the Phase A modules (`device_approval`, `auth_as_user`,
`_try_enrol_totp_via_auth_as_user`, `_maybe_attach_admin_role`) against
the live craig-review MC so demoview ends this dispatch with:

* 2FA: On (server-side enrolled, NOT seed-stash-only)
* Roles: [Keeper Administrator] (in craig-review MC)
* Stash record carries the SERVER-side TOTP URI + new permanent password

Why a standalone script and not the planner
============================================

`msp-target-admin-bootstrap.v1` is **bootstrap-only**: the diff engine emits
`CREATE`/`NOOP`/`CONFLICT` only, never `UPDATE`. Demoview was provisioned
back in G2, before the TOTP-at-creation + server-side enrol + role-attach
wires landed; a normal apply emits NOOP and never touches her account. This
script is the explicit "remediate existing user" path — same surfaces, same
guarantees, just driven by name rather than by a plan row.

Auth
====

Uses `KsmLoginHelper` (the unattended KSM-bus path) for the MSP admin
session. The MSP admin's vault holds the stash record; the script
authenticates as the MSP admin first, then drives the Phase A modules.

Idempotence
===========

Re-running is safe and produces a NOOP when:

* the user is already 2FA-enabled (auth_as_user surfaces `twofa_required`
  which the script treats as success-from-prior-run, NOT failure), AND
* the user already has the `Keeper Administrator` role.

Evidence
========

Drops six JSON files under `.internal/craig-review/evidence/`:

* `live-demoview-keeper-admin-pre-state-<UTC>.json`  — pre-state inventory
* `live-demoview-keeper-admin-device-approve-<UTC>.json`
* `live-demoview-keeper-admin-auth-as-user-<UTC>.json`
* `live-demoview-keeper-admin-totp-enrol-<UTC>.json`
* `live-demoview-keeper-admin-role-attach-<UTC>.json`
* `live-demoview-keeper-admin-post-state-<UTC>.json` — post-state inventory

On the failure of any single step, the script captures
`live-demoview-keeper-admin-FAILED-<UTC>.json` with the exact failure point
and exits non-zero. Prior succeeded steps are still recorded.

Exit codes
==========

* 0 — full success or NOOP idempotent re-run
* 1 — unrecoverable error before MSP login
* 2 — stash record not found
* 3 — auth-as-user failure
* 4 — TOTP enrolment failure
* 5 — role attach failure
* 6 — post-state verification mismatch (state not as expected)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("dogfood.remediate-demoview-full")

REPO_ROOT = Path(__file__).resolve().parents[3]
EVIDENCE_DIR = REPO_ROOT / ".internal" / "craig-review" / "evidence"
DEFAULT_RECORD_UID = "bKJ3p5UdopFeVT7w54qaVw"
DEFAULT_EMAIL = "demoview@augenblik.eu"
DEFAULT_MC = "craig-review"
DEFAULT_ISSUER = "Keeper Manifest"


def _now_iso() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_compact() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _write_evidence(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    LOGGER.info("Wrote evidence: %s", path.relative_to(REPO_ROOT))


def _build_otpauth_uri(*, issuer: str, email: str, secret_base32: str) -> str:
    from urllib.parse import quote

    label = quote(f"{issuer}:{email}", safe="")
    issuer_q = quote(issuer, safe="")
    return f"otpauth://totp/{label}?secret={secret_base32}&issuer={issuer_q}"


def _record_one_time_code_present(record: Any) -> bool:
    for field in getattr(record, "fields", []) or []:
        if str(getattr(field, "type", "") or "").lower() == "onetimecode":
            value = getattr(field, "value", None)
            if isinstance(value, list) and value and value[0]:
                return True
    return False


def _read_password_from_record(record: Any) -> str | None:
    for field in getattr(record, "fields", []) or []:
        if str(getattr(field, "type", "") or "").lower() == "password":
            value = getattr(field, "value", None)
            if isinstance(value, list) and value:
                return str(value[0])
            if isinstance(value, str):
                return value
    return None


def _write_password_and_otp_to_record(
    *,
    params: Any,
    record_uid: str,
    new_password: str,
    new_otpauth_uri: str,
) -> bool:
    """Replace the stash record's password + oneTimeCode in one pass."""
    from keepercommander import api, record_management, vault

    record = vault.KeeperRecord.load(params, record_uid)
    if record is None:
        return False

    new_fields = []
    for field in getattr(record, "fields", []) or []:
        ftype = str(getattr(field, "type", "") or "").lower()
        if ftype in ("password", "onetimecode"):
            continue
        new_fields.append(field)
    record.fields = new_fields
    record.fields.append(vault.TypedField.new_field("password", new_password))
    record.fields.append(vault.TypedField.new_field("oneTimeCode", new_otpauth_uri))
    record_management.update_record(params, record)
    api.sync_down(params)
    return True


# ---------------------------------------------------------------------------
# Step implementations
# ---------------------------------------------------------------------------


def step_pre_state(
    *,
    provider: Any,
    record_uid: str,
    email: str,
    mc_name: str,
    timestamp: str,
) -> dict[str, Any]:
    from keepercommander import api, vault

    params = provider._get_keeper_params()
    api.sync_down(params)

    record = vault.KeeperRecord.load(params, record_uid)
    record_present = record is not None
    has_password = bool(_read_password_from_record(record)) if record else False
    has_otp = _record_one_time_code_present(record) if record else False

    captured: dict[str, Any] = {}

    def _read_inside_mc(mc_params: Any) -> None:
        api.query_enterprise(mc_params)
        # Find demoview
        user_dict = None
        for user in (mc_params.enterprise or {}).get("users", []):
            if str(user.get("username", "")).lower() == email.lower():
                user_dict = user
                break
        captured["user"] = user_dict
        # Role users for that user
        if user_dict is not None:
            uid = user_dict.get("enterprise_user_id")
            role_links = [
                ru for ru in (mc_params.enterprise or {}).get("role_users", [])
                if ru.get("enterprise_user_id") == uid
            ]
            captured["role_links"] = role_links
        # Roles in this MC
        captured["roles"] = [
            {
                "role_id": r.get("role_id"),
                "displayname": (r.get("data") or {}).get("displayname"),
            }
            for r in (mc_params.enterprise or {}).get("roles", [])
        ]
        # Pending devices for demoview
        pending = []
        for dev_user in (mc_params.enterprise or {}).get(
            "devices_request_for_admin_approval", []
        ):
            if str(dev_user.get("email", "")).lower() == email.lower():
                pending.append(
                    {
                        "encrypted_device_token_b64_prefix": str(
                            dev_user.get("encrypted_device_token", "")
                        )[:16],
                    }
                )
        captured["pending_devices_count"] = len(pending)

    provider._with_mc_context(mc_name, _read_inside_mc)

    user = captured.get("user") or {}
    role_links = captured.get("role_links") or []

    payload = {
        "step": "pre-state",
        "captured_at": _now_iso(),
        "tenant": "msplab",
        "mc_name": mc_name,
        "user_email": email,
        "record_uid": record_uid,
        "stash_record_present": record_present,
        "stash_record_has_password": has_password,
        "stash_record_has_oneTimeCode": has_otp,
        "user_in_mc": bool(user),
        "user_keeper_uid": user.get("enterprise_user_id"),
        "user_tfa_enabled": user.get("tfa_enabled"),
        "user_status": user.get("status"),
        "user_role_attachments": [
            {"role_id": rl.get("role_id")} for rl in role_links
        ],
        "available_roles_in_mc": captured.get("roles") or [],
        "pending_devices_count": captured.get("pending_devices_count", 0),
    }
    _write_evidence(
        EVIDENCE_DIR / f"live-demoview-keeper-admin-pre-state-{timestamp}.json",
        payload,
    )
    return payload


def step_device_approve(
    *,
    provider: Any,
    email: str,
    mc_name: str,
    timestamp: str,
) -> dict[str, Any]:
    """Pre-approve any pending devices for demoview in the MC."""
    from keeper_manifest.providers._commander_mixins import device_approval

    captured: dict[str, Any] = {}

    def _approve_inside_mc(mc_params: Any) -> None:
        try:
            from keepercommander import api

            api.query_enterprise(mc_params)
            result = device_approval.approve_user_devices(mc_params, email)
            captured["result_type"] = type(result).__name__
            captured["devices_attempted"] = getattr(result, "device_responses", None)
            if captured["devices_attempted"] is not None:
                captured["devices_attempted"] = [
                    {
                        "encrypted_device_token_b64_prefix": str(
                            getattr(d, "encryptedDeviceToken", b"")
                        )[:16],
                        "failed": bool(getattr(d, "failed", False)),
                        "message": str(getattr(d, "message", "")),
                    }
                    for d in result.device_responses
                ]
        except Exception as exc:  # noqa: BLE001
            captured["error"] = f"{type(exc).__name__}: {exc}"

    provider._with_mc_context(mc_name, _approve_inside_mc)

    payload = {
        "step": "device-approve",
        "captured_at": _now_iso(),
        "mc_name": mc_name,
        "user_email": email,
        "outcome": "ok" if "error" not in captured else "error",
        **captured,
    }
    _write_evidence(
        EVIDENCE_DIR / f"live-demoview-keeper-admin-device-approve-{timestamp}.json",
        payload,
    )
    return payload


def step_auth_as_user(
    *,
    provider: Any,
    record_uid: str,
    email: str,
    mc_name: str,
    timestamp: str,
) -> dict[str, Any]:
    """Authenticate AS demoview; rotate her password; return the new authenticated session.

    Uses the post-fix auth-as-user signature with ``target_mc_params`` —
    device-approval is routed to MC scope so the helper finds demoview in
    ``mc_params.enterprise['users']`` instead of raising CapabilityError
    on the MSP-parent's empty user list.
    """
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.auth_as_user import (
        authenticate_as_bootstrapped_user,
    )
    from keepercommander import api, vault

    msp_params = provider._get_keeper_params()

    record = vault.KeeperRecord.load(msp_params, record_uid)
    if record is None:
        raise RuntimeError(f"stash record {record_uid} not found in MSP vault")

    one_time_password = _read_password_from_record(record)
    if not one_time_password:
        raise RuntimeError(
            f"stash record {record_uid} has no password field; cannot drive auth-as-user"
        )

    payload: dict[str, Any] = {
        "step": "auth-as-user",
        "captured_at": _now_iso(),
        "mc_name": mc_name,
        "user_email": email,
        "record_uid": record_uid,
        "otp_source": "stash-record-password-field",
        "outcome": "unknown",
    }

    # Capture MC-scoped params via the provider's _with_mc_context manager;
    # we cannot drive auth_as_user from inside the context manager because
    # the LoginV3Flow login needs to run AFTER the switch returns. Pull a
    # query_enterprise-warmed reference out of the switch and hand it to
    # auth_as_user so the helper's device-approval pre-step targets MC.
    captured_mc_params: dict[str, Any] = {}

    def _capture_mc(mc_params: Any) -> None:
        api.query_enterprise(mc_params)
        captured_mc_params["params"] = mc_params

    provider._with_mc_context(mc_name, _capture_mc)
    mc_params = captured_mc_params.get("params")

    try:
        user_params, new_permanent_password = authenticate_as_bootstrapped_user(
            msp_params,
            email=email,
            one_time_password=one_time_password,
            target_mc=mc_name,
            target_mc_params=mc_params,
        )
        payload["outcome"] = "ok"
        payload["new_password_length"] = len(new_permanent_password)
        payload["new_password_present"] = True
        # NEVER include the password itself in evidence.
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-auth-as-user-{timestamp}.json",
            payload,
        )
        return {
            "outcome": "ok",
            "evidence": payload,
            "user_params": user_params,
            "new_password": new_permanent_password,
            "one_time_password": one_time_password,
        }
    except CapabilityError as exc:
        payload["outcome"] = "capability_error"
        payload["error_reason"] = getattr(exc, "reason", str(exc))
        payload["error_next_action"] = getattr(exc, "next_action", None)
        payload["error_type"] = type(exc).__name__
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-auth-as-user-{timestamp}.json",
            payload,
        )
        return {"outcome": "capability_error", "evidence": payload}
    except Exception as exc:  # noqa: BLE001
        payload["outcome"] = "exception"
        payload["error_type"] = type(exc).__name__
        payload["error_message"] = str(exc)
        payload["traceback"] = traceback.format_exc(limit=10)
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-auth-as-user-{timestamp}.json",
            payload,
        )
        return {"outcome": "exception", "evidence": payload}


def step_totp_enrol(
    *,
    user_params: Any,
    email: str,
    issuer: str,
    timestamp: str,
) -> dict[str, Any]:
    """Run 2fa_add + 2fa_add_validate against the freshly-authenticated user session."""
    import re

    import pyotp
    from keepercommander import api
    from keepercommander.proto import APIRequest_pb2 as apirq_pb2

    base32_re = re.compile(r"^[A-Z2-7]+=*$")

    channel_uid = secrets.token_bytes(16)
    payload: dict[str, Any] = {
        "step": "totp-enrol",
        "captured_at": _now_iso(),
        "user_email": email,
        "outcome": "unknown",
        "totp_seed_source": None,
        "server_seed_present": False,
        "validate_attempts": 0,
    }

    try:
        add_rq = apirq_pb2.TwoFactorAddRequest(
            channelType=apirq_pb2.TWO_FA_CT_TOTP,
            channel_uid=channel_uid,
            channelName="Keeper Manifest Remediation",
        )
        add_rs = api.communicate_rest(
            user_params,
            add_rq,
            "authentication/2fa_add",
            rs_type=apirq_pb2.TwoFactorAddResponse,
        )
        server_seed = str(getattr(add_rs, "challenge", "") or "")
        if not server_seed:
            payload["outcome"] = "empty_challenge"
            _write_evidence(
                EVIDENCE_DIR / f"live-demoview-keeper-admin-totp-enrol-{timestamp}.json",
                payload,
            )
            return payload

        normalised = server_seed.upper()
        if not base32_re.match(normalised):
            payload["outcome"] = "non_base32_seed"
            payload["seed_length"] = len(server_seed)
            _write_evidence(
                EVIDENCE_DIR / f"live-demoview-keeper-admin-totp-enrol-{timestamp}.json",
                payload,
            )
            return payload

        payload["server_seed_present"] = True
        payload["seed_length"] = len(normalised)
        payload["server_seed"] = normalised  # mutated below; preserved here for the wire
        totp_obj = pyotp.TOTP(normalised)

        max_attempts = 2
        for attempt in range(1, max_attempts + 1):
            payload["validate_attempts"] = attempt
            code = totp_obj.now()
            validate_rq = apirq_pb2.TwoFactorValidateRequest(
                valueType=apirq_pb2.TWO_FA_CODE_TOTP,
                value=code,
                channel_uid=channel_uid,
                expireIn=apirq_pb2.TWO_FA_EXP_IMMEDIATELY,
            )
            try:
                api.communicate_rest(
                    user_params,
                    validate_rq,
                    "authentication/2fa_add_validate",
                    rs_type=apirq_pb2.TwoFactorValidateResponse,
                )
                payload["outcome"] = "ok"
                payload["totp_seed_source"] = "server-generated"
                # Build the otpauth URI for the stash write.
                payload["otpauth_uri"] = _build_otpauth_uri(
                    issuer=issuer, email=email, secret_base32=normalised
                )
                _write_evidence(
                    EVIDENCE_DIR / f"live-demoview-keeper-admin-totp-enrol-{timestamp}.json",
                    {**payload, "server_seed": "<redacted in evidence>"},
                )
                return payload
            except Exception as exc:  # noqa: BLE001
                if attempt < max_attempts:
                    continue
                payload["outcome"] = "validate_failed"
                payload["error_type"] = type(exc).__name__
                payload["error_message"] = str(exc)
                _write_evidence(
                    EVIDENCE_DIR / f"live-demoview-keeper-admin-totp-enrol-{timestamp}.json",
                    {**payload, "server_seed": "<redacted in evidence>"},
                )
                return payload
        return payload
    except Exception as exc:  # noqa: BLE001
        payload["outcome"] = "exception"
        payload["error_type"] = type(exc).__name__
        payload["error_message"] = str(exc)
        payload["traceback"] = traceback.format_exc(limit=10)
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-totp-enrol-{timestamp}.json",
            payload,
        )
        return payload


def step_role_attach(
    *,
    provider: Any,
    email: str,
    mc_name: str,
    role_name: str,
    timestamp: str,
) -> dict[str, Any]:
    """Attach the Keeper Administrator role to demoview inside the MC context."""

    captured: dict[str, Any] = {"outcome": "unknown"}

    def _attach_inside_mc(mc_params: Any) -> None:
        from keepercommander import api
        from keepercommander.commands.enterprise import EnterpriseUserCommand

        api.query_enterprise(mc_params)
        # Resolve role name from MC enterprise (case-insensitive match).
        roles = (mc_params.enterprise or {}).get("roles", [])
        match = None
        for role in roles:
            data = role.get("data") or {}
            if str(data.get("displayname", "")).casefold() == role_name.casefold():
                match = data.get("displayname")
                break
        if match is None:
            captured["outcome"] = "role_missing"
            captured["available_roles"] = [
                (r.get("data") or {}).get("displayname") for r in roles
            ]
            return

        try:
            EnterpriseUserCommand().execute(
                mc_params,
                email=[email],
                add_role=[match],
                force=True,
            )
            api.query_enterprise(mc_params)
            # Verify attachment present in role_users now.
            user = None
            for u in (mc_params.enterprise or {}).get("users", []):
                if str(u.get("username", "")).lower() == email.lower():
                    user = u
                    break
            if user is None:
                captured["outcome"] = "user_missing_after_attach"
                return
            uid = user.get("enterprise_user_id")
            target_role_id = None
            for role in roles:
                data = role.get("data") or {}
                if str(data.get("displayname", "")) == match:
                    target_role_id = role.get("role_id")
                    break
            attached = any(
                ru.get("role_id") == target_role_id
                and ru.get("enterprise_user_id") == uid
                for ru in (mc_params.enterprise or {}).get("role_users", [])
            )
            captured["outcome"] = "ok" if attached else "verify_failed"
            captured["role_attached"] = [match] if attached else []
            captured["role_id"] = target_role_id
        except Exception as exc:  # noqa: BLE001
            captured["outcome"] = "exception"
            captured["error_type"] = type(exc).__name__
            captured["error_message"] = str(exc)
            captured["traceback"] = traceback.format_exc(limit=10)

    provider._with_mc_context(mc_name, _attach_inside_mc)

    payload = {
        "step": "role-attach",
        "captured_at": _now_iso(),
        "mc_name": mc_name,
        "user_email": email,
        "role_name": role_name,
        **captured,
    }
    _write_evidence(
        EVIDENCE_DIR / f"live-demoview-keeper-admin-role-attach-{timestamp}.json",
        payload,
    )
    return payload


def step_post_state(
    *,
    provider: Any,
    record_uid: str,
    email: str,
    mc_name: str,
    timestamp: str,
) -> dict[str, Any]:
    """Verify final live state matches expectation."""
    from keepercommander import api, vault

    msp_params = provider._get_keeper_params()
    api.sync_down(msp_params)

    record = vault.KeeperRecord.load(msp_params, record_uid)
    stash_password_present = bool(_read_password_from_record(record)) if record else False
    stash_otp_present = _record_one_time_code_present(record) if record else False

    captured: dict[str, Any] = {}

    def _verify_inside_mc(mc_params: Any) -> None:
        api.query_enterprise(mc_params)
        user_dict = None
        for user in (mc_params.enterprise or {}).get("users", []):
            if str(user.get("username", "")).lower() == email.lower():
                user_dict = user
                break
        captured["user"] = user_dict
        if user_dict is not None:
            uid = user_dict.get("enterprise_user_id")
            role_links = [
                ru for ru in (mc_params.enterprise or {}).get("role_users", [])
                if ru.get("enterprise_user_id") == uid
            ]
            role_id_to_name = {
                r.get("role_id"): (r.get("data") or {}).get("displayname")
                for r in (mc_params.enterprise or {}).get("roles", [])
            }
            captured["role_attachments"] = [
                {
                    "role_id": rl.get("role_id"),
                    "displayname": role_id_to_name.get(rl.get("role_id")),
                }
                for rl in role_links
            ]

    provider._with_mc_context(mc_name, _verify_inside_mc)
    user = captured.get("user") or {}

    payload = {
        "step": "post-state",
        "captured_at": _now_iso(),
        "tenant": "msplab",
        "mc_name": mc_name,
        "user_email": email,
        "record_uid": record_uid,
        "stash_record_has_password": stash_password_present,
        "stash_record_has_oneTimeCode": stash_otp_present,
        "user_in_mc": bool(user),
        "user_keeper_uid": user.get("enterprise_user_id"),
        "user_tfa_enabled": user.get("tfa_enabled"),
        "user_role_attachments": captured.get("role_attachments") or [],
        "expected": {
            "user_tfa_enabled": True,
            "any_role_attachment_named_keeper_administrator": True,
        },
    }

    keeper_admin_attached = any(
        (att.get("displayname") or "").casefold() == "keeper administrator"
        for att in payload["user_role_attachments"]
    )
    payload["verified_tfa_enabled"] = bool(user.get("tfa_enabled"))
    payload["verified_keeper_administrator_attached"] = keeper_admin_attached
    payload["overall_success"] = bool(
        user.get("tfa_enabled") and keeper_admin_attached
    )

    _write_evidence(
        EVIDENCE_DIR / f"live-demoview-keeper-admin-post-state-{timestamp}.json",
        payload,
    )
    return payload


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", default=DEFAULT_EMAIL)
    parser.add_argument("--record-uid", default=DEFAULT_RECORD_UID)
    parser.add_argument("--mc", default=DEFAULT_MC)
    parser.add_argument("--issuer", default=DEFAULT_ISSUER)
    parser.add_argument("--role-name", default="Keeper Administrator")
    parser.add_argument("--timestamp", default=None)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    timestamp = args.timestamp or _now_compact()
    LOGGER.info("Phase 1 remediation starting at %s (UTC)", _now_iso())

    try:
        from keeper_manifest.providers import CommanderCliProvider
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("Cannot import CommanderCliProvider: %s", exc)
        return 1

    try:
        provider = CommanderCliProvider()
        # warm-up: force login now so any auth issue surfaces clearly.
        _ = provider._get_keeper_params()
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("MSP login failed: %s\n%s", exc, traceback.format_exc())
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-FAILED-{timestamp}.json",
            {
                "step": "msp-login",
                "captured_at": _now_iso(),
                "error_type": type(exc).__name__,
                "error_message": str(exc),
                "traceback": traceback.format_exc(limit=10),
            },
        )
        return 1

    # Step 1 — pre-state.
    try:
        pre = step_pre_state(
            provider=provider,
            record_uid=args.record_uid,
            email=args.email,
            mc_name=args.mc,
            timestamp=timestamp,
        )
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("pre-state probe failed: %s", exc)
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-FAILED-{timestamp}.json",
            {
                "step": "pre-state",
                "captured_at": _now_iso(),
                "error_type": type(exc).__name__,
                "error_message": str(exc),
                "traceback": traceback.format_exc(limit=10),
            },
        )
        return 1

    if not pre["stash_record_present"]:
        LOGGER.error("Stash record %s not present in MSP vault", args.record_uid)
        return 2

    if not pre["stash_record_has_password"]:
        LOGGER.error(
            "Stash record %s has no password field — cannot drive auth-as-user",
            args.record_uid,
        )
        return 2

    already_2fa = bool(pre.get("user_tfa_enabled"))
    already_admin = any(
        # role_id of "Keeper Administrator" in pre-state is captured in
        # `available_roles_in_mc` and the attachment check is done by id.
        True
        for ra in pre.get("user_role_attachments", [])
        if ra
    )
    # We can't tell from raw role_id whether the attachment is to Keeper
    # Administrator without resolving against available_roles; do it here.
    admin_role_id = None
    for role in pre.get("available_roles_in_mc", []):
        if str(role.get("displayname", "")).casefold() == "keeper administrator":
            admin_role_id = role.get("role_id")
            break
    is_admin_attached = any(
        ra.get("role_id") == admin_role_id
        for ra in pre.get("user_role_attachments", [])
    )

    # Step 2 — device approval (always run; clean NOOP when no pending devices).
    da = step_device_approve(
        provider=provider,
        email=args.email,
        mc_name=args.mc,
        timestamp=timestamp,
    )
    LOGGER.info("device-approve outcome: %s", da.get("outcome"))

    user_params: Any = None
    new_password: str | None = None
    auth_outcome = "skipped"

    if not already_2fa:
        # Step 3 — auth as user (rotates password if forced reset).
        auth = step_auth_as_user(
            provider=provider,
            record_uid=args.record_uid,
            email=args.email,
            mc_name=args.mc,
            timestamp=timestamp,
        )
        auth_outcome = auth["outcome"]
        LOGGER.info("auth-as-user outcome: %s", auth_outcome)
        if auth_outcome != "ok":
            LOGGER.error(
                "auth-as-user did not succeed; cannot drive TOTP enrolment. "
                "See evidence at live-demoview-keeper-admin-auth-as-user-%s.json",
                timestamp,
            )
            _write_evidence(
                EVIDENCE_DIR / f"live-demoview-keeper-admin-FAILED-{timestamp}.json",
                {
                    "step": "auth-as-user",
                    "captured_at": _now_iso(),
                    "auth_outcome": auth_outcome,
                    "auth_evidence": auth.get("evidence"),
                },
            )
            # Continue to role attach anyway — the role can still be attached
            # via MSP admin's session.
        else:
            user_params = auth["user_params"]
            new_password = auth["new_password"]

        # Step 4 — TOTP enrol (only if auth succeeded).
        if auth_outcome == "ok":
            totp = step_totp_enrol(
                user_params=user_params,
                email=args.email,
                issuer=args.issuer,
                timestamp=timestamp,
            )
            LOGGER.info("totp-enrol outcome: %s", totp.get("outcome"))

            # Re-stash password + server-generated otpauth URI on the stash record.
            if totp.get("outcome") == "ok" and new_password:
                msp_params = provider._get_keeper_params()
                otpauth_uri = totp.get("otpauth_uri") or ""
                ok = _write_password_and_otp_to_record(
                    params=msp_params,
                    record_uid=args.record_uid,
                    new_password=new_password,
                    new_otpauth_uri=otpauth_uri,
                )
                LOGGER.info(
                    "stash re-write outcome: %s (password+oneTimeCode)",
                    "ok" if ok else "failed",
                )
                _write_evidence(
                    EVIDENCE_DIR
                    / f"live-demoview-keeper-admin-stash-rewrite-{timestamp}.json",
                    {
                        "step": "stash-rewrite",
                        "captured_at": _now_iso(),
                        "outcome": "ok" if ok else "failed",
                        "record_uid": args.record_uid,
                        "wrote_password": True,
                        "wrote_oneTimeCode": bool(otpauth_uri),
                    },
                )
    else:
        LOGGER.info("user already 2FA-enabled — skipping auth-as-user / TOTP enrol")

    # Step 5 — role attach (always run; idempotent — Commander's add_role on
    # an already-attached user emits a no-op).
    if not is_admin_attached:
        ra_result = step_role_attach(
            provider=provider,
            email=args.email,
            mc_name=args.mc,
            role_name=args.role_name,
            timestamp=timestamp,
        )
        LOGGER.info("role-attach outcome: %s", ra_result.get("outcome"))
    else:
        LOGGER.info("user already has %s role — skipping role attach", args.role_name)
        _write_evidence(
            EVIDENCE_DIR / f"live-demoview-keeper-admin-role-attach-{timestamp}.json",
            {
                "step": "role-attach",
                "captured_at": _now_iso(),
                "outcome": "skipped_already_attached",
                "mc_name": args.mc,
                "user_email": args.email,
                "role_name": args.role_name,
            },
        )

    # Step 6 — post-state.
    post = step_post_state(
        provider=provider,
        record_uid=args.record_uid,
        email=args.email,
        mc_name=args.mc,
        timestamp=timestamp,
    )

    if post["overall_success"]:
        LOGGER.info("Phase 1 SUCCESS — demoview is 2FA-on AND Keeper Administrator")
        return 0
    LOGGER.warning(
        "Phase 1 did not reach the expected post-state. See "
        "live-demoview-keeper-admin-post-state-%s.json for details.",
        timestamp,
    )
    return 6


if __name__ == "__main__":
    sys.exit(main())
