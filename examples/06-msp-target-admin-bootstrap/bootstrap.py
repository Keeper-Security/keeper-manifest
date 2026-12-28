#!/usr/bin/env python3
"""Illustrative MSP target-admin bootstrap example.

This is example code, not production Keeper Manifest runtime surface. For production, build
on this pattern, or use a future `keeper_tenant_migrate.helpers.provision_target_admin(...)`
helper if it is published upstream.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import string
import subprocess
import sys
from pathlib import Path
from typing import Any

from keepercommander import api, loginv3
from keepercommander.auth import login_steps
from keepercommander.commands.enterprise import EnterpriseRoleCommand
from keepercommander.commands.enterprise_create_user import CreateEnterpriseUserCommand
from keepercommander.config_storage.loader import load_config_properties
from keepercommander.error import CommandError
from keepercommander.params import KeeperParams

# Do NOT clone the parent MSP admin's device_token or private_key into the child
# Managed Company config. Let Commander register a fresh device keypair for the
# target admin and approve that child device via enterprise device approval.


def _promote_to_admin(msp_params: Any, new_email: str, target_node_id: str) -> None:
    role_id = _find_admin_role_id(msp_params)
    cmd = EnterpriseRoleCommand()
    cmd.execute(msp_params, role=[str(role_id)], add_user=[new_email], force=True)
    api.query_enterprise(msp_params, force=True)
    cmd.execute(
        msp_params, role=[str(role_id)], add_admin=[str(target_node_id)], cascade="on", force=True
    )
    api.query_enterprise(msp_params, force=True)


def _subprocess_smoke_login(out_config_path: Path) -> None:
    cmd = [
        sys.executable,
        "-P",
        "-m",
        "keepercommander",
        "--config",
        str(out_config_path),
        "--batch-mode",
        "whoami",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    output = result.stdout + result.stderr
    if "Device Approval Required" in output:
        raise RuntimeError("subprocess smoke login hit Device Approval Required")
    if result.returncode != 0:
        raise RuntimeError(
            f"subprocess smoke login failed with exit {result.returncode}: {_tail(output)}"
        )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Example MSP target-admin bootstrap")
    add = parser.add_argument
    add("--msp-config", required=True, type=Path, help="MSP admin Commander config JSON")
    add("--target-mc-uid", required=True, help="Managed Company enterprise id or exact name")
    add("--new-email", required=True, help="Reserved-domain email for the new admin")
    add("--out-config", required=True, type=Path, help="Target-admin Commander config to create")
    return parser.parse_args()


def _load_session(config_path: Path) -> Any:
    config = json.loads(config_path.expanduser().read_text(encoding="utf-8"))
    server = str(config.get("server") or "").strip() or "keepersecurity.com"
    params = KeeperParams(
        config_filename=str(config_path.expanduser()),
        config=config,
        server=server,
    )
    load_config_properties(params)
    if not getattr(params, "server", None):
        loaded_cfg = getattr(params, "config", None)
        loaded_server = loaded_cfg.get("server") if isinstance(loaded_cfg, dict) else None
        params.server = str(loaded_server or "").strip() or server
    api.login(params)
    api.sync_down(params)
    api.query_enterprise(params, force=True)
    return params


def _resolve_target_mc(msp_params: Any, target: str) -> tuple[int, str]:
    for mc in (getattr(msp_params, "enterprise", {}) or {}).get("managed_companies", []):
        mc_id = mc.get("mc_enterprise_id")
        mc_name = mc.get("mc_enterprise_name")
        if str(mc_id) == str(target) or mc_name == target:
            node_id = mc.get("msp_node_id")
            if node_id is None:
                raise RuntimeError(f"target MC {target!r} has no msp_node_id")
            return int(mc_id), str(node_id)
    raise RuntimeError(f"target MC {target!r} not found in MSP enterprise data")


def _find_admin_role_id(params: Any) -> int:
    candidates = {"keeper administrator", "administrator", "admin"}
    for role in (getattr(params, "enterprise", {}) or {}).get("roles", []):
        name = ((role.get("data") or {}).get("displayname") or "").strip().lower()
        if name in candidates:
            return int(role["role_id"])
    raise RuntimeError(
        "no administrator role found; production helper must select the tenant-specific admin role"
    )


def _target_root_node_id(params: Any) -> str:
    roots = [
        n
        for n in (getattr(params, "enterprise", {}) or {}).get("nodes", [])
        if "parent_id" not in n
    ]
    if len(roots) != 1:
        raise RuntimeError(f"expected exactly one target-MC root node, found {len(roots)}")
    return str(roots[0]["node_id"])


def _create_user_and_password(mc_params: Any, email: str) -> tuple[str, str]:
    try:
        record_uid = CreateEnterpriseUserCommand().execute(mc_params, email=email, name=email)
    except CommandError as exc:
        if "reserved domain" in str(exc).lower():
            raise RuntimeError(
                "missing reserved domain: Commander rejected auto-create for this email domain"
            ) from exc
        raise
    if not record_uid:
        raise RuntimeError(
            "CreateEnterpriseUserCommand did not return a stashed credential record UID"
        )
    api.sync_down(mc_params)
    password = _record_field(mc_params, str(record_uid), "password")
    if not password:
        raise RuntimeError(f"stashed credential record {record_uid} has no password field")
    return str(record_uid), password


def _record_field(params: Any, record_uid: str, field_type: str) -> str | None:
    record = (getattr(params, "record_cache", {}) or {}).get(record_uid) or {}
    data = json.loads(record.get("data_unencrypted", "{}"))
    for section in ("fields", "custom"):
        for field in data.get(section, []) or []:
            if field.get("type") == field_type and field.get("value"):
                return str(field["value"][0])
    return None


def _write_target_config(path: Path, payload: dict[str, str], sidecar: dict[str, str]) -> None:
    target = path.expanduser()
    sidecar_path = target.with_suffix(target.suffix + ".bootstrap.json")
    if target.exists():
        raise RuntimeError(f"refusing to overwrite existing config: {target}")
    if sidecar_path.exists():
        raise RuntimeError(f"refusing to overwrite existing sidecar: {sidecar_path}")
    target.parent.mkdir(parents=True, exist_ok=True)
    _write_json_exclusive(target, payload)
    _write_json_exclusive(sidecar_path, sidecar)


def _write_json_exclusive(path: Path, payload: dict[str, str]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _tail(text: str, limit: int = 800) -> str:
    return text[-limit:].replace("\n", "\\n")


def _generate_permanent_password(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in candidate)
            and any(c.isupper() for c in candidate)
            and any(c.isdigit() for c in candidate)
            and any(c in "!@#$%^&*-_=+" for c in candidate)
        ):
            return candidate


def _rotate_expired_password_if_needed(
    mc_params: Any,
    *,
    email: str,
    one_time_password: str,
    server: str,
    bound_device: dict[str, str] | None = None,
) -> str:
    """Complete first-login mandatory expired-password reset via LoginV3Flow."""
    permanent_password = _generate_permanent_password()
    user_params = KeeperParams(server=server)
    user_params.user = email
    user_params.password = one_time_password
    if bound_device:
        user_params.device_token = bound_device["device_token"]
        user_params.device_private_key = bound_device["private_key"]
        user_params.config["device_token"] = bound_device["device_token"]
        user_params.config["private_key"] = bound_device["private_key"]

    class _BootstrapLoginUi(login_steps.LoginUi):  # type: ignore[misc]
        def __init__(self) -> None:
            self._approved = False

        def on_device_approval(self, step: Any) -> None:
            if self._approved:
                raise RuntimeError("device approval required for newly created admin")
            self._approved = True
            channel = getattr(getattr(login_steps, "DeviceApprovalChannel", None), "KeeperPush", 0)
            if hasattr(step, "send_push"):
                step.send_push(channel)
            api.query_enterprise(mc_params, force=True)
            from keeper_manifest.providers._commander_mixins import device_approval

            device_approval.approve_user_devices(mc_params, email)
            if hasattr(step, "resume"):
                step.resume()

        def on_two_factor(self, step: Any) -> None:
            raise RuntimeError("unexpected 2FA prompt during target-admin bootstrap")

        def on_password(self, step: Any) -> None:
            raise RuntimeError("password rejected during target-admin expired-password reset")

        def on_sso_redirect(self, step: Any) -> None:
            raise RuntimeError("SSO redirect not supported during target-admin bootstrap")

        def on_sso_data_key(self, step: Any) -> None:
            raise RuntimeError("SSO data-key flow not supported during target-admin bootstrap")

    flow = loginv3.LoginV3Flow(login_ui=_BootstrapLoginUi())
    flow.login(user_params, new_password_if_reset_required=permanent_password)
    return str(getattr(user_params, "password", "") or permanent_password)


def main() -> int:
    args = _parse_args()
    try:
        if "@" not in args.new_email or not args.new_email.rsplit("@", 1)[1]:
            raise RuntimeError("missing reserved domain: --new-email must include an email domain")
        msp_params = _load_session(args.msp_config)
        mc_id, msp_node_id = _resolve_target_mc(msp_params, args.target_mc_uid)
        mc_params = api.login_and_get_mc_params_login_v3(msp_params, mc_id)
        record_uid, one_time_password = _create_user_and_password(mc_params, args.new_email)
        _promote_to_admin(mc_params, args.new_email, _target_root_node_id(mc_params))
        # Ensure mc_params holds a registered device token/key for in-memory password rotation.
        # These device keys are never persisted to the generated target-admin config file.
        if (
            hasattr(mc_params, "device_token")
            and hasattr(loginv3, "LoginV3API")
            and hasattr(loginv3.LoginV3API, "get_device_id")
        ):
            loginv3.LoginV3API.get_device_id(mc_params)
        bound_device: dict[str, Any] | None = None
        if getattr(mc_params, "device_token", None) and getattr(
            mc_params, "device_private_key", None
        ):
            bound_device = {
                "device_token": mc_params.device_token,
                "private_key": mc_params.device_private_key,
            }
        server = getattr(msp_params, "server", "") or "keepersecurity.com"
        _rotate_expired_password_if_needed(
            mc_params,
            email=args.new_email,
            one_time_password=one_time_password,
            server=server,
            bound_device=bound_device,
        )
        # Note: if enrolling 2FA right after rotation, re-authenticate first to refresh session_token.
        # Never persist plaintext master password or clone parent MSP device keys.
        # Authenticate once interactively or approve a freshly registered device for
        # this target-admin account instead.
        payload = {
            "user": args.new_email,
            "server": server,
        }
        sidecar = {
            "created_by": "keeper-manifest example 06 target-admin bootstrap",
            "target_mc_uid": str(mc_id),
            "target_msp_node_id": str(msp_node_id),
            "credential_record_uid": record_uid,
        }
        _write_target_config(args.out_config, payload, sidecar)
        _subprocess_smoke_login(args.out_config.expanduser())
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"created target-admin Commander config: {args.out_config.expanduser()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
