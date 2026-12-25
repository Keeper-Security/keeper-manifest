from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import identity
import sandbox
from _smoke_types import (
    SdkCommandError,
    SmokeError,
    TenantConstraintError,
    _format_sdk_failure,
    _tail_text,
    log,
)

from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_FIELD_LABEL
from keeper_manifest.core.redact import redact_command_output, scrub_diagnostic_context


def _sdk(args: list[str], *, env: dict[str, str]) -> None:
    _sdk_allow([0], args, env=env)


def _sdk_allow(ok_codes: list[int], args: list[str], *, env: dict[str, str]) -> int:
    cmd = [sys.executable, "-P", "-m", "keeper_manifest.cli", "--provider", "commander", *args]
    log.info("SDK: %s", " ".join(cmd))
    result = subprocess.run(
        cmd,
        cwd=Path(__file__).resolve().parents[2],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode not in ok_codes:
        stdout_tail = _tail_text(result.stdout, argv=cmd)
        stderr_tail = _tail_text(result.stderr, argv=cmd)
        if result.returncode == 5:
            raise TenantConstraintError(
                _format_sdk_failure(
                    "sdk command reported tenant/provider constraint",
                    command=cmd,
                    returncode=result.returncode,
                    stdout_tail=stdout_tail,
                    stderr_tail=stderr_tail,
                )
            )
        raise SdkCommandError(
            args=args,
            command=cmd,
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )
    if result.stdout:
        log.debug("SDK stdout tail:\n%s", _tail_text(result.stdout, argv=cmd))
    if result.stderr:
        log.debug("SDK stderr tail:\n%s", _tail_text(result.stderr, argv=cmd))
    return result.returncode


def _auth_path_message(login_helper: str, *, helper_path: str | None = None) -> str:
    if login_helper == "env":
        return (
            "sdk auth path: public EnvLoginHelper env path "
            "(KEEPER_EMAIL/KEEPER_PASSWORD/KEEPER_TOTP_SECRET; "
            "KEEPER_MANIFEST_LOGIN_HELPER unset)"
        )
    if login_helper == "profile":
        suffix = f" ({helper_path})" if helper_path else ""
        if helper_path:
            return f"sdk auth path: profile helper path via KEEPER_MANIFEST_LOGIN_HELPER{suffix}"
        return "sdk auth path: profile KSM record via KEEPER_MANIFEST_LOGIN_HELPER=ksm"
    raise ValueError(f"unknown login helper: {login_helper}")


def _load_admin_creds(profile: identity.SmokeProfile | None = None) -> tuple[str, str, str]:
    """Re-fetch admin creds from env, a profile helper, or KSM."""
    return identity.load_admin_creds(profile)


def _load_admin_password(profile: identity.SmokeProfile | None = None) -> str:
    return _load_admin_creds(profile)[1]


def _share_ksm_app_folder(
    admin_params: Any,
    *,
    app_uid: str,
    folder_uid: str,
    profile: identity.SmokeProfile | None = None,
    password: str | None = None,
) -> None:
    smoke_profile = profile if profile is not None else identity.DEFAULT_PROFILE
    config_path = str(smoke_profile.admin_commander_config)
    env = dict(os.environ)
    password = (
        password or getattr(admin_params, "password", None) or _load_admin_password(smoke_profile)
    )
    env["KEEPER_PASSWORD"] = password
    cmd = [
        "keeper",
        "--config",
        config_path,
        "--batch-mode",
        "secrets-manager",
        "share",
        "add",
        "--app",
        app_uid,
        "--secret",
        folder_uid,
        "--editable",
    ]
    result = subprocess.run(
        cmd,
        cwd=Path(__file__).resolve().parents[2],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    text = "\n".join(part for part in (result.stdout, result.stderr) if part)
    text_cf = text.casefold()
    if result.returncode == 0:
        if "is not a record nor shared folder" in text_cf:
            raise SmokeError(
                f"share-add rejected folder {folder_uid} for app {app_uid}: "
                f"sync/cache issue (keeper stdout). Try `keeper sync-down` then re-run smoke."
            )
        return
    if "already" in text_cf:
        log.info("KSM app %s already bound to folder %s", app_uid, folder_uid)
        return
    safe_stderr = redact_command_output(cmd, result.stderr or "", extra_secrets=(password,))
    safe_tail = redact_command_output(cmd, text[-800:], extra_secrets=(password,))
    raise SmokeError(
        f"share-add failed for app {app_uid} -> folder {folder_uid} (rc={result.returncode}); "
        f"stderr={safe_stderr!r} stdout_tail={safe_tail!r}"
    )


def _remove_project_tree(argv_prefix: list[str], *, env: dict[str, str], project_name: str) -> None:
    cmd = [*argv_prefix, "rmdir", "-f", f"PAM Environments/{project_name}"]
    result = subprocess.run(
        cmd,
        cwd=Path(__file__).resolve().parents[2],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode == 0:
        return
    text = "\n".join(part for part in (result.stdout, result.stderr) if part).casefold()
    if "not found" in text or "cannot be resolved" in text or "does not exist" in text:
        log.info("project tree already absent: PAM Environments/%s", project_name)
        return
    log.warning(
        "project tree cleanup failed rc=%s for PAM Environments/%s",
        result.returncode,
        project_name,
    )


def _candidate_cleanup_folder_uids(state: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    for key in ("managed_folder_uid", "sf_uid"):
        value = state.get(key)
        if isinstance(value, str) and value and value not in candidates:
            candidates.append(value)
    return candidates


def _teardown_records_with_fallback(state: dict[str, Any]) -> list[Any]:
    admin_params = state["admin_params"]
    sandbox_config = state.get("sandbox_config")
    if not isinstance(sandbox_config, sandbox.SandboxConfig):
        sandbox_config = sandbox.DEFAULT_SANDBOX_CONFIG
    errors: list[str] = []
    for folder_uid in _candidate_cleanup_folder_uids(state):
        try:
            return sandbox.teardown_records(
                admin_params,
                folder_uid,
                manager=MANAGER_NAME,
                sandbox=sandbox_config,
            )
        except Exception as exc:
            errors.append(f"{folder_uid}: {exc}")
            log.warning("cleanup failed for folder %s; trying fallback if available", folder_uid)
    raise SmokeError("cleanup failed for all candidate folders: " + "; ".join(errors))


def _mark(state: dict[str, Any], message: str) -> None:
    state.setdefault("passed", []).append(message)


def _live_summary(records: list[Any]) -> list[dict[str, Any]]:
    summary: list[dict[str, Any]] = []
    for record in records:
        marker = record.marker or {}
        summary.append(
            {
                "uid": record.keeper_uid,
                "title": record.title,
                "type": record.resource_type,
                "manager": marker.get("manager"),
                "marker_field": MARKER_FIELD_LABEL if marker else None,
            }
        )
    return summary


def _current_sf_contents(admin_params: Any, sf_uid: str) -> list[dict[str, Any]]:
    try:
        entries = sandbox._list_folder_entries(admin_params, sf_uid)
    except Exception as exc:
        return [{"error": str(exc)}]

    out: list[dict[str, Any]] = []
    for entry in entries:
        item = {
            "uid": sandbox._entry_uid(entry),
            "name": sandbox._entry_name(entry),
            "type": sandbox._entry_type(entry),
        }
        record_uid = item["uid"]
        if item["type"] == "record" and record_uid:
            try:
                marker = sandbox._record_marker(admin_params, record_uid)
            except Exception as exc:
                marker = {"error": str(exc)}
            item["marker"] = marker
        out.append(item)
    return out


def _looks_like_tenant_constraint(exc: BaseException) -> bool:
    text = str(exc).casefold()
    hints = (
        "gateway",
        "not visible",
        "not found",
        "shared to that admin session",
        "permission",
        "capability",
        "provider",
    )
    return any(hint in text for hint in hints)


def _tenant_fqdn(admin_params: Any) -> str:
    config = getattr(admin_params, "config", None)
    if isinstance(config, dict):
        server = config.get("server")
        if server:
            return str(server)
    return os.environ.get("KEEPER_SERVER") or identity.KEEPER_SERVER


def _print_post_mortem(state: dict[str, Any], exc: BaseException) -> None:
    payload: dict[str, Any] = {
        "passed": state.get("passed", []),
        "failed": redact_command_output(None, str(exc)),
    }
    admin_params = state.get("admin_params")
    for sf_uid in _candidate_cleanup_folder_uids(state):
        if not admin_params:
            break
        contents = _current_sf_contents(admin_params, sf_uid)
        payload["shared_folder_contents"] = contents
        if not (len(contents) == 1 and "error" in contents[0]):
            break
    print(json.dumps(scrub_diagnostic_context(payload), indent=2), file=sys.stderr)
