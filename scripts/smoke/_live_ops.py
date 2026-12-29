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
from keeper_manifest.core.safe_subprocess import (
    resolve_safe_keeper_executable,
    scrubbed_env,
    trusted_system_path,
)


def _sdk(args: list[str], *, env: dict[str, str]) -> None:
    _sdk_allow([0], args, env=env)


def _sdk_allow(ok_codes: list[int], args: list[str], *, env: dict[str, str]) -> int:
    returncode, _stdout = _sdk_capture(ok_codes, args, env=env)
    return returncode


def _sdk_capture(ok_codes: list[int], args: list[str], *, env: dict[str, str]) -> tuple[int, str]:
    cmd = [sys.executable, "-P", "-m", "keeper_manifest.cli", "--provider", "commander", *args]
    child_env = dict(env)
    safe_path = trusted_system_path()
    if safe_path:
        child_env["PATH"] = safe_path
    else:
        child_env.pop("PATH", None)
    log.info("SDK: %s", " ".join(cmd))
    result = subprocess.run(
        cmd,
        cwd=Path(__file__).resolve().parents[2],
        env=child_env,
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
    return result.returncode, result.stdout or ""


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
    env = scrubbed_env()
    password = (
        password or getattr(admin_params, "password", None) or _load_admin_password(smoke_profile)
    )
    env["KEEPER_PASSWORD"] = password
    keeper_bin = resolve_safe_keeper_executable("keeper")
    cmd = [
        keeper_bin,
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
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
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


def _folder_node_name(node: Any) -> str:
    return str(getattr(node, "name", "") or "").strip()


def _folder_node_parent_uid(node: Any) -> str:
    return str(getattr(node, "parent_uid", "") or "").strip()


def _collect_folder_subtree_postorder(folder_cache: dict[str, Any], root_uid: str) -> list[str]:
    children: dict[str, list[str]] = {}
    for uid, node in folder_cache.items():
        parent = _folder_node_parent_uid(node)
        if parent:
            children.setdefault(parent, []).append(str(uid))
    order: list[str] = []
    seen: set[str] = set()

    def _visit(uid: str) -> None:
        if uid in seen:
            return
        seen.add(uid)
        for child_uid in sorted(children.get(uid, ())):
            _visit(child_uid)
        order.append(uid)

    _visit(root_uid)
    return order


def _collect_records_in_folders(params: Any, folder_uids: list[str]) -> list[str]:
    """Return sorted unique record UIDs present in any of ``folder_uids``."""
    target_folders = {str(uid) for uid in folder_uids if uid}
    if not target_folders:
        return []
    found: set[str] = set()
    sf_cache = getattr(params, "subfolder_record_cache", None)
    if isinstance(sf_cache, dict):
        for fuid in target_folders:
            entries = sf_cache.get(fuid)
            if isinstance(entries, (set, list, tuple)):
                for ruid in entries:
                    if ruid:
                        found.add(str(ruid))
            elif isinstance(entries, dict):
                for ruid in entries:
                    if ruid:
                        found.add(str(ruid))
    record_cache = getattr(params, "record_cache", None)
    if isinstance(record_cache, dict):
        for ruid, rec in record_cache.items():
            if not ruid or not isinstance(rec, dict):
                continue
            parent = rec.get("folder_uid") or rec.get("parent_uid")
            if isinstance(parent, str) and parent in target_folders:
                found.add(str(ruid))
    return sorted(found)


def _proven_created_folder_uids_from_outcomes(
    apply_outcomes: list[dict[str, Any]] | None,
) -> set[str]:
    """C370: Extract ONLY exact native folder UIDs returned by this run's CREATE outcomes."""
    proven: set[str] = set()
    if not isinstance(apply_outcomes, list):
        return proven
    for entry in apply_outcomes:
        if not isinstance(entry, dict):
            continue
        if entry.get("action") != "create":
            continue
        if entry.get("accepted") is not True or entry.get("observed") is not True:
            continue
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        keeper_uid = str(entry.get("keeper_uid") or "").strip()
        if keeper_uid and (
            details.get("resource_type") == "folder" or details.get("is_folder") is True
        ):
            proven.add(keeper_uid)
        raw_folders = details.get("created_folder_uids")
        if isinstance(raw_folders, (list, tuple, set)):
            for fuid in raw_folders:
                token = str(fuid or "").strip()
                if token:
                    proven.add(token)
        for key in ("resources_folder_uid", "users_folder_uid", "project_folder_uid"):
            token = str(details.get(key) or "").strip()
            if token:
                proven.add(token)
    return proven


def _proven_created_record_uids_from_outcomes(
    apply_outcomes: list[dict[str, Any]] | None,
) -> set[str]:
    """C370: Extract ONLY exact native record UIDs returned by this run's CREATE outcomes."""
    proven: set[str] = set()
    if not isinstance(apply_outcomes, list):
        return proven
    for entry in apply_outcomes:
        if not isinstance(entry, dict):
            continue
        if entry.get("action") != "create":
            continue
        if entry.get("accepted") is not True or entry.get("observed") is not True:
            continue
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        if details.get("resource_type") == "folder" or details.get("is_folder") is True:
            continue
        keeper_uid = str(entry.get("keeper_uid") or "").strip()
        if keeper_uid:
            proven.add(keeper_uid)
    return proven


def _remove_folder_by_exact_uid(params: Any, folder_uid: str) -> None:
    import contextlib
    import io

    from keepercommander.commands.folder import FolderRemoveCommand

    cmd = FolderRemoveCommand()
    parsed = vars(cmd.get_parser().parse_args(["--force", folder_uid]))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        cmd.execute(params, **parsed)


def _remove_project_tree(
    argv_prefix: list[str] | None = None,  # noqa: ARG001 - retained for caller compatibility
    *,
    env: dict[str, str] | None = None,  # noqa: ARG001 - retained for caller compatibility
    project_name: str,
    admin_params: Any = None,
    parent_folder_uid: str | None = None,
    expected_parent_name: str = "PAM Environments",
    expected_folder_uids: set[str] | None = None,
    allowed_record_uids: set[str] | None = None,
    fresh_params_factory: Any = None,
) -> list[str]:
    """Delete a project folder tree strictly by verified parent + exact owned native UIDs (C370)."""
    from keepercommander import api as _api

    if admin_params is None and callable(fresh_params_factory):
        admin_params = fresh_params_factory()
    if admin_params is None:
        raise SmokeError(
            f"Refusing name-based project tree cleanup for {project_name!r}: "
            "admin_params or fresh_params_factory is required"
        )

    _api.sync_down(admin_params)
    folder_cache = getattr(admin_params, "folder_cache", None)
    if not isinstance(folder_cache, dict):
        raise SmokeError(
            f"Refusing project tree cleanup for {project_name!r}: "
            "Commander folder_cache is unavailable"
        )

    name_matches = [
        str(uid) for uid, node in folder_cache.items() if _folder_node_name(node) == project_name
    ]

    resolved_parent_uid = (parent_folder_uid or "").strip()
    if not resolved_parent_uid and expected_parent_name:
        parent_matches = [
            str(uid)
            for uid, node in folder_cache.items()
            if _folder_node_name(node) == expected_parent_name
        ]
        if len(parent_matches) > 1:
            raise SmokeError(
                f"Refusing project tree cleanup for {project_name!r}: "
                f"parent folder {expected_parent_name!r} is ambiguous ({sorted(parent_matches)})"
            )
        if len(parent_matches) == 1:
            resolved_parent_uid = parent_matches[0]

    verified_roots = [
        uid
        for uid in name_matches
        if resolved_parent_uid
        and _folder_node_parent_uid(folder_cache.get(uid)) == resolved_parent_uid
    ]
    mismatched_roots = [uid for uid in name_matches if uid not in verified_roots]

    if mismatched_roots:
        detail = ", ".join(
            f"{uid}(parent={_folder_node_parent_uid(folder_cache.get(uid)) or '<root>'})"
            for uid in sorted(mismatched_roots)
        )
        log.warning(
            "refusing to delete project-named folder(s) outside expected parent %r (%s): %s",
            expected_parent_name,
            resolved_parent_uid or "<unresolved>",
            detail,
        )

    # C370: Pre-clean (expected_folder_uids is None) must NEVER delete a preexisting
    # folder solely because its name and parent match.
    if expected_folder_uids is None:
        if verified_roots:
            raise SmokeError(
                f"Refusing pre-clean deletion of unproven preexisting folder(s) for "
                f"{project_name!r} under {expected_parent_name!r} ({resolved_parent_uid}): "
                f"{sorted(verified_roots)} (C370)"
            )
        log.info(
            "no preexisting project tree under %r (%s) for %r",
            expected_parent_name,
            resolved_parent_uid or "<unresolved>",
            project_name,
        )
        return []

    allowed = {str(uid) for uid in expected_folder_uids if uid}
    unproven_roots = [uid for uid in verified_roots if uid not in allowed]
    verified_roots = [uid for uid in verified_roots if uid in allowed]
    if unproven_roots:
        log.warning(
            "refusing to delete unproven folder(s) matching %r under %r (%s): %s",
            project_name,
            expected_parent_name,
            resolved_parent_uid or "<unresolved>",
            sorted(unproven_roots),
        )

    if not verified_roots:
        log.info(
            "no verified owned project tree under %r (%s) for %r",
            expected_parent_name,
            resolved_parent_uid or "<unresolved>",
            project_name,
        )
        return []

    if len(verified_roots) > 1:
        raise SmokeError(
            f"Refusing project tree cleanup for {project_name!r}: "
            f"multiple matching folders under parent {resolved_parent_uid}: "
            f"{sorted(verified_roots)}"
        )

    subtree_uids = _collect_folder_subtree_postorder(folder_cache, verified_roots[0])
    unexpected = [uid for uid in subtree_uids if uid not in allowed]
    if unexpected:
        raise SmokeError(
            f"Refusing project tree cleanup for {project_name!r}: "
            f"subtree contains pre-existing/untracked folder UIDs {sorted(unexpected)}"
        )

    # C370: Reject untracked records anywhere in the subtree even before --force remove.
    allowed_recs = {str(uid) for uid in (allowed_record_uids or set()) if uid}
    present_recs = _collect_records_in_folders(admin_params, subtree_uids)
    untracked_recs = [uid for uid in present_recs if uid not in allowed_recs]
    if untracked_recs:
        raise SmokeError(
            f"Refusing project tree cleanup for {project_name!r}: "
            f"subtree contains untracked record UIDs {sorted(untracked_recs)} (C370)"
        )

    errors: list[str] = []
    for uid in subtree_uids:
        try:
            _remove_folder_by_exact_uid(admin_params, uid)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{uid}: {type(exc).__name__}: {exc}")

    verify_params = fresh_params_factory() if callable(fresh_params_factory) else admin_params
    _api.sync_down(verify_params)
    verify_cache = getattr(verify_params, "folder_cache", None)
    remaining = (
        [uid for uid in subtree_uids if uid in verify_cache]
        if isinstance(verify_cache, dict)
        else list(subtree_uids)
    )
    if errors or remaining:
        raise SmokeError(
            f"project tree cleanup failed for {project_name!r}: "
            f"remaining={remaining} errors={errors}"
        )
    return subtree_uids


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
