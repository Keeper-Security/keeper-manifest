"""Plan application and project import/extend mixin for PamCoreHandler."""

from __future__ import annotations

import inspect
import json
import secrets
from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    CollisionError,
    OwnershipError,
)
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.normalize import (
    PAM_MULTICONFIG_NEXT_ACTION,
    pam_multiconfiguration_gap_reason,
)
from keeper_manifest.core.outcome_helpers import (
    assert_outcomes_postconditions,
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    verified_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_project_batch,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_scaffold_shared_folder,
    _field_drift,
    _has_existing,
    _normalize_subfolder_path,
    _pam_shared_folder_owner_uids,
    _payload_for_extend,
    _reference_existing_pam_configs,
    _secret_str_unmask_default,
    _uses_reference_existing,
)
from keeper_manifest.providers._commander_facade import commander_attr, keeper_vault_module
from keeper_manifest.providers._commander_handlers._pam_core_helpers import (
    _VAULT_UID_22_RE,
    _disambiguate_post_apply_matches,
    _is_default_run_cmd_fn,
    _is_default_write_marker_fn,
    _manifest_subfolder_paths_by_ref,
    _pam_extend_batch_size,
    _resolve_target_folder_uid_from_cache,
)
from keeper_manifest.providers._commander_handlers._pam_record_updates import (
    assert_update_targets_owned,
    pam_record_update_rows,
    run_pam_project_update,
    with_generated_passwords,
)
from keeper_manifest.providers._gateway.executor import (
    PARTIAL_FAILURE_MARKERS,
    GatewayExecutor,
    parse_json_object_output,
)
from keeper_manifest.providers.commander_cli import (
    LOGGER,
    _checkpoint_manifest_hash,
    _checkpoint_uid,
    _db_proxy_post_import_argvs,
    _db_proxy_tunnel_settings_for_uid_ref,
    _ensure_pam_workflow_config_commands_available,
    _index_live_records_for_title_matching,
    _live_matches_by_identity,
    _manifest_source_is_epm,
    _manifest_source_is_epm_policy,
    _manifest_source_is_gateway_ha,
    _manifest_source_is_pam_extended,
    _manifest_source_is_privileged_access,
    _manifest_source_is_saas_rotation,
    _manifest_source_is_sharing,
    _manifest_source_is_vault,
    _manifest_source_is_workflow,
    _pam_database_db_proxy_apply_gate,
    _preview_post_import_tuning_argvs,
    _preview_rotation_argvs_by_ref,
    _resolve_post_import_tuning_argvs,
)


def _advance_verified_runtime_context(
    owner: Any,
    *,
    prev_folder_uid: Any = None,
    had_prev_folder_uid: bool = False,
) -> None:
    """Re-bind runtime_context after an intentional scaffold session refresh."""
    session = _pilot_session(owner)
    if session is None or not callable(getattr(session, "_runtime_resolver", None)):
        return
    set_fuid = getattr(owner, "_set_folder_uid", None)
    get_attr = getattr(owner, "_get_provider_attr", None)
    cur_fuid = get_attr("_folder_uid") if had_prev_folder_uid and callable(get_attr) else None
    old_runtime = session.runtime_context
    if had_prev_folder_uid and callable(set_fuid):
        set_fuid(prev_folder_uid)
    try:
        owner._get_keeper_params()
        session._assert_identity()
        new_runtime = session._runtime_resolver()
    finally:
        if had_prev_folder_uid and callable(set_fuid):
            set_fuid(cur_fuid)
    session.runtime_context = new_runtime
    journal_ctxs = getattr(getattr(session, "journal", None), "_runtime_contexts", None)
    if isinstance(journal_ctxs, dict) and old_runtime is not None:
        for op_id, recorded in list(journal_ctxs.items()):
            if recorded == old_runtime:
                journal_ctxs[op_id] = new_runtime


def _require_pam_config_uid(cfg: Mapping[str, Any] | None, *, dry_run: bool) -> str:
    """Return the verified PAM configuration UID; refuse name-only live extension."""
    uid = str((cfg or {}).get("config_uid") or "").strip()
    if uid:
        return uid
    if dry_run:
        return str((cfg or {}).get("config_name") or "").strip()
    raise CapabilityError(
        reason="PAM project extend requires a verified configuration UID; refusing name-only extension",
        next_action="pin an explicit PAM configuration keeper_uid or rediscover the config row",
    )


def _assert_pam_record_owned_for_delete(params: Any, keeper_uid: str) -> None:
    """Sync and reprove exact native record ownership before deleting a PAM record."""
    api = _runtime_pam_core().keeper_api_module()
    api.sync_down(params)
    cache = getattr(params, "record_cache", None)
    if not isinstance(cache, Mapping) or keeper_uid not in cache:
        raise CapabilityError(
            reason="PAM delete lacks authoritative exact UID cache readback; refusing before effects"
        )
    owners = getattr(params, "record_owner_cache", None)
    if (
        not isinstance(owners, Mapping)
        or getattr(owners.get(keeper_uid), "owner", None) is not True
    ):
        raise OwnershipError(
            reason="PAM delete native record ownership is unproven; refusing before effects"
        )


_SIDECAR_RESOURCE_TYPES = frozenset(
    {
        "pam_rotation_script",
        "pam_resource_attachment",
        "pam_folder_permission",
        "pam_workflow_settings",
        "pam_tunnel_settings",
    }
)

PAM_PROFILE_RECORD_TYPES = frozenset(
    {
        "pamDatabase",
        "pamDirectory",
        "pamMachine",
        "pamUser",
        "pamRemoteBrowser",
    }
)


def _coerce_revision_int(value: Any) -> int | None:
    """Return a non-negative integer revision, rejecting booleans and non-numeric values."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit():
            return int(text)
    return None


def _sync_pam_profile_vault(params: Any) -> None:
    """Sync vault state from backend before revision checks or post-link readback."""
    api = _runtime_pam_core().keeper_api_module()
    sync_down = getattr(api, "sync_down", None)
    if not callable(sync_down):
        raise CapabilityError(
            reason=(
                "keeper api sync_down unavailable; refusing pam profile link/unlink "
                "without fresh vault state"
            ),
            next_action="verify keepercommander installation and session before retrying",
        )
    sync_down(params)


def _require_canonical_pam_profile_uid(value: Any, *, field_name: str, uid_ref: str = "") -> str:
    uid = str(value or "").strip()
    if not uid or not _VAULT_UID_22_RE.match(uid):
        raise CapabilityError(
            reason=(
                f"pam profile {field_name} must be a canonical 22-character vault UID "
                f"(refusing titles, paths, or selectors), got {uid!r}"
            ),
            uid_ref=uid_ref,
            next_action=f"pass the exact 22-character Keeper record UID for {field_name}",
        )
    return uid


def build_pam_profile_link_argv(record_uid: str, profile_uid: str | None) -> list[str]:
    """Build a strictly UID-only Commander 18.2.2+ ``pam profile link|unlink`` argv.

    Never emits ``--folder``, titles, or path selectors.
    """
    checked_record = _require_canonical_pam_profile_uid(record_uid, field_name="record_uid")
    if profile_uid is None:
        return ["pam", "profile", "unlink", checked_record]
    checked_profile = _require_canonical_pam_profile_uid(profile_uid, field_name="profile_uid")
    if checked_profile == checked_record:
        raise CapabilityError(
            reason=f"pam profile cannot link record {checked_record!r} to itself",
            next_action="specify a distinct configured PAM profile record UID",
        )
    return ["pam", "profile", "link", "--profile", checked_profile, checked_record]


def _extract_cached_record_json(params: Any, record_uid: str) -> Mapping[str, Any]:
    cache = getattr(params, "record_cache", None)
    entry = cache.get(record_uid) if isinstance(cache, Mapping) else None
    if not isinstance(entry, Mapping):
        return {}
    raw = entry.get("data_unencrypted")
    if isinstance(raw, Mapping):
        return raw
    if isinstance(raw, (str, bytes)):
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, Mapping) else {}
    return {}


def _inspect_live_pam_record(
    params: Any,
    record_uid: str,
) -> tuple[bool, str | None, int | None, bool]:
    """Return ``(exists, record_type, revision, has_nonempty_pam_settings)`` for a live UID."""
    cache = getattr(params, "record_cache", None)
    cached = cache.get(record_uid) if isinstance(cache, Mapping) else None
    loaded: Any = None
    try:
        vault = keeper_vault_module()
        loaded = vault.KeeperRecord.load(params, record_uid)
    except Exception:
        loaded = None

    if loaded is None and not isinstance(cached, Mapping):
        return False, None, None, False

    record_type: str | None = None
    revision: int | None = None
    has_pam_settings = False

    if loaded is not None:
        rt = getattr(loaded, "record_type", None) or getattr(loaded, "type", None)
        if rt:
            record_type = str(rt)
        rev = getattr(loaded, "revision", None)
        if rev is not None:
            with_rev = int(rev) if isinstance(rev, int) and not isinstance(rev, bool) else None
            if with_rev is not None:
                revision = with_rev
        get_typed_field = getattr(loaded, "get_typed_field", None)
        if callable(get_typed_field):
            field = get_typed_field("pamSettings")
            if field is not None and bool(getattr(field, "value", None)):
                has_pam_settings = True

    if isinstance(cached, Mapping):
        if revision is None:
            raw_rev = cached.get("revision")
            if isinstance(raw_rev, int) and not isinstance(raw_rev, bool):
                revision = raw_rev
        parsed = _extract_cached_record_json(params, record_uid)
        if not record_type:
            raw_rt = parsed.get("type") or cached.get("type") or cached.get("record_type")
            if raw_rt:
                record_type = str(raw_rt)
        if not has_pam_settings and loaded is None:
            for block_name in ("fields", "custom", "custom_fields"):
                block = parsed.get(block_name)
                if not isinstance(block, list):
                    continue
                for field in block:
                    if (
                        isinstance(field, Mapping)
                        and field.get("type") == "pamSettings"
                        and bool(field.get("value"))
                    ):
                        has_pam_settings = True
                        break

    return True, record_type, revision, has_pam_settings


def _parse_pam_profile_command_rows(raw_output: Any) -> list[dict[str, Any]]:
    if isinstance(raw_output, list):
        return [dict(r) for r in raw_output if isinstance(r, Mapping)]
    if isinstance(raw_output, Mapping):
        return [dict(raw_output)]
    if isinstance(raw_output, (str, bytes)):
        text = (
            raw_output.decode("utf-8", errors="replace")
            if isinstance(raw_output, bytes)
            else raw_output
        )
        text = text.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            return []
        if isinstance(parsed, list):
            return [dict(r) for r in parsed if isinstance(r, Mapping)]
        if isinstance(parsed, Mapping):
            return [dict(parsed)]
    return []


def apply_pam_profile_link(
    params: Any,
    *,
    record_uid: str,
    profile_uid: str | None,
    expected_revision: int | None,
    tdag: Any,
    command_cls: Any = None,
    uid_ref: str = "",
    resource_type: str = "",
    sync_vault_fn: Any = None,
    post_readback_tdag_fn: Any = None,
    post_readback_params_fn: Any = None,
) -> ApplyOutcome:
    """Apply a single UID-only ``pam profile link`` or ``unlink`` with strict guards.

    Pre-mutation guards:
    - Canonical 22-char UIDs only (never ``--folder``, titles, or path selectors).
    - Target record exists and has type in ``PAM_PROFILE_RECORD_TYPES``.
    - Current live ``revision`` strictly matches ``expected_revision``.
    - For ``link``: target ``profile_uid`` is distinct, exists, supported type, and
      is configured as a PAM profile (``tdag.is_pam_profile(profile_uid)``).

    Post-mutation checks:
    - Parses structured per-record status (``PLS_OK`` required).
    - Syncs vault state and builds a fresh ``TunnelDAG`` via
      ``post_readback_tdag_fn`` (never reuses the pre-link ``tdag``).
    - Re-reads ``readback_tdag.get_profile_uid(record_uid)`` and live
      ``pamSettings`` field.
    - Surfaces ANY partial or mixed outcome (e.g. ``PLS_OK`` while ``pamSettings``
      remained populated, clear failed, or readback DAG unavailable/stale) as
      ``action="conflict"`` with ``partial_failure=True`` — never clean success.
    """
    action = "unlink" if profile_uid is None else "link"
    argv = build_pam_profile_link_argv(record_uid, profile_uid)
    checked_record = argv[-1]
    checked_profile = argv[4] if profile_uid is not None else None

    if callable(sync_vault_fn):
        sync_vault_fn(params)

    exists, rec_type, live_rev, _has_settings_before = _inspect_live_pam_record(
        params, checked_record
    )
    if not exists:
        raise CapabilityError(
            reason=f"pam profile {action} target record {checked_record!r} not found in live cache",
            uid_ref=uid_ref,
            resource_type=resource_type or str(rec_type or ""),
            next_action="sync vault cache and verify the record UID exists",
        )
    if rec_type not in PAM_PROFILE_RECORD_TYPES:
        raise CapabilityError(
            reason=(
                f"pam profile {action} unsupported record type {rec_type!r} on {checked_record!r}; "
                f"expected one of {sorted(PAM_PROFILE_RECORD_TYPES)}"
            ),
            uid_ref=uid_ref,
            resource_type=str(rec_type or resource_type),
            next_action="target a supported PAM record type",
        )
    if expected_revision is None or live_rev is None or live_rev != expected_revision:
        raise CapabilityError(
            reason=(
                f"pam profile {action} revision mismatch on {checked_record!r}: "
                f"planned expected_revision={expected_revision!r}, live revision={live_rev!r} "
                "(Commander pam profile link/unlink has no --expected-revision flag)"
            ),
            uid_ref=uid_ref,
            resource_type=str(rec_type),
            next_action="re-run plan against current live record revision before applying",
        )

    if checked_profile is not None:
        prof_exists, prof_type, _prof_rev, _prof_has_settings = _inspect_live_pam_record(
            params, checked_profile
        )
        if not prof_exists:
            raise CapabilityError(
                reason=f"pam profile link target profile {checked_profile!r} not found in live cache",
                uid_ref=uid_ref,
                resource_type=str(rec_type),
                next_action="create and configure the PAM profile record before linking",
            )
        if prof_type not in PAM_PROFILE_RECORD_TYPES:
            raise CapabilityError(
                reason=(
                    f"pam profile link target profile {checked_profile!r} has unsupported type "
                    f"{prof_type!r}"
                ),
                uid_ref=uid_ref,
                resource_type=str(rec_type),
                next_action="target a supported PAM profile record type",
            )
        is_profile_fn = getattr(tdag, "is_pam_profile", None)
        if not callable(is_profile_fn) or not bool(is_profile_fn(checked_profile)):
            raise CapabilityError(
                reason=(
                    f"pam profile link target {checked_profile!r} is not configured as a "
                    "PAM profile (RFT_PAM_PROFILE)"
                ),
                uid_ref=uid_ref,
                resource_type=str(rec_type),
                next_action="configure the profile record with --pam-profile on first setup",
            )

    if command_cls is None:
        command_cls = commander_attr(
            "keepercommander.commands.pam.pam_profile",
            "PAMProfileUnlinkCommand" if checked_profile is None else "PAMProfileLinkCommand",
        )

    cmd_kwargs: dict[str, Any] = {"records": [checked_record], "format": "json"}
    if checked_profile is not None:
        cmd_kwargs["profile"] = checked_profile

    # Commander `pam profile link/unlink` exposes no server CAS flag
    # (--expected-revision), so a narrow check-then-act window remains
    # between the pre-check above and the router call below.
    raw_result = command_cls().execute(params, **cmd_kwargs)
    rows = _parse_pam_profile_command_rows(raw_result)
    matching = [row for row in rows if str(row.get("record_uid") or "") == checked_record]
    if len(matching) != 1:
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "reason": (
                    f"pam profile {action} did not return a unique structured status row "
                    f"for {checked_record!r} (got {len(matching)} row(s))"
                ),
            },
        )

    row = matching[0]
    status = str(row.get("status") or "").strip()
    message = str(row.get("message") or "").strip()
    if status != "PLS_OK":
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": False,
                "action": action,
                "argv": argv,
                "router_status": status or "UNKNOWN",
                "reason": message
                or f"pam profile {action} failed with status {status or 'UNKNOWN'}",
            },
        )

    if not callable(post_readback_tdag_fn):
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "router_status": status,
                "reason": (
                    "post-mutation TunnelDAG readback factory missing; "
                    "refusing to trust stale pre-link TunnelDAG"
                ),
            },
        )

    try:
        readback_params = post_readback_params_fn() if callable(post_readback_params_fn) else params
        if callable(sync_vault_fn):
            sync_vault_fn(readback_params)
        readback_tdag = post_readback_tdag_fn()
    except Exception as exc:
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "router_status": status,
                "reason": f"post-mutation readback failed after {status}: {exc}",
            },
        )

    if readback_tdag is None or readback_tdag is tdag:
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "router_status": status,
                "reason": (
                    "post-mutation readback did not return a fresh TunnelDAG instance; "
                    "refusing to trust stale pre-link graph"
                ),
            },
        )

    get_profile_uid_fn = getattr(readback_tdag, "get_profile_uid", None)
    if not callable(get_profile_uid_fn):
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "router_status": status,
                "reason": "fresh post-mutation TunnelDAG is missing get_profile_uid()",
            },
        )

    observed_profile = get_profile_uid_fn(checked_record)
    _rb_exists, _rb_type, _rb_rev, has_pam_settings_after = _inspect_live_pam_record(
        readback_params, checked_record
    )

    if checked_profile is not None:
        link_ok = observed_profile == checked_profile
        clear_error_in_msg = "not cleared" in message.lower()
        settings_cleared = _rb_exists and (not has_pam_settings_after) and (not clear_error_in_msg)
        if not link_ok or not settings_cleared:
            reasons: list[str] = []
            if not _rb_exists:
                reasons.append("target record missing from synced vault cache after link")
            if not link_ok:
                reasons.append(
                    f"readback profile UID {observed_profile!r} != expected {checked_profile!r}"
                )
            if clear_error_in_msg:
                reasons.append(f"Commander reported pamSettings clear failure: {message}")
            elif has_pam_settings_after:
                reasons.append("live pamSettings field remained populated after link")
            return ApplyOutcome(
                uid_ref=uid_ref,
                keeper_uid=checked_record,
                action="conflict",
                details={
                    "partial_failure": True,
                    "action": action,
                    "argv": argv,
                    "router_status": status,
                    "profile_linked": link_ok,
                    "pam_settings_cleared": settings_cleared,
                    "observed_profile_uid": observed_profile,
                    "reason": "; ".join(reasons),
                },
            )
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="link",
            details={
                "argv": argv,
                "router_status": status,
                "profile_uid": checked_profile,
                "profile_linked": True,
                "pam_settings_cleared": True,
                "verified": True,
            },
        )

    if not _rb_exists:
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "router_status": status,
                "reason": "target record missing from synced vault cache after unlink",
            },
        )
    if observed_profile:
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=checked_record,
            action="conflict",
            details={
                "partial_failure": True,
                "action": action,
                "argv": argv,
                "router_status": status,
                "profile_linked": True,
                "observed_profile_uid": observed_profile,
                "reason": f"record {checked_record!r} still linked to profile {observed_profile!r} after unlink",
            },
        )
    return ApplyOutcome(
        uid_ref=uid_ref,
        keeper_uid=checked_record,
        action="unlink",
        details={
            "argv": argv,
            "router_status": status,
            "profile_linked": False,
            "verified": True,
        },
    )


def _make_inline_workflow_verifier(
    owner: Any,
    *,
    argv: list[str],
    desired_approvers: set[str],
    uid_ref: str | None,
    resource_type: str,
) -> Any:
    """Build a readback verifier for ``pam workflow create`` approver lists."""

    def _verify_inline_workflow(
        _out: Any,
        *,
        bypass_cache: bool = True,
        _argv: list[str] = argv,
        _desired: set[str] = desired_approvers,
    ) -> None:
        assert bypass_cache
        verify_out = owner._run_cmd(["pam", "workflow", "read", _argv[3], "--format", "json"])
        parsed_verify = parse_json_object_output(
            verify_out,
            label=f"inline PAM workflow_settings readback for '{_argv[3]}' (C320)",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="verify `pam workflow read --format json` output and re-run",
        )
        if parsed_verify.get("status") == "no_workflow" or not isinstance(
            parsed_verify.get("approvers"), list
        ):
            raise CapabilityError(
                reason=(
                    "inline PAM workflow_settings readback missing "
                    f"workflow approvers list on '{_argv[3]}' (C320)"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify workflow configuration in Commander and re-run",
            )
        live_emails = {
            entry["email"].strip().lower()
            for entry in parsed_verify["approvers"]
            if isinstance(entry, Mapping)
            and entry.get("type") in (None, "", "user")
            and isinstance(entry.get("email"), str)
            and entry["email"].strip()
        }
        missing = sorted(_desired - live_emails)
        if missing:
            raise CapabilityError(
                reason=(
                    "inline PAM workflow_settings readback missing "
                    f"approvers {missing} on '{_argv[3]}' (C320)"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify approver emails in Commander and re-run",
            )

    return _verify_inline_workflow


def _call_sidecar_apply(
    owner: Any,
    attr: str,
    vault_method: str,
    live_records: list[LiveRecord],
    *,
    planned_changes: Sequence[Change],
) -> list[ApplyOutcome]:
    """Always forward ``planned_changes`` to sidecar apply hooks while respecting test seams."""
    fn = getattr(owner, attr)
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        sig = None
    if sig is not None and (
        "planned_changes" in sig.parameters
        or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    ):
        return list(fn(live_records, planned_changes=planned_changes))
    qualname = str(getattr(fn, "__qualname__", "") or "")
    if "_pam_core_handler" in qualname:
        get_attr = getattr(owner, "_get_provider_attr", None)
        provider_fn = get_attr(attr) if callable(get_attr) else None
        provider_qual = str(getattr(provider_fn, "__qualname__", "") or "")
        vault_handler_fn = get_attr("_vault_handler") if callable(get_attr) else None
        if callable(vault_handler_fn) and provider_qual.startswith("_VaultMixin."):
            return list(
                getattr(vault_handler_fn(), vault_method)(
                    live_records, planned_changes=planned_changes
                )
            )
    return list(fn(live_records))


def _apply_planned_folder_permissions(
    owner: Any,
    planned_rows: Sequence[Change],
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Apply actionable planned ``pam_folder_permission`` rows directly and fail closed."""
    seen_refs: dict[str, str] = {}
    actionable_rows: list[Change] = []
    for row in planned_rows:
        if row.resource_type != "pam_folder_permission":
            continue
        if row.kind is ChangeKind.CONFLICT:
            raise CapabilityError(
                reason=(
                    f"pam_folder_permission: refusing to apply conflicted plan row "
                    f"{row.uid_ref!r}: {row.reason}"
                ),
                uid_ref=row.uid_ref or "",
                resource_type="pam_folder_permission",
                next_action="resolve the plan conflict and re-run plan before apply",
            )
        if row.uid_ref:
            norm_ref = row.uid_ref.casefold()
            if norm_ref in seen_refs:
                raise CapabilityError(
                    reason=(
                        f"pam_folder_permission: duplicate planned row for "
                        f"uid_ref {row.uid_ref!r} (conflicts with {seen_refs[norm_ref]!r})"
                    ),
                    uid_ref=row.uid_ref,
                    resource_type="pam_folder_permission",
                    next_action="remove duplicate folder permission entries and re-run plan",
                )
            seen_refs[norm_ref] = row.uid_ref
        if row.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            actionable_rows.append(row)

    out: list[ApplyOutcome] = []
    for row in actionable_rows:
        after = row.after or {}
        folder_uid = str(row.keeper_uid or after.get("folder_uid") or "").strip()
        grantee = str(after.get("grantee") or "").strip()
        manage_records = bool(after.get("manage_records"))
        manage_users = bool(after.get("manage_users"))
        details: dict[str, Any] = {
            "dry_run": dry_run,
            "folder_uid": folder_uid,
            "grantee": grantee,
            "manage_records": manage_records,
            "manage_users": manage_users,
        }
        if dry_run:
            out.append(outcome(row, row.kind.value, details, keeper_uid=folder_uid))
            continue
        if not folder_uid or not grantee:
            raise CapabilityError(
                reason=(
                    f"pam_folder_permission row {row.uid_ref!r} is missing "
                    f"folder_uid={folder_uid!r} or grantee={grantee!r}"
                ),
                uid_ref=row.uid_ref or "",
                resource_type="pam_folder_permission",
                next_action="resolve shared folder UID and re-run plan before apply",
            )
        owner._share_folder_to_grantee(
            shared_folder_uid=folder_uid,
            grantee_kind="user",
            identifier=grantee,
            manage_records=manage_records,
            manage_users=manage_users,
        )
        out.append(verified_outcome(row, row.kind.value, details, keeper_uid=folder_uid))
    return out


def _runtime_pam_core() -> Any:
    from keeper_manifest.providers._commander_handlers import pam_core

    return pam_core


class _PamCoreApplyMixin:
    """Plan application and project import/extend methods for PamCoreHandler."""

    _all_gateways_reference_existing: Any
    _apply_ai_agent_plan: Any
    _apply_epm_policy_plan: Any
    _apply_gateway_ha_plan: Any
    _apply_gateway_lifecycle_changes: Any
    _apply_nhi_plan: Any
    _apply_pam_extended_plan: Any
    _apply_pam_user_saas_plugins: Any
    _apply_privileged_access_plan: Any
    _apply_resource_attachments: Any
    _apply_rotation_scripts: Any
    _apply_rotation_settings: Any
    _apply_saas_rotation_plan: Any
    _apply_sharing_plan: Any
    _apply_vault_plan: Any
    _apply_with_checkpoint: Any
    _apply_workflow_plan: Any
    _clear_pam_config_rows_cache: Any
    _create_pam_configuration_for_existing_gateway: Any
    _detect_unsupported_capabilities: Any
    _discover: Any
    _ensure_keepercommander_version_for_apply: Any
    _ensure_reference_project_scaffold: Any
    _existing_gateway_for_import_payload: Any
    _extend_config_name_for_create: Any
    _get_apply_manifest_path: Any
    _get_cached_keeper_params: Any
    _get_keeper_params: Any
    _get_last_resolved_folder_uid: Any
    _get_last_resolved_users_folder_uid: Any
    _get_manifest_name: Any
    _get_manifest_source: Any
    _get_provider_attr: Any
    _invalidate_keeper_params: Any
    _journal_manifest_name: Any
    _manifest_source_is_ai_agent: Any
    _manifest_source_is_nhi: Any
    _observe_journal_row: Any
    _pam_apply_manifest_shared_folder_permissions: Any
    _pam_scaffold_folders: Any
    _project_relationships: Any
    _relationship_plan: Any
    _resolve_pam_config_by_keeper_uid: Any
    _resolve_project_resources_folder: Any
    _resolve_reference_configuration: Any
    _resolve_reference_gateway: Any
    _rotation_apply_is_enabled: Any
    _run_chunked_pam_project_extend: Any
    _run_cmd: Any
    _set_folder_uid: Any
    _set_last_resolved_folder_uid: Any
    _set_last_resolved_users_folder_uid: Any
    _set_resolved_resources_folder_uid: Any
    _share_folder_to_ksm_app: Any
    _to_pam_import_json: Any
    _utc_timestamp: Any
    _with_keeper_session_refresh: Any
    _write_marker: Any

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply a plan through the manifest-family-specific Commander path."""
        self._journal_manifest_name = plan.manifest_name
        self._relationship_plan = plan
        session = _pilot_session(self)
        checkpoint: ApplyCheckpoint | None = (
            session.checkpoint if session is not None and not dry_run else None
        )
        manifest_apply_path = self._get_apply_manifest_path()
        if checkpoint is None and not dry_run and manifest_apply_path:
            checkpoint = ApplyCheckpoint.load_or_create(
                manifest_apply_path, _checkpoint_manifest_hash(manifest_apply_path)
            )

        # ── VAULT AND SHARING DISPATCH ─────────────────────────────────
        if _manifest_source_is_vault(self._get_manifest_source()):
            applied = self._apply_vault_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
            assert_outcomes_postconditions(applied, dry_run=dry_run)
            if checkpoint and not dry_run:
                checkpoint.clear()
            return applied
        if _manifest_source_is_sharing(self._get_manifest_source()):
            applied = self._apply_sharing_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
            assert_outcomes_postconditions(applied, dry_run=dry_run)
            if checkpoint and not dry_run:
                checkpoint.clear()
            return applied

        # ── OTHER FAMILY DISPATCH ──────────────────────────────────────
        if _manifest_source_is_privileged_access(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_privileged_access_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_workflow(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_workflow_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_saas_rotation(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_saas_rotation_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_pam_extended(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_pam_extended_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_epm(self._get_manifest_source()) or _manifest_source_is_epm_policy(
            self._get_manifest_source()
        ):
            return self._apply_with_checkpoint(
                self._apply_epm_policy_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if self._manifest_source_is_ai_agent(plan):
            return self._apply_with_checkpoint(
                self._apply_ai_agent_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if self._manifest_source_is_nhi(plan):
            return self._apply_with_checkpoint(
                self._apply_nhi_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_gateway_ha(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_gateway_ha_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )

        # ── PAM CORE DISPATCH ──────────────────────────────────────────
        # Last-line defence - CLI should have surfaced these as conflicts
        # already (see unsupported_capabilities on the wrapper mixin). If an
        # SDK caller bypasses the CLI and hands us a plan directly, we still
        # refuse.
        manifest_src = self._get_manifest_source()
        if (multi_cfg_gap := pam_multiconfiguration_gap_reason(manifest_src)) is not None:
            raise CapabilityError(
                reason=multi_cfg_gap,
                resource_type="pam_configuration",
                next_action=PAM_MULTICONFIG_NEXT_ACTION,
            )
        hits = self._detect_unsupported_capabilities(
            manifest_src,
            allow_nested_rotation=self._rotation_apply_is_enabled(),
        )
        if hits:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                reason="manifest declares capabilities the CommanderCliProvider does not implement yet: "
                + "; ".join(hits),
                next_action=(
                    "remove the declarations, or drive the Commander hook manually before "
                    "re-running apply."
                ),
            )

        self._ensure_keepercommander_version_for_apply()

        # Pre-write C322 guard: reject unsupported inline workflow_settings.allowed_timezone
        # before creating or updating any PAM record.
        if isinstance(manifest_src, Mapping):
            planned_refs = {
                c.uid_ref
                for c in plan.ordered()
                if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE) and c.uid_ref
            }
            for res in manifest_src.get("resources") or []:
                if not isinstance(res, Mapping):
                    continue
                if planned_refs and res.get("uid_ref") not in planned_refs:
                    continue
                ws = res.get("workflow_settings")
                if isinstance(ws, Mapping):
                    tz = ws.get("allowed_timezone")
                    if isinstance(tz, str) and tz.strip():
                        raise CapabilityError(
                            reason=(
                                "workflow_settings.allowed_timezone is unsupported by Commander "
                                "`pam workflow` (no --timezone option); remove allowed_timezone "
                                "before applying (C322)"
                            ),
                            uid_ref=str(res.get("uid_ref") or ""),
                            resource_type=str(res.get("type") or ""),
                            next_action="remove workflow_settings.allowed_timezone and re-run",
                        )

        outcomes: list[ApplyOutcome] = []
        creates_updates = [
            c for c in plan.ordered() if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
        ]
        gateway_creates_updates = [
            change for change in creates_updates if change.resource_type == "gateway"
        ]
        sidecar_creates_updates = [
            change for change in creates_updates if change.resource_type in _SIDECAR_RESOURCE_TYPES
        ]
        pam_creates_updates = [
            change
            for change in creates_updates
            if change.resource_type != "gateway"
            and change.resource_type not in _SIDECAR_RESOURCE_TYPES
        ]
        gateway_deletes = [change for change in plan.deletes if change.resource_type == "gateway"]
        deletes = [change for change in plan.deletes if change.resource_type != "gateway"]

        if gateway_creates_updates:
            outcomes.extend(
                self._apply_gateway_lifecycle_changes(
                    plan,
                    gateway_creates_updates,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                )
            )

        if pam_creates_updates:
            if not dry_run:
                for change in pam_creates_updates:
                    self._project_relationships(
                        change, change.keeper_uid or "", session=session, preflight=True
                    )
            with _pilot_project_batch(self, plan, pam_creates_updates, outcomes, dry_run=dry_run):
                self._apply_pam_import_or_extend(
                    plan,
                    pam_creates_updates,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                    outcomes=outcomes,
                )
            if dry_run and sidecar_creates_updates:
                for s_change in sidecar_creates_updates:
                    outcomes.append(
                        outcome(
                            s_change,
                            s_change.kind.value,
                            {"dry_run": True, "sidecar": s_change.resource_type},
                            keeper_uid=s_change.keeper_uid or "",
                        )
                    )
        elif sidecar_creates_updates:
            if dry_run:
                for s_change in sidecar_creates_updates:
                    outcomes.append(
                        outcome(
                            s_change,
                            s_change.kind.value,
                            {"dry_run": True, "sidecar": s_change.resource_type},
                            keeper_uid=s_change.keeper_uid or "",
                        )
                    )
            else:
                try:
                    live_records = self._discover()
                except CapabilityError as exc:
                    raise CapabilityError.from_command(
                        family="pam-environment.v1",
                        exc=exc,
                        reason=f"discover() before standalone sidecar apply failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc
                actionable_types = {c.resource_type for c in sidecar_creates_updates}
                if "pam_folder_permission" in actionable_types:
                    outcomes.extend(
                        _apply_planned_folder_permissions(
                            self, sidecar_creates_updates, dry_run=False
                        )
                    )
                if "pam_rotation_script" in actionable_types:
                    try:
                        outcomes.extend(
                            _call_sidecar_apply(
                                self,
                                "_apply_rotation_scripts",
                                "apply_rotation_scripts",
                                live_records,
                                planned_changes=plan.changes,
                            )
                        )
                    except CapabilityError as exc:
                        raise CapabilityError.from_command(
                            family="pam-environment.v1",
                            exc=exc,
                            reason=f"rotation script attach failed: {exc.reason}",
                            next_action=exc.next_action,
                            context={**exc.context, "partial_outcomes": list(outcomes)},
                        ) from exc
                if "pam_resource_attachment" in actionable_types:
                    try:
                        outcomes.extend(
                            _call_sidecar_apply(
                                self,
                                "_apply_resource_attachments",
                                "apply_resource_attachments",
                                live_records,
                                planned_changes=plan.changes,
                            )
                        )
                    except CapabilityError as exc:
                        raise CapabilityError.from_command(
                            family="pam-environment.v1",
                            exc=exc,
                            reason=f"resource attachment upload failed: {exc.reason}",
                            next_action=exc.next_action,
                            context={**exc.context, "partial_outcomes": list(outcomes)},
                        ) from exc
                if "pam_workflow_settings" in actionable_types:
                    wf_rows = [
                        c
                        for c in sidecar_creates_updates
                        if c.resource_type == "pam_workflow_settings"
                    ]
                    get_attr_fn = getattr(self, "_get_provider_attr", None)
                    provider_read_cache = (
                        get_attr_fn("_read_cache") if callable(get_attr_fn) else None
                    )
                    executor = GatewayExecutor(read_cache=provider_read_cache)
                    for wf_change in wf_rows:
                        wf_after = wf_change.after or {}
                        target_ref = str(wf_after.get("target_uid_ref") or "").strip()
                        target_type = str(
                            wf_after.get("target_resource_type") or "pamMachine"
                        ).strip()
                        target_uid = wf_after.get("target_uid") or wf_change.keeper_uid
                        synthetic_parent = Change(
                            kind=wf_change.kind,
                            uid_ref=target_ref,
                            resource_type=target_type,
                            title=wf_change.title,
                            keeper_uid=str(target_uid) if target_uid else None,
                        )
                        try:
                            wf_argvs = [
                                argv
                                for argv in _resolve_post_import_tuning_argvs(
                                    self._get_manifest_source(),
                                    plan=plan,
                                    live_records=live_records,
                                    changes=[synthetic_parent],
                                    manifest_name=plan.manifest_name,
                                ).get(target_ref, [])
                                if len(argv) >= 2 and argv[0] == "pam" and argv[1] == "workflow"
                            ]
                            for argv in wf_argvs:
                                _ensure_pam_workflow_config_commands_available()
                                desired_approvers = (
                                    {
                                        argv[i + 1].strip().lower()
                                        for i, tok in enumerate(argv[:-1])
                                        if tok == "-u" and argv[i + 1].strip()
                                    }
                                    if len(argv) >= 4 and argv[2] == "create"
                                    else set()
                                )
                                verifier = (
                                    _make_inline_workflow_verifier(
                                        self,
                                        argv=argv,
                                        desired_approvers=desired_approvers,
                                        uid_ref=wf_change.uid_ref,
                                        resource_type=wf_change.resource_type,
                                    )
                                    if desired_approvers
                                    else None
                                )

                                def _run_wf_cmd(_argv: list[str] = argv) -> str:
                                    return self._run_cmd(_argv)

                                executor.run(
                                    _run_wf_cmd,
                                    partial_failure_markers=PARTIAL_FAILURE_MARKERS,
                                    readback=verifier,
                                    invalidate_all=True,
                                    label=(
                                        "inline PAM workflow_settings failed to configure "
                                        f"declared approvers on '{target_uid}' (C320)"
                                    ),
                                    uid_ref=wf_change.uid_ref,
                                    resource_type=wf_change.resource_type,
                                    next_action=(
                                        "verify approver emails exist in the Keeper enterprise "
                                        "and re-run apply"
                                    ),
                                )
                            wf_details = {
                                "sidecar": "pam_workflow_settings",
                                "argvs": wf_argvs,
                                "desired_digest": wf_after.get("desired_digest"),
                                "readback_status": "unverified-live",
                            }
                            outcomes.append(
                                outcome(
                                    wf_change,
                                    wf_change.kind.value,
                                    wf_details,
                                    keeper_uid=str(target_uid or ""),
                                )
                            )
                        except CapabilityError as exc:
                            raise CapabilityError.from_command(
                                family="pam-environment.v1",
                                exc=exc,
                                reason=f"pam_workflow_settings apply failed: {exc.reason}",
                                next_action=exc.next_action,
                                context={**exc.context, "partial_outcomes": list(outcomes)},
                            ) from exc
                if "pam_tunnel_settings" in actionable_types:
                    ts_rows = [
                        c
                        for c in sidecar_creates_updates
                        if c.resource_type == "pam_tunnel_settings"
                    ]
                    for ts_change in ts_rows:
                        ts_after = ts_change.after or {}
                        target_ref = str(ts_after.get("target_uid_ref") or "").strip()
                        target_uid = ts_after.get("target_uid") or ts_change.keeper_uid
                        synthetic_db = Change(
                            kind=ts_change.kind,
                            uid_ref=target_ref,
                            resource_type="pamDatabase",
                            title=ts_change.title,
                            keeper_uid=str(target_uid) if target_uid else None,
                        )
                        try:
                            ts_argvs = _db_proxy_post_import_argvs(
                                self._get_manifest_source(),
                                [synthetic_db],
                                dry_run=False,
                            )
                            for argv in ts_argvs:
                                self._run_cmd(argv)
                            outcomes.append(
                                outcome(
                                    ts_change,
                                    ts_change.kind.value,
                                    {
                                        "sidecar": "pam_tunnel_settings",
                                        "argvs": ts_argvs,
                                        "desired_digest": ts_after.get("desired_digest"),
                                        "db_proxy_local_port_applied": False,
                                        "readback_status": "unverified-live",
                                    },
                                    keeper_uid=str(target_uid or ""),
                                )
                            )
                        except CapabilityError as exc:
                            raise CapabilityError.from_command(
                                family="pam-environment.v1",
                                exc=exc,
                                reason=f"pam_tunnel_settings apply failed: {exc.reason}",
                                next_action=exc.next_action,
                                context={**exc.context, "partial_outcomes": list(outcomes)},
                            ) from exc

        if gateway_deletes:
            outcomes.extend(
                self._apply_gateway_lifecycle_changes(
                    plan,
                    gateway_deletes,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                )
            )

        for change in deletes:
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
                ck_uid = _checkpoint_uid(change)
                if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                    LOGGER.info("apply checkpoint: skipping delete uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(change, "delete", {"checkpoint_skipped": True}, uid_ref=ck_uid)
                    )
                    continue
                if not change.keeper_uid:
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "skipped": True,
                                "reason": "no keeper_uid on delete change",
                                "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                            },
                        )
                    )
                    continue

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "dry_run": True,
                                "keeper_uid": change.keeper_uid,
                                "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                            },
                            keeper_uid=change.keeper_uid,
                        )
                    )
                    continue

                del_outcome = ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid,
                    action="delete",
                    details={
                        "keeper_uid": change.keeper_uid,
                        "removed": False,
                        "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                    },
                )
                outcomes.append(del_outcome)
                try:
                    get_params = getattr(self, "_get_keeper_params", None)
                    get_attr = getattr(self, "_get_provider_attr", None)
                    run_cmd_attr = get_attr("_run_cmd") if callable(get_attr) else None
                    if callable(get_params):
                        delete_params = get_params()
                        _assert_pam_record_owned_for_delete(delete_params, change.keeper_uid)
                        if run_cmd_attr is not None and _is_default_run_cmd_fn(run_cmd_attr):
                            from keeper_manifest.providers._commander import (  # noqa: PLC0415
                                transport_helpers as _th_mod,
                            )

                            rm_cmd = _th_mod._make_vault_command_instance("rm")
                            rm_parsed = vars(
                                rm_cmd.get_parser().parse_args(["--force", change.keeper_uid])
                            )
                            rm_cmd.execute(delete_params, **rm_parsed)
                        else:
                            self._run_cmd(["rm", "--force", change.keeper_uid])
                    else:
                        raise CapabilityError(
                            reason="PAM delete requires an authenticated session to prove native ownership"
                        )
                except (CapabilityError, OwnershipError):
                    raise
                del_outcome.details["removed"] = True
                if checkpoint and ck_uid:
                    assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                    checkpoint.record_outcome(del_outcome)

        # ── FALLTHROUGH ────────────────────────────────────────────────
        for change in plan.conflicts:
            outcomes.append(reason_conflict_outcome(change))
        for change in plan.noops:
            outcomes.append(noop_outcome(change, {}))
        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
        if checkpoint and not dry_run:
            checkpoint.clear()
        return outcomes

    # ── APPLY: PAM PROJECT SCAFFOLD ─────────────────────────────────────────────

    def _update_existing_pam_records(
        self,
        plan: Plan,
        changes: list[Change],
        config: Mapping[str, Any] | None,
    ) -> None:
        """Write changed fields to owned PAM records by UID, without creating any."""
        rows = pam_record_update_rows(changes)
        if not rows:
            return
        if self._get_provider_attr("_service_mode"):
            raise CapabilityError(
                reason="changing existing PAM records is not supported in Commander Service Mode",
                next_action="apply this change with local --provider commander",
            )
        config_uid = str((config or {}).get("config_uid") or "") or next(
            (
                str(change.keeper_uid)
                for change in plan.changes
                if change.resource_type == "pam_configuration" and change.keeper_uid
            ),
            "",
        )
        runtime = _runtime_pam_core()
        assert_update_targets_owned(
            self._get_keeper_params(),
            rows,
            manifest_name=plan.manifest_name,
            api=runtime.keeper_api_module(),
            vault=keeper_vault_module(),
        )
        run_pam_project_update(
            self._run_cmd,
            rows,
            config_uid=_require_pam_config_uid({"config_uid": config_uid}, dry_run=False),
        )

    def _apply_pam_import_or_extend(
        self,
        plan: Plan,
        pam_creates_updates: list[Change],
        *,
        dry_run: bool,
        checkpoint: ApplyCheckpoint | None,
        outcomes: list[ApplyOutcome],
    ) -> None:
        src = self._get_manifest_source()
        if (multi_cfg_gap := pam_multiconfiguration_gap_reason(src)) is not None:
            raise CapabilityError(
                reason=multi_cfg_gap,
                resource_type="pam_configuration",
                next_action=PAM_MULTICONFIG_NEXT_ACTION,
            )
        _pam_database_db_proxy_apply_gate(
            src,
            pam_creates_updates,
            dry_run=dry_run,
        )
        rotation_preview_argvs = (
            _preview_rotation_argvs_by_ref(src)
            if dry_run and self._rotation_apply_is_enabled()
            else {}
        )
        # Only the hand-off to Commander sees the generated values.
        import_source = src if dry_run else with_generated_passwords(src, pam_creates_updates)
        payload = self._to_pam_import_json(import_source)
        shared_folders = src.get("shared_folders") if isinstance(src, Mapping) else None
        res_sf = shared_folders.get("resources") if isinstance(shared_folders, Mapping) else None
        usr_sf = shared_folders.get("users") if isinstance(shared_folders, Mapping) else None
        src_resources = (src.get("resources") or []) if isinstance(src, Mapping) else []
        src_users = (src.get("users") or []) if isinstance(src, Mapping) else []
        has_res_subfolder = bool(
            isinstance(res_sf, Mapping) and _normalize_subfolder_path(res_sf.get("subfolder_path"))
        ) or any(
            isinstance(r, Mapping) and bool(_normalize_subfolder_path(r.get("subfolder_path")))
            for r in src_resources
        )
        has_usr_subfolder = (
            bool(
                isinstance(usr_sf, Mapping)
                and _normalize_subfolder_path(usr_sf.get("subfolder_path"))
            )
            or any(
                isinstance(u, Mapping) and bool(_normalize_subfolder_path(u.get("subfolder_path")))
                for u in src_users
            )
            or any(
                isinstance(u, Mapping) and bool(_normalize_subfolder_path(u.get("subfolder_path")))
                for r in src_resources
                if isinstance(r, Mapping)
                for u in (r.get("users") or [])
            )
        )
        if not dry_run and (has_res_subfolder or has_usr_subfolder):
            # The pinned Commander import/extend API routes folder_path by
            # KSM-app shared-folder *name* (last match wins) and its UID
            # overrides discard nested folder_path. Neither mode can bind a
            # nested destination to the verified scaffold UID. Refuse before
            # creating a config/scaffold or handing it a mutating command.
            raise CapabilityError(
                reason="PAM nested subfolder routing cannot be bound to a verified UID",
                next_action="remove subfolder_path until Commander supports UID-bound nested routing",
            )
        has_pam_configuration_create = any(
            change.resource_type == "pam_configuration" and change.kind is ChangeKind.CREATE
            for change in pam_creates_updates
        )
        all_gateways_reference_existing = self._all_gateways_reference_existing()
        existing_gateway_for_create = (
            self._existing_gateway_for_import_payload(
                payload,
                require_existing=all_gateways_reference_existing,
            )
            if has_pam_configuration_create
            else None
        )
        had_prev_folder_uid = False
        prev_folder_uid: Any = None
        get_attr = getattr(self, "_get_provider_attr", None)
        if callable(get_attr):
            prev_folder_uid = get_attr("_folder_uid")
            had_prev_folder_uid = True
        secure_dir = _runtime_pam_core().tempfile.mkdtemp(prefix=".km-pam-")
        temp_path = Path(secure_dir) / f"pam-payload-{secrets.token_hex(16)}.json"
        try:
            cmd = [
                "pam",
                "project",
                "import"
                if has_pam_configuration_create
                else "extend"
                if _has_existing(pam_creates_updates)
                else "import",
            ]
            synthetic_config = None
            created_reference_config = False
            if ref_pam_cfgs := _reference_existing_pam_configs(self._get_manifest_source()):
                # Direct keeper_uid reference: use pam project extend against the existing config.
                # Strip the reference_existing entry from the import payload so Commander
                # doesn't try to create a new PAM configuration.
                ref_cfg_info = self._resolve_pam_config_by_keeper_uid(ref_pam_cfgs[0]["keeper_uid"])
                synthetic_config = ref_cfg_info
                payload.pop("pam_configuration", None)
                # Prefer the PAM config's EXISTING folder names (derived from pam config list)
                # over the manifest-name-based ones. Using the wrong folder names in
                # pam project extend causes resources to be created in an unlinked folder
                # that Commander cannot reconcile back to the PAM project.
                src_sf = self._get_manifest_source().get("shared_folders")
                src_res_sf = src_sf.get("resources") if isinstance(src_sf, Mapping) else None
                src_usr_sf = src_sf.get("users") if isinstance(src_sf, Mapping) else None
                manifest_res_uid = (
                    str(src_res_sf.get("keeper_uid") or src_res_sf.get("folder_uid") or "")
                    if isinstance(src_res_sf, Mapping)
                    else ""
                )
                manifest_usr_uid = (
                    str(src_usr_sf.get("keeper_uid") or src_usr_sf.get("folder_uid") or "")
                    if isinstance(src_usr_sf, Mapping)
                    else ""
                )
                manifest_res_name = (
                    str(src_res_sf.get("name") or "") if isinstance(src_res_sf, Mapping) else ""
                )
                manifest_usr_name = (
                    str(src_usr_sf.get("name") or "") if isinstance(src_usr_sf, Mapping) else ""
                )
                existing_res = (
                    manifest_res_name or ref_cfg_info.get("existing_resources_folder_title") or ""
                )
                existing_usr = (
                    manifest_usr_name or ref_cfg_info.get("existing_users_folder_title") or ""
                )
                existing_res_uid = (
                    manifest_res_uid or ref_cfg_info.get("existing_resources_folder_uid") or ""
                )
                existing_usr_uid = (
                    manifest_usr_uid or ref_cfg_info.get("existing_users_folder_uid") or ""
                )
                res_folder = existing_res or f"{plan.manifest_name} - Resources"
                usr_folder = existing_usr or f"{plan.manifest_name} - Users"
                if not dry_run:
                    if bool(existing_res_uid) != bool(existing_usr_uid):
                        raise OwnershipError(
                            reason="PAM scaffold has an incomplete explicit folder UID binding"
                        )
                    if existing_res_uid and existing_usr_uid:
                        # A configured UID bypasses name lookup, not ownership.
                        # Prove both before caching either or importing records.
                        params = self._get_keeper_params()
                        api = _runtime_pam_core().keeper_api_module()
                        api.sync_down(params)
                        if existing_res_uid == existing_usr_uid:
                            raise OwnershipError(
                                reason="PAM scaffold resources and users must be distinct"
                            )
                        owner_uids = _pam_shared_folder_owner_uids(params, api)
                        for uid in (existing_res_uid, existing_usr_uid):
                            _assert_pam_scaffold_shared_folder(
                                params,
                                uid,
                                owner_uids=owner_uids,
                                allow_shared_members=True,
                            )
                        for uid in (existing_res_uid, existing_usr_uid):
                            LOGGER.info(
                                "PAM selected folder_uid=%r type=shared_folder "
                                "owner_proof=server_ownerAccountUid",
                                uid,
                            )
                        self._set_folder_uid(existing_res_uid)
                        self._set_last_resolved_folder_uid(existing_res_uid)
                        self._set_resolved_resources_folder_uid(existing_res_uid)
                        self._set_last_resolved_users_folder_uid(existing_usr_uid)
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=res_folder,
                            users_folder_name=usr_folder,
                        )
                    else:
                        scaffold = self._ensure_reference_project_scaffold(
                            project_name=plan.manifest_name,
                            gateway_app_uid=ref_cfg_info["app_uid"],
                            existing_resources_folder_name=existing_res or None,
                            existing_users_folder_name=existing_usr or None,
                        )
                        self._invalidate_keeper_params()
                        _advance_verified_runtime_context(
                            self,
                            prev_folder_uid=prev_folder_uid,
                            had_prev_folder_uid=had_prev_folder_uid,
                        )
                        self._set_folder_uid(scaffold["resources_uid"])
                        self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                        self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=scaffold["resources_name"],
                            users_folder_name=scaffold["users_name"],
                        )
                else:
                    payload = _payload_for_extend(
                        payload,
                        resources_folder_name=res_folder,
                        users_folder_name=usr_folder,
                    )
                cmd = [
                    "pam",
                    "project",
                    "extend",
                    "--config",
                    _require_pam_config_uid(ref_cfg_info, dry_run=dry_run),
                    "--file",
                ]
            elif (
                _uses_reference_existing(self._get_manifest_source())
                or existing_gateway_for_create is not None
            ):
                try:
                    synthetic_config = self._resolve_reference_configuration(payload)
                except CapabilityError:
                    if not has_pam_configuration_create:
                        raise
                    config_name = self._extend_config_name_for_create(payload)
                    if not dry_run:
                        gateway_row = (
                            existing_gateway_for_create or self._resolve_reference_gateway(payload)
                        )
                        scaffold = self._ensure_reference_project_scaffold(
                            project_name=plan.manifest_name,
                            gateway_app_uid=gateway_row["app_uid"],
                        )
                        self._invalidate_keeper_params()
                        _advance_verified_runtime_context(
                            self,
                            prev_folder_uid=prev_folder_uid,
                            had_prev_folder_uid=had_prev_folder_uid,
                        )
                        self._set_folder_uid(scaffold["resources_uid"])
                        self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                        self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                        self._create_pam_configuration_for_existing_gateway(
                            gateway=gateway_row,
                            shared_folder_uid=scaffold["resources_uid"],
                            config_title=config_name,
                        )
                        self._clear_pam_config_rows_cache()
                        synthetic_config = self._resolve_reference_configuration(payload)
                        created_reference_config = True
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=scaffold["resources_name"],
                            users_folder_name=scaffold["users_name"],
                        )
                        cmd = [
                            "pam",
                            "project",
                            "extend",
                            "--config",
                            _require_pam_config_uid(synthetic_config, dry_run=dry_run),
                            "--file",
                        ]
                    else:
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=f"{plan.manifest_name} - Resources",
                            users_folder_name=f"{plan.manifest_name} - Users",
                        )
                        synthetic_config = None
                        cmd = [
                            "pam",
                            "project",
                            "extend",
                            "--config",
                            config_name,
                            "--file",
                        ]
                if synthetic_config is not None and not created_reference_config:
                    if not dry_run:
                        scaffold = self._ensure_reference_project_scaffold(
                            project_name=plan.manifest_name,
                            gateway_app_uid=synthetic_config["app_uid"],
                        )
                        # Scaffold uses subprocess `keeper` while earlier stage-5
                        # work may have warmed in-process KeeperParams. Idle or
                        # alternate sessions can leave cached params stale for the
                        # graph-heavy `pam project extend` call (session_token_expired).
                        self._invalidate_keeper_params()
                        _advance_verified_runtime_context(
                            self,
                            prev_folder_uid=prev_folder_uid,
                            had_prev_folder_uid=had_prev_folder_uid,
                        )
                        self._set_folder_uid(scaffold["resources_uid"])
                        self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                        self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=scaffold["resources_name"],
                            users_folder_name=scaffold["users_name"],
                        )
                    else:
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=f"{plan.manifest_name} - Resources",
                            users_folder_name=f"{plan.manifest_name} - Users",
                        )
                    cmd = [
                        "pam",
                        "project",
                        "extend",
                        "--config",
                        _require_pam_config_uid(synthetic_config, dry_run=dry_run),
                        "--file",
                    ]
            with km_fs.OperatorOutputRoot(Path(secure_dir)) as out_root:
                temp_path = km_fs.write_text_atomic(
                    out_root,
                    temp_path.name,
                    json.dumps(payload, indent=2, default=_secret_str_unmask_default),
                    mode=0o600,
                    label="pam project payload",
                )
        except Exception:
            try:
                with km_fs.WorkspaceRoot(
                    temp_path.parent, label="pam project payload cleanup"
                ) as cleanup_root:
                    km_fs.unlink_if_exists(
                        cleanup_root, temp_path.name, label="pam project payload"
                    )
            except (FileNotFoundError, OSError, ValueError):
                pass
            km_fs.rmtree_no_follow(secure_dir, ignore_errors=True)
            raise
        fast_batch_markers_embedded = False
        fast_batch_created_uids: dict[str, str] = {}
        pre_existing_uids: frozenset[str] = frozenset()
        try:
            if not dry_run:
                if any(c.kind is ChangeKind.CREATE for c in pam_creates_updates):
                    cmd_folder_uid = (
                        self._get_provider_attr("_folder_uid") if had_prev_folder_uid else None
                    )
                    if had_prev_folder_uid and callable(getattr(self, "_set_folder_uid", None)):
                        self._set_folder_uid(prev_folder_uid)
                    try:
                        pre_apply_records = self._discover()
                    finally:
                        if had_prev_folder_uid and callable(getattr(self, "_set_folder_uid", None)):
                            self._set_folder_uid(cmd_folder_uid)
                    pre_existing_uids = frozenset(
                        rec.keeper_uid for rec in pre_apply_records if rec.keeper_uid
                    )
                # Before extend: it matches by title, so a renamed record must
                # carry its new title already or extend creates a second one.
                self._update_existing_pam_records(plan, pam_creates_updates, synthetic_config)
            extend_folder_args: list[str] = []
            if cmd[:3] == ["pam", "project", "import"]:
                if not dry_run:
                    # Native import creates/reuses the same named tree. Refuse
                    # unsafe existing folders before handing it any mutations.
                    self._pam_scaffold_folders(
                        plan.manifest_name,
                        resources_name=f"{plan.manifest_name} - Resources",
                        users_name=f"{plan.manifest_name} - Users",
                        create=False,
                        allow_missing=True,
                    )
                cmd += ["--file", str(temp_path)]
                cmd += ["--name", plan.manifest_name]
            else:
                cmd.append(str(temp_path))
                from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
                    supports_pam_project_extend_folders,
                )

                if supports_pam_project_extend_folders():
                    res_uid_ref = (
                        str(res_sf.get("uid_ref") or "") if isinstance(res_sf, Mapping) else ""
                    )
                    usr_uid_ref = (
                        str(usr_sf.get("uid_ref") or "") if isinstance(usr_sf, Mapping) else ""
                    )
                    ext_res_folder = (
                        (src.get("resources_folder") if isinstance(src, Mapping) else None)
                        or (
                            (res_sf.get("keeper_uid") or res_sf.get("folder_uid"))
                            if isinstance(res_sf, Mapping)
                            else None
                        )
                        or (res_uid_ref if _VAULT_UID_22_RE.fullmatch(res_uid_ref) else None)
                        or self._get_last_resolved_folder_uid()
                    )
                    ext_usr_folder = (
                        (src.get("users_folder") if isinstance(src, Mapping) else None)
                        or (
                            (usr_sf.get("keeper_uid") or usr_sf.get("folder_uid"))
                            if isinstance(usr_sf, Mapping)
                            else None
                        )
                        or (usr_uid_ref if _VAULT_UID_22_RE.fullmatch(usr_uid_ref) else None)
                        or self._get_last_resolved_users_folder_uid()
                    )
                    # UID overrides strip folder_path; only preview uses
                    # name-based nested paths, never a live mutation.
                    if ext_res_folder and not has_res_subfolder:
                        extend_folder_args += ["--resources-folder", str(ext_res_folder)]
                    if ext_usr_folder and not has_usr_subfolder:
                        extend_folder_args += ["--users-folder", str(ext_usr_folder)]
                    # Explicit shared_folders.{resources,users}.keeper_uid overrides may differ
                    # from the default scaffold folders shared during _ensure_reference_project_scaffold;
                    # share them with the gateway KSM app before `pam project extend` validates ownership.
                    if (
                        not dry_run
                        and synthetic_config is not None
                        and synthetic_config.get("app_uid")
                    ):
                        app_uid = str(synthetic_config["app_uid"])
                        if (
                            ext_res_folder
                            and not has_res_subfolder
                            and str(ext_res_folder)
                            != str(self._get_last_resolved_folder_uid() or "")
                        ):
                            self._share_folder_to_ksm_app(
                                folder_uid=str(ext_res_folder),
                                app_uid=app_uid,
                            )
                        if (
                            ext_usr_folder
                            and not has_usr_subfolder
                            and str(ext_usr_folder)
                            != str(self._get_last_resolved_users_folder_uid() or "")
                        ):
                            self._share_folder_to_ksm_app(
                                folder_uid=str(ext_usr_folder),
                                app_uid=app_uid,
                            )
                    cmd += extend_folder_args
            if dry_run:
                cmd.append("--dry-run")

            # Optional native fast-batch engine (KEEPER_MANIFEST_PAM_FAST_BATCH=1) for
            # bulk pure-CREATE PAM imports when folders & config UID are resolved.
            from keeper_manifest.providers._commander.pam_fast_batch import (  # noqa: PLC0415
                apply_pam_fast_batch,
                is_pam_fast_batch_enabled,
            )

            fast_batch_create_refs = {
                c.uid_ref
                for c in pam_creates_updates
                if c.kind is ChangeKind.CREATE
                and c.resource_type != "pam_configuration"
                and c.uid_ref
            }
            use_fast_batch = (
                not dry_run
                and is_pam_fast_batch_enabled()
                and cmd[:3] == ["pam", "project", "extend"]
                and bool(synthetic_config and synthetic_config.get("config_uid"))
                and bool(self._get_last_resolved_folder_uid())
                and bool(self._get_last_resolved_users_folder_uid())
                and bool(fast_batch_create_refs)
                and all(
                    c.kind is ChangeKind.CREATE or c.resource_type == "pam_configuration"
                    for c in pam_creates_updates
                )
                and _is_default_run_cmd_fn(self._get_provider_attr("_run_cmd"))
            )
            if use_fast_batch:
                params = self._get_keeper_params()
                api = _runtime_pam_core().keeper_api_module()
                api.sync_down(params)
                fb_res_uid = str(self._get_last_resolved_folder_uid())
                fb_usr_uid = str(self._get_last_resolved_users_folder_uid())
                if fb_res_uid == fb_usr_uid:
                    raise OwnershipError(reason="PAM scaffold resources and users must be distinct")
                owner_uids = _pam_shared_folder_owner_uids(params, api)
                for _uid in (fb_res_uid, fb_usr_uid):
                    _assert_pam_scaffold_shared_folder(
                        params,
                        _uid,
                        owner_uids=owner_uids,
                        allow_shared_members=True,
                    )
                existing_user_uids = {
                    c.uid_ref: c.keeper_uid
                    for c in plan.changes
                    if c.resource_type in {"pamUser", "login"} and c.uid_ref and c.keeper_uid
                }
                fb_summary = apply_pam_fast_batch(
                    params,
                    import_source,
                    manifest_name=plan.manifest_name,
                    config_uid=str(synthetic_config["config_uid"]),  # type: ignore[index]
                    resources_folder_uid=fb_res_uid,
                    users_folder_uid=fb_usr_uid,
                    timestamp=self._utc_timestamp(),
                    create_uid_refs=fast_batch_create_refs,
                    existing_user_uids_by_ref=existing_user_uids,
                )
                raw_created_map = fb_summary.get("created_uids_by_ref")
                if isinstance(raw_created_map, Mapping):
                    fast_batch_created_uids = {
                        str(k): str(v) for k, v in raw_created_map.items() if k and v
                    }
                fast_batch_markers_embedded = True
            else:
                raw_pam_data = payload.get("pam_data")
                pam_data_section: Mapping[str, Any] = (
                    raw_pam_data if isinstance(raw_pam_data, Mapping) else {}
                )
                raw_resources = pam_data_section.get("resources")
                extend_resources: list[Any] = (
                    raw_resources if isinstance(raw_resources, list) else []
                )
                raw_users = pam_data_section.get("users")
                extend_users: list[Any] = raw_users if isinstance(raw_users, list) else []
                batch_size = _pam_extend_batch_size()
                if (
                    not dry_run
                    and cmd[:3] == ["pam", "project", "extend"]
                    and batch_size > 0
                    and len(extend_resources) > batch_size
                ):
                    self._run_chunked_pam_project_extend(
                        base_cmd=cmd[: cmd.index("--file") + 1],
                        trailing_args=extend_folder_args,
                        users=extend_users,
                        resources=extend_resources,
                        secure_dir=secure_dir,
                        resource_batch_size=batch_size,
                    )
                else:
                    self._run_cmd(cmd)
            if not dry_run:
                for _tunnel_argv in _db_proxy_post_import_argvs(
                    self._get_manifest_source(), pam_creates_updates, dry_run=False
                ):
                    self._run_cmd(_tunnel_argv)
            if not dry_run and not synthetic_config:
                self._resolve_project_resources_folder(plan.manifest_name)
            if not dry_run:
                # Wire `shared_folders.{resources,users}.permissions[]`
                # through to `share-folder grant`. Schema-defined since
                # the v1 PAM manifest shipped but provider had no caller -
                # the array round-tripped through the Pydantic model and
                # disappeared. Closing the gap here means a single apply
                # of `02-pam-environment.yaml` (or any pam-env manifest
                # with declared per-user grants) reaches a steady state
                # without an out-of-band `keeper share-folder grant` step.
                self._pam_apply_manifest_shared_folder_permissions(
                    resources_uid=self._get_last_resolved_folder_uid(),
                    users_uid=self._get_last_resolved_users_folder_uid(),
                )
                for fp_row in plan.changes:
                    if fp_row.resource_type == "pam_folder_permission" and fp_row.kind in (
                        ChangeKind.CREATE,
                        ChangeKind.UPDATE,
                    ):
                        fp_after = fp_row.after or {}
                        fp_fuid = str(
                            fp_row.keeper_uid
                            or fp_after.get("folder_uid")
                            or self._get_last_resolved_folder_uid()
                            or self._get_last_resolved_users_folder_uid()
                            or ""
                        )
                        outcomes.append(
                            verified_outcome(
                                fp_row,
                                fp_row.kind.value,
                                {
                                    "dry_run": False,
                                    "folder_uid": fp_fuid,
                                    "grantee": str(fp_after.get("grantee") or ""),
                                },
                                keeper_uid=fp_fuid,
                            )
                        )
            verified_cfg_for_apply = synthetic_config
            if created_reference_config:
                synthetic_config = None
            for change in pam_creates_updates:
                _keeper_uid = ""
                if synthetic_config and change.resource_type == "pam_configuration":
                    _keeper_uid = synthetic_config["config_uid"]
                details: dict[str, Any] = {"dry_run": dry_run}
                if dry_run:
                    preview_argvs = _preview_post_import_tuning_argvs(
                        change, self._get_manifest_source()
                    )
                    if preview_argvs:
                        details["post_import_tuning_argvs"] = preview_argvs
                        details["post_import_tuning_dry_run"] = True
                    rotation_argvs = rotation_preview_argvs.get(change.uid_ref or change.title)
                    if rotation_argvs:
                        details["rotation_argvs"] = rotation_argvs
                        details["rotation_dry_run"] = True
                    if change.resource_type == "pamDatabase":
                        _ts = _db_proxy_tunnel_settings_for_uid_ref(
                            self._get_manifest_source(), change.uid_ref or ""
                        )
                        if _ts and _ts.get("db_proxy_enabled"):
                            details["db_proxy_note"] = (
                                "tunnel_settings.db_proxy_enabled=True; "
                                "after apply run: pam tunnel edit "
                                "<tunnel-record-uid> --keeper-db-proxy on"
                            )
                outcomes.append(
                    outcome(
                        change,
                        change.kind.value,
                        details,
                        keeper_uid=_keeper_uid or change.keeper_uid or "",
                    )
                )
        finally:
            if had_prev_folder_uid and callable(getattr(self, "_set_folder_uid", None)):
                self._set_folder_uid(prev_folder_uid)
            try:
                with km_fs.WorkspaceRoot(
                    temp_path.parent, label="pam project payload cleanup"
                ) as cleanup_root:
                    km_fs.unlink_if_exists(
                        cleanup_root, temp_path.name, label="pam project payload"
                    )
            except FileNotFoundError:
                pass
            km_fs.rmtree_no_follow(secure_dir, ignore_errors=True)

        if not dry_run:
            try:
                live_records = self._discover()
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"discover() after pam import/extend failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc
            finally:
                if had_prev_folder_uid and callable(getattr(self, "_set_folder_uid", None)):
                    self._set_folder_uid(prev_folder_uid)
            active_folder_params = self._get_cached_keeper_params() or self._get_provider_attr(
                "_last_in_process_params"
            )
            if (
                verified_cfg_for_apply is not None
                and verified_cfg_for_apply.get("config_uid")
                and all(
                    rec.keeper_uid != verified_cfg_for_apply["config_uid"] for rec in live_records
                )
            ):
                v_cfg_uid = str(verified_cfg_for_apply["config_uid"])
                v_cfg_name = str(verified_cfg_for_apply.get("config_name") or "")
                owners_map = (
                    getattr(active_folder_params, "record_owner_cache", None)
                    if active_folder_params is not None
                    else None
                )
                v_owner_verified = (
                    (getattr(owners_map.get(v_cfg_uid), "owner", None) is True)
                    if isinstance(owners_map, Mapping)
                    else None
                )
                live_records.append(
                    LiveRecord(
                        keeper_uid=v_cfg_uid,
                        title=v_cfg_name,
                        resource_type="pam_configuration",
                        folder_uid=None,
                        payload={
                            "title": v_cfg_name,
                            "config_uid": v_cfg_uid,
                            **(
                                {"_vault_owner_verified": v_owner_verified}
                                if v_owner_verified is not None
                                else {}
                            ),
                        },
                        marker=None,
                        owned=v_owner_verified,
                    )
                )
            live_by_key, live_by_title = _index_live_records_for_title_matching(live_records)

            now = self._utc_timestamp()
            # outcomes is built by iterating creates_updates in the same
            # order above, so lengths must match - strict=True turns any
            # future drift into a loud failure rather than a silent
            # mis-association of markers to changes.
            pam_outcomes_start = len(outcomes) - len(pam_creates_updates)
            pam_outcomes = outcomes[pam_outcomes_start:]
            can_batch_markers = (
                not fast_batch_markers_embedded
                and len(pam_creates_updates) > 1
                and _is_default_write_marker_fn(self._get_provider_attr("_write_marker"))
                and (
                    self._get_cached_keeper_params() is not None
                    or self._get_provider_attr("_last_in_process_params") is not None
                )
            )
            pending_batch_markers: list[tuple[int, Change, LiveRecord, dict[str, Any]]] = []
            subfolders_by_ref = _manifest_subfolder_paths_by_ref(self._get_manifest_source())
            live_by_uid = {rec.keeper_uid: rec for rec in live_records}

            for offset, (change, _apc_outcome) in enumerate(
                zip(pam_creates_updates, pam_outcomes, strict=True)
            ):
                outcome_idx = pam_outcomes_start + offset
                try:
                    if synthetic_config and change.resource_type == "pam_configuration":
                        cfg_uid = synthetic_config["config_uid"]
                        _apc_outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": cfg_uid,
                                "verified": True,
                                "reused_existing": True,
                            }
                        )
                        outcomes[outcome_idx] = replace(_apc_outcome, keeper_uid=cfg_uid)
                        continue
                    created_uid = (
                        fast_batch_created_uids.get(change.uid_ref) if change.uid_ref else None
                    )
                    exact_matches = live_by_key.get((change.resource_type, change.title), [])
                    matches = exact_matches or _live_matches_by_identity(
                        live_by_key=live_by_key,
                        live_by_title=live_by_title,
                        resource_type=change.resource_type,
                        title=change.title,
                    )
                    if created_uid and created_uid in live_by_uid:
                        matches = [live_by_uid[created_uid]]
                    elif change.kind is ChangeKind.UPDATE and change.keeper_uid in live_by_uid:
                        matches = [live_by_uid[change.keeper_uid]]
                    elif len(matches) > 1:
                        is_user_type = change.resource_type in {"pamUser", "login"}
                        root_fuid = (
                            self._get_last_resolved_users_folder_uid()
                            if is_user_type
                            else self._get_last_resolved_folder_uid()
                        )
                        change_sub = (
                            subfolders_by_ref.get(change.uid_ref or "", "")
                            if change.uid_ref
                            else ""
                        )
                        expected_fuid = _resolve_target_folder_uid_from_cache(
                            active_folder_params, root_fuid, change_sub
                        )
                        matches = _disambiguate_post_apply_matches(
                            matches,
                            change=change,
                            expected_folder_uid=expected_fuid,
                            created_uid=created_uid,
                        )
                    if len(matches) > 1:
                        match_label = (
                            f"{change.resource_type} records" if exact_matches else "records"
                        )
                        raise CollisionError(
                            reason=(
                                f"live tenant has {len(matches)} {match_label} titled "
                                f"'{change.title}' after apply"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action=(
                                "rename duplicates or add ownership markers so matching "
                                "is unambiguous"
                            ),
                            context={"live_identifiers": [live.keeper_uid for live in matches]},
                        )
                    if not matches:
                        _apc_outcome.details.update(
                            {
                                "marker_written": False,
                                "reason": "record not found after apply",
                            }
                        )
                        continue

                    live = matches[0]
                    if live.owned is not True:
                        raise OwnershipError(
                            reason=(
                                f"refusing to tune or mark live {change.resource_type} "
                                f"'{live.keeper_uid}': native ownership is unverified "
                                f"(owned={live.owned!r})"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                        )
                    marker_data = live.marker or {}
                    marker_ref = str(marker_data.get("uid_ref") or "").strip()
                    marker_manifest = str(marker_data.get("manifest") or "").strip()
                    if change.uid_ref and marker_ref and marker_ref != change.uid_ref:
                        raise OwnershipError(
                            reason=(
                                f"refusing to tune or mark foreign-marker record "
                                f"'{live.keeper_uid}' (marker uid_ref '{marker_ref}' != "
                                f"'{change.uid_ref}')"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                        )
                    if (
                        plan.manifest_name
                        and marker_manifest
                        and marker_manifest != plan.manifest_name
                    ):
                        raise OwnershipError(
                            reason=(
                                f"refusing to tune or mark foreign-manifest record "
                                f"'{live.keeper_uid}' (marker manifest '{marker_manifest}' != "
                                f"'{plan.manifest_name}')"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                        )
                    if change.kind is ChangeKind.CREATE:
                        if created_uid and live.keeper_uid != created_uid:
                            raise OwnershipError(
                                reason=(
                                    f"refusing to tune or mark live record '{live.keeper_uid}' "
                                    f"for CREATE '{change.uid_ref}': does not match created UID "
                                    f"'{created_uid}'"
                                ),
                                uid_ref=change.uid_ref,
                                resource_type=change.resource_type,
                            )
                        if (
                            not created_uid
                            and live.keeper_uid in pre_existing_uids
                            and not (
                                change.uid_ref
                                and marker_ref == change.uid_ref
                                and (
                                    not plan.manifest_name or marker_manifest == plan.manifest_name
                                )
                            )
                        ):
                            raise OwnershipError(
                                reason=(
                                    f"refusing to tune or mark pre-existing record "
                                    f"'{live.keeper_uid}' for CREATE '{change.uid_ref or change.title}': "
                                    "import/extend appears to have skipped creation"
                                ),
                                uid_ref=change.uid_ref,
                                resource_type=change.resource_type,
                            )
                    post_import_argvs = _resolve_post_import_tuning_argvs(
                        self._get_manifest_source(),
                        plan=plan,
                        live_records=live_records,
                        changes=[change],
                        manifest_name=plan.manifest_name,
                        pre_existing_uids=pre_existing_uids,
                        created_uids_by_ref=fast_batch_created_uids,
                    ).get(change.uid_ref or "", [])
                    get_attr_fn = getattr(self, "_get_provider_attr", None)
                    provider_read_cache = (
                        get_attr_fn("_read_cache") if callable(get_attr_fn) else None
                    )
                    executor = GatewayExecutor(read_cache=provider_read_cache)
                    for argv in post_import_argvs:
                        is_pam_workflow = (
                            len(argv) >= 2 and argv[0] == "pam" and argv[1] == "workflow"
                        )
                        if is_pam_workflow:
                            _ensure_pam_workflow_config_commands_available()
                        desired_approvers = (
                            {
                                argv[i + 1].strip().lower()
                                for i, tok in enumerate(argv[:-1])
                                if tok == "-u" and argv[i + 1].strip()
                            }
                            if is_pam_workflow and len(argv) >= 4 and argv[2] == "create"
                            else set()
                        )

                        _verify_inline_workflow = _make_inline_workflow_verifier(
                            self,
                            argv=argv,
                            desired_approvers=desired_approvers,
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                        )

                        def _run_tuning_cmd(_argv: list[str] = argv) -> str:
                            return self._run_cmd(_argv)

                        executor.run(
                            _run_tuning_cmd,
                            partial_failure_markers=(
                                PARTIAL_FAILURE_MARKERS if is_pam_workflow else ()
                            ),
                            readback=_verify_inline_workflow if desired_approvers else None,
                            invalidate_all=True,
                            label=(
                                "inline PAM workflow_settings failed to configure "
                                f"declared approvers on '{live.keeper_uid}' (C320)"
                                if is_pam_workflow
                                else "post-import tuning command"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action=(
                                "verify approver emails exist in the Keeper enterprise "
                                "and re-run apply"
                            ),
                        )
                    marker = encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=plan.manifest_name,
                        resource_type=change.resource_type,
                        last_applied_at=now,
                    )
                    if fast_batch_markers_embedded:
                        _apc_outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": live.keeper_uid,
                            }
                        )
                    elif can_batch_markers:
                        pending_batch_markers.append((outcome_idx, change, live, marker))
                        _apc_outcome.details["keeper_uid"] = live.keeper_uid
                    else:
                        self._write_marker(live.keeper_uid, marker)
                        _apc_outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": live.keeper_uid,
                            }
                        )
                    if post_import_argvs:
                        _apc_outcome.details["post_import_tuning_argvs"] = post_import_argvs
                        _apc_outcome.details["post_import_tuning_executed"] = True
                    drift = _field_drift(change.after or {}, live.payload)
                    if (
                        change.resource_type == "pamRemoteBrowser"
                        and change.kind is ChangeKind.UPDATE
                        and "url" in drift
                        and (change.after or {}).get("url")
                    ):
                        new_url = str((change.after or {})["url"])
                        self._run_cmd(
                            ["record-update", "--record", live.keeper_uid, f"rbiUrl={new_url}"]
                        )
                        drift = dict(drift)
                        drift.pop("url", None)
                        _apc_outcome.details["rbi_url_updated"] = new_url
                    if drift:
                        _apc_outcome.details["field_drift"] = drift
                    else:
                        _apc_outcome.details["verified"] = True
                    outcomes[outcome_idx] = replace(_apc_outcome, keeper_uid=live.keeper_uid)
                except CapabilityError as exc:
                    _apc_outcome.details["apply_failed"] = True
                    _apc_outcome.details["apply_failure_reason"] = exc.reason
                    if exc.next_action:
                        _apc_outcome.details["apply_failure_next_action"] = exc.next_action
                    raise CapabilityError.from_command(
                        family="pam-environment.v1",
                        exc=exc,
                        reason=(
                            f"apply stopped mid-batch while processing "
                            f"{change.resource_type} uid_ref={change.uid_ref!r}: {exc.reason}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc

            if pending_batch_markers:
                from keeper_manifest.providers._commander_handlers.vault import (  # noqa: PLC0415
                    VaultHandler,
                )

                marker_handler = VaultHandler.for_marker_writes(
                    get_keeper_params=self._get_keeper_params,
                    with_keeper_session_refresh=self._with_keeper_session_refresh,
                    get_manifest_name=self._get_manifest_name,
                )
                try:
                    written_map = marker_handler.write_markers_batch(
                        [(live.keeper_uid, marker) for _, _, live, marker in pending_batch_markers]
                    )
                except CapabilityError as exc:
                    raise CapabilityError.from_command(
                        family="pam-environment.v1",
                        exc=exc,
                        reason=f"batched ownership marker write failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc
                for outcome_idx, _change, live, _marker in pending_batch_markers:
                    outcomes[outcome_idx].details["marker_written"] = bool(
                        written_map.get(live.keeper_uid, False)
                    )

            try:
                rot_sig = inspect.signature(self._apply_rotation_settings)
                accepts_rot_kwargs = (
                    "pre_existing_uids" in rot_sig.parameters
                    and "created_uids_by_ref" in rot_sig.parameters
                )
                if accepts_rot_kwargs:
                    outcomes.extend(
                        self._apply_rotation_settings(
                            plan,
                            live_records,
                            pre_existing_uids=pre_existing_uids,
                            created_uids_by_ref=fast_batch_created_uids,
                        )
                    )
                else:
                    outcomes.extend(self._apply_rotation_settings(plan, live_records))
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"rotation apply failed after resource writes: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            try:
                outcomes.extend(
                    _call_sidecar_apply(
                        self,
                        "_apply_rotation_scripts",
                        "apply_rotation_scripts",
                        live_records,
                        planned_changes=plan.changes,
                    )
                )
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"rotation script attach failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            try:
                outcomes.extend(
                    _call_sidecar_apply(
                        self,
                        "_apply_resource_attachments",
                        "apply_resource_attachments",
                        live_records,
                        planned_changes=plan.changes,
                    )
                )
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"resource attachment upload failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            try:
                outcomes.extend(self._apply_pam_user_saas_plugins(plan, live_records))
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"pamUser saas_plugins apply failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            created_uids_for_links: dict[str, str] = dict(fast_batch_created_uids)
            written_uid_refs_for_links: set[str] = set()
            failed_link_uid_refs: set[str] = set()
            adopted_marker_uid_refs: set[str] = set()
            post_write_revisions_for_links: dict[str, int] = {}
            link_candidate_refs = {
                ch.uid_ref
                for ch in plan.changes
                if ch.uid_ref
                and ch.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
                and ch.resource_type in PAM_PROFILE_RECORD_TYPES
                and (
                    "pam_profile_uid_ref" in (ch.after or {})
                    or "pam_profile_uid_ref" in (ch.before or {})
                )
                and (ch.after or {}).get("pam_profile_uid_ref")
                != (ch.before or {}).get("pam_profile_uid_ref")
            }
            if link_candidate_refs:
                post_write_params = self._get_keeper_params()
                pam_link_outcomes = outcomes[
                    pam_outcomes_start : pam_outcomes_start + len(pam_creates_updates)
                ]
                for ch, out in zip(pam_creates_updates, pam_link_outcomes, strict=True):
                    if not ch.uid_ref or ch.uid_ref not in link_candidate_refs:
                        continue
                    out_failed = bool(
                        out.details.get("apply_failed")
                        or out.details.get("error")
                        or str(out.action or "").lower() in {"conflict", "error", "failed"}
                    )
                    if out_failed:
                        failed_link_uid_refs.add(ch.uid_ref)
                        continue
                    out_uid = str(out.keeper_uid or "").strip()
                    if ch.kind is ChangeKind.CREATE and out_uid:
                        if out.uid_ref != ch.uid_ref:
                            raise OwnershipError(
                                reason=(
                                    f"CREATE outcome uid_ref {out.uid_ref!r} does not match "
                                    f"change uid_ref {ch.uid_ref!r} for PAM profile link"
                                ),
                                uid_ref=ch.uid_ref,
                                resource_type=ch.resource_type,
                            )
                        prior_uid = created_uids_for_links.get(ch.uid_ref)
                        if prior_uid and prior_uid != out_uid:
                            raise OwnershipError(
                                reason=(
                                    f"conflicting created UIDs for {ch.uid_ref!r}: "
                                    f"{prior_uid!r} vs {out_uid!r}"
                                ),
                                uid_ref=ch.uid_ref,
                                resource_type=ch.resource_type,
                            )
                        created_uids_for_links[ch.uid_ref] = out_uid
                    if ch.kind is ChangeKind.UPDATE and out.details.get("marker_written"):
                        adopted_marker_uid_refs.add(ch.uid_ref)
                    if (
                        ch.kind is ChangeKind.CREATE
                        or out.details.get("marker_written")
                        or out.details.get("rbi_url_updated")
                        or out.details.get("post_import_tuning_executed")
                        or any(
                            (ch.before or {}).get(k) != (ch.after or {}).get(k)
                            for k in (set(ch.before or {}) | set(ch.after or {}))
                            if k != "pam_profile_uid_ref"
                        )
                    ):
                        written_uid_refs_for_links.add(ch.uid_ref)
                        if out_uid and (
                            out.details.get("marker_written")
                            or out.details.get("rbi_url_updated")
                            or out.details.get("post_import_tuning_executed")
                        ):
                            _exists, _rt, cache_rev, _has_ps = _inspect_live_pam_record(
                                post_write_params, out_uid
                            )
                            if cache_rev is not None:
                                post_write_revisions_for_links[ch.uid_ref] = cache_rev

            if adopted_marker_uid_refs:
                adopted_by_uid = {
                    str(out.keeper_uid or "").strip(): ch.uid_ref
                    for ch, out in zip(
                        pam_creates_updates,
                        outcomes[
                            pam_outcomes_start : pam_outcomes_start + len(pam_creates_updates)
                        ],
                        strict=True,
                    )
                    if ch.uid_ref and ch.uid_ref in adopted_marker_uid_refs and out.keeper_uid
                }
                live_records = [
                    replace(
                        rec,
                        marker={
                            "uid_ref": adopted_by_uid[rec.keeper_uid],
                            "manifest": plan.manifest_name,
                        },
                    )
                    if not rec.marker and rec.keeper_uid in adopted_by_uid
                    else rec
                    for rec in live_records
                ]

            try:
                outcomes.extend(
                    self._apply_pam_profile_links(
                        plan,
                        live_records,
                        created_uids_by_ref=created_uids_for_links,
                        post_write_revisions_by_ref=post_write_revisions_for_links,
                        written_uid_refs=written_uid_refs_for_links,
                        failed_uid_refs=failed_link_uid_refs,
                    )
                )
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"pam profile link/unlink apply failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

    def _apply_pam_profile_links(
        self,
        plan: Plan,
        live_records: Sequence[LiveRecord],
        *,
        created_uids_by_ref: Mapping[str, str] | None = None,
        post_write_revisions_by_ref: Mapping[str, int] | None = None,
        written_uid_refs: Collection[str] | None = None,
        failed_uid_refs: Collection[str] | None = None,
    ) -> list[ApplyOutcome]:
        """Apply declarative ``pam_profile_uid_ref`` links/unlinks after resource writes."""
        link_changes = [
            ch
            for ch in plan.changes
            if ch.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
            and ch.resource_type in PAM_PROFILE_RECORD_TYPES
            and (
                "pam_profile_uid_ref" in (ch.after or {})
                or "pam_profile_uid_ref" in (ch.before or {})
            )
            and (ch.after or {}).get("pam_profile_uid_ref")
            != (ch.before or {}).get("pam_profile_uid_ref")
        ]
        if not link_changes:
            return []

        params = self._get_keeper_params()
        from keeper_manifest.providers._commander_facade import tunnel_dag_class  # noqa: PLC0415

        pam_core_mod = _runtime_pam_core()
        tdag_cls = tunnel_dag_class()
        by_ref = {
            str(r.marker.get("uid_ref")): r
            for r in live_records
            if isinstance(r.marker, Mapping) and r.marker.get("uid_ref")
        }
        by_uid = {r.keeper_uid: r for r in live_records if r.keeper_uid}
        created_map = dict(created_uids_by_ref or {})
        rev_map = dict(post_write_revisions_by_ref or {})

        # Reject duplicate created UIDs claimed by more than one uid_ref in the same apply.
        seen_created_uids: dict[str, str] = {}
        for ref, uid in created_map.items():
            clean_uid = str(uid or "").strip()
            if not clean_uid:
                continue
            prior_ref = seen_created_uids.get(clean_uid)
            if prior_ref is not None and prior_ref != ref:
                raise CapabilityError(
                    reason=(
                        f"created UID {clean_uid!r} is mapped to multiple uid_refs: "
                        f"{prior_ref!r} and {ref!r}"
                    ),
                    uid_ref=ref,
                    next_action="ensure CREATE outcome mapping assigns a unique UID per uid_ref",
                )
            seen_created_uids[clean_uid] = ref

        def _build_fresh_tdag(target_cfg_uid: str, target_params: Any) -> Any:
            enc_tok, enc_key, tx_key = pam_core_mod.tunnel_get_keeper_tokens()(target_params)
            return tdag_cls(
                target_params, enc_tok, enc_key, target_cfg_uid, transmission_key=tx_key
            )

        results: list[ApplyOutcome] = []
        failed_refs = {str(r).strip() for r in (failed_uid_refs or ()) if str(r).strip()}
        for ch in link_changes:
            uid_ref = str(ch.uid_ref or "").strip()
            if uid_ref and uid_ref in failed_refs:
                continue
            before_map = ch.before or {}
            after_map = ch.after or {}
            live = by_ref.get(uid_ref) if uid_ref else None

            if ch.kind is ChangeKind.CREATE:
                if not uid_ref:
                    raise CapabilityError(
                        reason="pam profile link for CREATE requires a non-empty uid_ref",
                        resource_type=ch.resource_type,
                        next_action="assign a unique uid_ref to the CREATE resource before applying",
                    )
                mapped_uid = str(created_map.get(uid_ref) or "").strip()
                if not mapped_uid:
                    raise CapabilityError(
                        reason=(
                            f"pam profile link for CREATE {uid_ref!r} missing verified "
                            "created keeper_uid from the same apply"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                        next_action="ensure CREATE completed and passed its created UID mapping",
                    )
                rec_uid = _require_canonical_pam_profile_uid(
                    mapped_uid, field_name="record_uid", uid_ref=uid_ref
                )
                if ch.keeper_uid and str(ch.keeper_uid).strip() != rec_uid:
                    raise OwnershipError(
                        reason=(
                            f"CREATE {uid_ref!r} keeper_uid {ch.keeper_uid!r} conflicts with "
                            f"verified created UID {rec_uid!r}"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )
                if live is not None and live.keeper_uid != rec_uid:
                    raise OwnershipError(
                        reason=(
                            f"CREATE {uid_ref!r} verified created UID {rec_uid!r} conflicts with "
                            f"live record {live.keeper_uid!r} carrying the same uid_ref marker"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )
                if live is None:
                    live = by_uid.get(rec_uid)
                if live is not None and isinstance(live.marker, Mapping):
                    marker_ref = str(live.marker.get("uid_ref") or "").strip()
                    marker_manifest = str(live.marker.get("manifest") or "").strip()
                    if marker_ref and marker_ref != uid_ref:
                        raise OwnershipError(
                            reason=(
                                f"created UID {rec_uid!r} carries foreign marker uid_ref "
                                f"{marker_ref!r} (expected {uid_ref!r})"
                            ),
                            uid_ref=uid_ref,
                            resource_type=ch.resource_type,
                        )
                    if (
                        plan.manifest_name
                        and marker_manifest
                        and marker_manifest != plan.manifest_name
                    ):
                        raise OwnershipError(
                            reason=(
                                f"created UID {rec_uid!r} carries foreign manifest marker "
                                f"{marker_manifest!r} (expected {plan.manifest_name!r})"
                            ),
                            uid_ref=uid_ref,
                            resource_type=ch.resource_type,
                        )
            else:
                if not uid_ref:
                    raise CapabilityError(
                        reason="pam profile link for UPDATE requires a non-empty uid_ref",
                        resource_type=ch.resource_type,
                        next_action="assign a unique uid_ref to the UPDATE resource before applying",
                    )
                raw_rec_uid = str(ch.keeper_uid or (live.keeper_uid if live else "") or "").strip()
                rec_uid = _require_canonical_pam_profile_uid(
                    raw_rec_uid, field_name="record_uid", uid_ref=uid_ref
                )
                if ch.keeper_uid and live is not None and live.keeper_uid != rec_uid:
                    raise OwnershipError(
                        reason=(
                            f"UPDATE {uid_ref!r} keeper_uid {rec_uid!r} conflicts with "
                            f"live record {live.keeper_uid!r} carrying the same uid_ref marker"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )
                if live is None:
                    live = by_uid.get(rec_uid)
                if live is None:
                    raise OwnershipError(
                        reason=(
                            f"refusing pam profile link for UPDATE {uid_ref!r} on {rec_uid!r}: "
                            "target record is not present in verified live_records"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )
                if live.owned is not True:
                    raise OwnershipError(
                        reason=(
                            f"refusing pam profile link for UPDATE {uid_ref!r} on {rec_uid!r}: "
                            f"native ownership is unverified (owned={live.owned!r})"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )
                marker_data = live.marker if isinstance(live.marker, Mapping) else {}
                marker_ref = str(marker_data.get("uid_ref") or "").strip()
                marker_manifest = str(marker_data.get("manifest") or "").strip()
                if marker_ref != uid_ref:
                    raise OwnershipError(
                        reason=(
                            f"target UID {rec_uid!r} carries marker uid_ref "
                            f"{marker_ref!r} (expected {uid_ref!r})"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )
                if plan.manifest_name and marker_manifest != plan.manifest_name:
                    raise OwnershipError(
                        reason=(
                            f"target UID {rec_uid!r} carries marker manifest "
                            f"{marker_manifest!r} (expected {plan.manifest_name!r})"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                    )

            target_prof = after_map.get("pam_profile_uid_ref")
            raw_cfg_uid = str(
                after_map.get("pam_configuration_uid_ref")
                or before_map.get("pam_configuration_uid_ref")
                or ""
            ).strip()
            if not raw_cfg_uid:
                raise CapabilityError(
                    reason=f"pam_profile_uid_ref on {uid_ref!r} requires a PAM configuration UID",
                    uid_ref=uid_ref,
                    resource_type=ch.resource_type,
                    next_action="set pam_configuration_uid_ref before linking/unlinking a PAM profile",
                )
            cfg_uid = _require_canonical_pam_profile_uid(
                raw_cfg_uid,
                field_name="pam_configuration_uid_ref",
                uid_ref=uid_ref,
            )

            has_non_link_diff = any(
                before_map.get(k) != after_map.get(k)
                for k in (set(before_map) | set(after_map))
                if k != "pam_profile_uid_ref"
            )
            record_was_written = (
                ch.kind is ChangeKind.CREATE
                or (
                    uid_ref in written_uid_refs
                    if written_uid_refs is not None
                    else has_non_link_diff
                )
                or (uid_ref in rev_map)
            )
            if record_was_written:
                # An earlier write ran in this apply: use the verified post-write
                # revision (never the stale pre-write planned revision).
                expected_rev = _coerce_revision_int(rev_map.get(uid_ref))
                if expected_rev is None and post_write_revisions_by_ref is None:
                    if live is not None:
                        expected_rev = _coerce_revision_int(live.revision)
                    if (
                        expected_rev is None
                        and live is not None
                        and isinstance(live.payload, Mapping)
                    ):
                        expected_rev = _coerce_revision_int(live.payload.get("revision"))
                if expected_rev is None:
                    raise CapabilityError(
                        reason=(
                            f"pam profile link for {uid_ref!r} refused after record write: "
                            "no verified post-write revision was captured"
                        ),
                        uid_ref=uid_ref,
                        resource_type=ch.resource_type,
                        next_action="sync vault cache and re-run plan/apply",
                    )
            else:
                # UPDATE-only link: prefer planned revision from Change.revision /
                # before['revision'] so concurrent edits fail closed.
                expected_rev = _coerce_revision_int(ch.revision)
                if expected_rev is None:
                    expected_rev = _coerce_revision_int(before_map.get("revision"))
                if expected_rev is None and live is not None:
                    expected_rev = _coerce_revision_int(live.revision)
                if expected_rev is None and live is not None and isinstance(live.payload, Mapping):
                    expected_rev = _coerce_revision_int(live.payload.get("revision"))

            # Re-sync right before pre-mutation inspection so concurrent edits are seen.
            params = self._get_keeper_params()
            _sync_pam_profile_vault(params)
            pre_tdag = _build_fresh_tdag(cfg_uid, params)

            readback_params_holder: dict[str, Any] = {}

            def _post_readback_params(
                _holder: dict[str, Any] = readback_params_holder,
            ) -> Any:
                rb_params = self._get_keeper_params()
                _sync_pam_profile_vault(rb_params)
                _holder["params"] = rb_params
                return rb_params

            def _post_readback_tdag(
                _cfg_uid: str = cfg_uid,
                _holder: dict[str, Any] = readback_params_holder,
                _refresh: Any = _post_readback_params,
            ) -> Any:
                rb_params = _holder.get("params") or _refresh()
                return _build_fresh_tdag(_cfg_uid, rb_params)

            results.append(
                apply_pam_profile_link(
                    params,
                    record_uid=rec_uid,
                    profile_uid=str(target_prof) if target_prof not in (None, "") else None,
                    expected_revision=expected_rev,
                    tdag=pre_tdag,
                    uid_ref=uid_ref,
                    resource_type=ch.resource_type,
                    post_readback_params_fn=_post_readback_params,
                    post_readback_tdag_fn=_post_readback_tdag,
                )
            )
        return results
