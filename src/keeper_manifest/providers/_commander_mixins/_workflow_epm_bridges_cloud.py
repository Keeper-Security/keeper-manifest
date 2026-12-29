"""Direct Commander SDK bridges for cloud, CSPM, SPIFFE, NHI, AI agent, and MCP policies."""

from __future__ import annotations

import base64
import importlib
import io
import json
import logging
import re
from collections.abc import Callable, Mapping
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome as _outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_facade import import_commander_module
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _clean_ref,
    _discover_from_record_cache,
    _payload,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers._gateway import (
    IntentAuthorityIssuer,
    KsmClientMutateIntent,
    KsmClientReadbackSnapshot,
    KsmShareMutateIntent,
    KsmShareReadbackSnapshot,
    UncertainWriteEffectError,
    execute_sealed_operation,
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway._contracts_ksm import _extract_ksm_clients_strict
from keeper_manifest.providers._write_leases import acquire_write_lease
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

_UPGRADE_MSG = "upgrade keepercommander to 18.1.9+ and verify Commander session permissions"
_CANONICAL_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _require_canonical_ksm_uid(uid: str, *, label: str, family: str) -> str:
    """Require an exact 22-character canonical Keeper base64url UID (never a name)."""
    if not isinstance(uid, str) or not _CANONICAL_UID_RE.fullmatch(uid):
        raise CapabilityError(
            reason=(
                f"{family}: {label} must be a canonical 22-character Keeper UID; "
                "names and non-canonical selectors are not accepted"
            ),
            next_action="pin the exact 22-character native UID in the manifest before live apply",
        )
    try:
        canonical = (
            base64.urlsafe_b64encode(base64.urlsafe_b64decode(uid + "==")).decode().rstrip("=")
        )
    except Exception:  # noqa: BLE001
        canonical = ""
    if canonical != uid:
        raise CapabilityError(
            reason=f"{family}: {label} is not a canonical 22-character Keeper UID",
            next_action="pin the exact 22-character native UID in the manifest before live apply",
        )
    return uid


def _assert_owned_ksm_app_for_bridge(
    params: Any,
    ksm_cmd: Any,
    app_uid: str,
    *,
    family: str,
) -> Mapping[str, Any]:
    """Require fresh native v5 KSM application ownership on the active session."""
    _require_canonical_ksm_uid(app_uid, label="KSM application UID", family=family)
    owners = getattr(params, "record_owner_cache", None)
    owner = owners.get(app_uid) if isinstance(owners, Mapping) else None
    records = getattr(params, "record_cache", None)
    record = records.get(app_uid) if isinstance(records, Mapping) else None
    if (
        getattr(owner, "owner", None) is not True
        or not isinstance(record, Mapping)
        or record.get("version") != 5
        or record.get("record_uid") != app_uid
        or (
            callable(getattr(ksm_cmd, "get_app_record", None))
            and ksm_cmd.get_app_record(params, app_uid) is not record
        )
    ):
        raise CapabilityError(
            reason=(
                f"{family}: KSM native application ownership or exact UID identity is unverified"
            ),
            next_action=(
                "use a canonical KSM v5 application UID owned by the signed-in account; "
                "names and foreign/shared apps are refused"
            ),
        )
    return record


def _sync_ksm_bridge_session(api: Any, params: Any) -> None:
    if api is None or not callable(getattr(api, "sync_down", None)):
        return
    if getattr(api, "__file__", None) is not None and not hasattr(params, "session_token"):
        return
    api.sync_down(params)


def _run_owned_ksm_bridge_mutation(
    provider: Any,
    *,
    app_uid: str,
    family: str,
    operation: Callable[[Any, Any, Any], Any],
) -> Any:
    """Sync, prove native KSM app ownership on the active session, and forbid replay."""
    _require_canonical_ksm_uid(app_uid, label="KSM application UID", family=family)
    started = False

    def _run_once() -> Any:
        nonlocal started
        if started:
            raise CapabilityError(
                reason=f"{family}: KSM mutation result is uncertain; automatic replay refused",
                next_action="inspect native KSM state and re-plan before retrying",
            )
        params = provider._get_keeper_params()
        api: Any = None
        try:
            api = import_commander_module("keepercommander.api")
        except ImportError:
            api = None
        _sync_ksm_bridge_session(api, params)
        ksm_mod: Any = import_commander_module("keepercommander.commands.ksm")
        ksm_cmd: Any = ksm_mod.KSMCommand
        _assert_owned_ksm_app_for_bridge(params, ksm_cmd, app_uid, family=family)
        started = True
        return operation(ksm_cmd, params, api)

    root = logging.getLogger()
    previous_handlers = root.handlers[:]
    with io.StringIO() as sink:
        capture = logging.StreamHandler(sink)
        root.handlers = [capture]
        try:
            with redirect_stdout(sink), redirect_stderr(sink):
                try:
                    return provider._with_keeper_session_refresh(_run_once)
                except CapabilityError:
                    raise
                except (Exception, SystemExit) as exc:
                    raise CapabilityError(
                        reason=(
                            f"{family}: KSM bridge mutation failed ({type(exc).__name__}); "
                            "SDK diagnostics suppressed"
                        ),
                        next_action="inspect native application ownership and state before retrying",
                    ) from None
        finally:
            root.handlers = previous_handlers
            capture.close()


def _readback_ksm_app_info(api: Any, ksm_cmd: Any, params: Any, app_uid: str) -> Any:
    _sync_ksm_bridge_session(api, params)
    if callable(getattr(ksm_cmd, "get_app_info", None)):
        return ksm_cmd.get_app_info(params, app_uid)
    return None


def _ksm_bridge_observed_revision(params: Any, app_uid: str) -> str:
    records = getattr(params, "record_cache", None)
    record = records.get(app_uid) if isinstance(records, Mapping) else None
    rev = record.get("revision") if isinstance(record, Mapping) else None
    if rev is not None and not isinstance(rev, bool) and str(rev).strip():
        return str(rev).strip()
    return "verified-native-ksm-app-owner"


def _add_verified_ksm_client_for_bridge(
    ksm_cmd: Any,
    params: Any,
    api: Any,
    *,
    app_uid: str,
    client_name: str,
    unlock_ip: bool,
    first_access_expire_on: int,
    access_expire_in_min: int | None,
    family: str,
) -> None:
    get_info = getattr(ksm_cmd, "get_app_info", None)
    if not callable(get_info):
        raise CapabilityError(
            reason=f"{family}: KSM client create requires native KSMCommand.get_app_info readback",
            next_action="upgrade keepercommander and retry",
        )
    before_raw = get_info(params, app_uid)
    before_map = _extract_ksm_clients_strict(before_raw, app_uid, label=family)
    if not isinstance(before_map, Mapping):
        raise UncertainWriteEffectError(
            reason=f"{family}: get_app_info returned missing or empty state before client create",
            resource_type="ksm_client",
            next_action="verify KSM client registration via get_app_info before retrying",
        )
    scope = startup_scope_from_params(params)
    observed_rev = _ksm_bridge_observed_revision(params, app_uid)
    intent = KsmClientMutateIntent(
        action="add",
        target_uid=app_uid,
        count=1,
        before_client_ids=tuple(before_map.keys()),
        client_name=client_name,
        unlock_ip=bool(unlock_ip),
        first_access_expire_on=int(first_access_expire_on),
        access_expire_in_min=access_expire_in_min,
        use_keyword_app_arg=True,
        silent=True,
        require_tokens=False,
        family=family,
    )
    _verified, write_lease = acquire_write_lease(
        [{"uid": app_uid, "title": app_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="update",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type="ksm_client",
        observed_revision=observed_rev,
        owner_proof=True,
        target_id=app_uid,
        entity_label="KSM application client",
    )
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=json.dumps(
            {
                "action": "add",
                "target_uid": intent.target_uid,
                "count": intent.count,
                "family": intent.family,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8"),
        params=params,
        scope=scope,
        lease=write_lease,
        observed_revision=observed_rev,
    )

    def _readback(
        target_uid: str, _wo: Any, *, bypass_cache: bool = True
    ) -> KsmClientReadbackSnapshot:
        _ = bypass_cache
        app_info = _readback_ksm_app_info(api, ksm_cmd, params, target_uid)
        return KsmClientReadbackSnapshot(params=params, ksm_command=ksm_cmd, app_info=app_info)

    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=write_lease,
        command_cls=ksm_cmd,
        observed_revision=observed_rev,
        readback=_readback,
        resource_type="ksm_client",
    )


def _share_verified_ksm_secrets_for_bridge(
    ksm_cmd: Any,
    params: Any,
    api: Any,
    *,
    app_uid: str,
    secret_uids: list[str],
    is_editable: bool,
    family: str,
) -> None:
    for secret_uid in secret_uids:
        _require_canonical_ksm_uid(secret_uid, label="secret UID", family=family)
    use_add_app_share = not (
        callable(getattr(ksm_cmd, "share_secret", None))
        and callable(getattr(ksm_cmd, "get_app_record", None))
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=app_uid,
        secret_uids=tuple(secret_uids),
        editable=bool(is_editable),
        family=family,
        use_add_app_share=use_add_app_share,
    )
    scope = startup_scope_from_params(params)
    observed_rev = _ksm_bridge_observed_revision(params, app_uid)
    _verified, write_lease = acquire_write_lease(
        [{"uid": app_uid, "title": app_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="update",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type="ksm_share",
        observed_revision=observed_rev,
        owner_proof=True,
        target_id=app_uid,
        entity_label="KSM application share",
    )
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=json.dumps(
            {
                "action": "add",
                "target_uid": intent.target_uid,
                "secret_uids": list(intent.secret_uids),
                "editable": intent.editable,
                "family": intent.family,
                "use_add_app_share": intent.use_add_app_share,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8"),
        params=params,
        scope=scope,
        lease=write_lease,
        observed_revision=observed_rev,
    )

    def _readback(
        target_uid: str, _wo: Any, *, bypass_cache: bool = True
    ) -> KsmShareReadbackSnapshot:
        _ = bypass_cache
        app_info = _readback_ksm_app_info(api, ksm_cmd, params, target_uid)
        return KsmShareReadbackSnapshot(params=params, ksm_command=ksm_cmd, app_info=app_info)

    cmd_target: Any = ksm_cmd
    if not use_add_app_share:
        cmd_target = type(
            "_KsmBridgeShareCmdWithSync",
            (),
            {
                "get_app_record": staticmethod(ksm_cmd.get_app_record),
                "resolve_secret_uids": staticmethod(ksm_cmd.resolve_secret_uids)
                if callable(getattr(ksm_cmd, "resolve_secret_uids", None))
                else None,
                "share_secret": staticmethod(ksm_cmd.share_secret),
                "update_secrets_user_permissions": staticmethod(
                    ksm_cmd.update_secrets_user_permissions
                )
                if callable(getattr(ksm_cmd, "update_secrets_user_permissions", None))
                else None,
                "sync_down": staticmethod(lambda p: _sync_ksm_bridge_session(api, p)),
            },
        )

    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=write_lease,
        command_cls=cmd_target,
        observed_revision=observed_rev,
        readback=_readback,
        resource_type="ksm_share",
    )


def discover_pipeline_env(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read pipeline ephemeral environments."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "environments",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "uid_ref"),
    )


def apply_pipeline_env_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``pipeline-ephemeral-environment.v1`` via KSM client token + PAM workflow."""
    if any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in plan.changes):
        raise CapabilityError(
            reason="bridge UPDATE/DELETE lifecycle has no verified native identity/readback contract",
            next_action="use keeper-ksm.v1 for managed clients and shares; mock mode supports offline rehearsal",
        )
    ordered_changes = _plan_changes(plan)
    if not dry_run:
        for change in ordered_changes:
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                payload = _payload(change)
                cand_uid = _clean_ref(
                    payload.get("ksm_app_uid")
                    or payload.get("ksm_app_uid_ref")
                    or payload.get("app_uid")
                )
                if not cand_uid:
                    raise CapabilityError(
                        reason=(
                            "pipeline-ephemeral-environment.v1 live apply requires an explicit "
                            "canonical ksm_app_uid"
                        ),
                        next_action="use keeper-ksm.v1 for managed clients or --provider mock",
                    )
                _require_canonical_ksm_uid(
                    cand_uid,
                    label="ksm_app_uid",
                    family="pipeline-ephemeral-environment.v1",
                )

    outcomes: list[ApplyOutcome] = []
    for change in ordered_changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        app_uid = _clean_ref(
            payload.get("ksm_app_uid") or payload.get("ksm_app_uid_ref") or payload.get("app_uid")
        )
        ttl_minutes = int(payload.get("ttl_minutes") or 60)
        unlock_ip = bool(payload.get("unlock_ip", False))
        client_name = str(payload.get("name") or change.title or change.uid_ref or "pipeline-env")
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "pipeline-ephemeral-environment.v1",
                        "would": change.kind.value,
                        "ksm_app_uid": app_uid,
                        "ttl_minutes": ttl_minutes,
                    },
                    keeper_uid=app_uid,
                )
            )
            continue
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):

            def _add_pipeline_client(
                ksm_cmd: Any,
                params: Any,
                api: Any,
                app_uid: str = app_uid,
                client_name: str = client_name,
                ttl_minutes: int = ttl_minutes,
                unlock_ip: bool = unlock_ip,
            ) -> None:
                _add_verified_ksm_client_for_bridge(
                    ksm_cmd,
                    params,
                    api,
                    app_uid=app_uid,
                    client_name=client_name,
                    unlock_ip=unlock_ip,
                    first_access_expire_on=ttl_minutes,
                    access_expire_in_min=ttl_minutes,
                    family="pipeline-ephemeral-environment.v1",
                )

            _run_owned_ksm_bridge_mutation(
                provider,
                app_uid=app_uid,
                family="pipeline-ephemeral-environment.v1",
                operation=_add_pipeline_client,
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "pipeline-ephemeral-environment.v1",
                    "ksm_app_uid": app_uid,
                    "ttl_minutes": ttl_minutes,
                },
                keeper_uid=app_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 7. mcp-secrets-binding.v1 -> KSMCommand.add_app_share
# ---------------------------------------------------------------------------


def discover_mcp_binding(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read MCP secrets bindings via KSM state."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "servers",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "uid_ref"),
    )


def _extract_mcp_binding_targets(payload: Mapping[str, Any]) -> tuple[str, list[str]]:
    app_uid = _clean_ref(
        payload.get("ksm_app_uid") or payload.get("ksm_app_uid_ref") or payload.get("app_uid")
    )
    secret_refs = [
        _clean_ref(r)
        for r in (
            payload.get("secret_uid_refs")
            or payload.get("record_uid_refs")
            or ([payload["record_uid"]] if payload.get("record_uid") else [])
        )
        if _clean_ref(r)
    ]
    return app_uid, secret_refs


def apply_mcp_binding_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``mcp-secrets-binding.v1`` via ``KSMCommand.add_app_share`` / ``remove_share``."""
    ordered_changes = _plan_changes(plan)
    if (
        not dry_run
        and any(change.kind is ChangeKind.DELETE for change in ordered_changes)
        and getattr(plan, "allow_delete", False) is not True
    ):
        raise CapabilityError(
            reason="mcp-secrets-binding.v1 DELETE requires explicit allow_delete=True",
            next_action="re-plan with allow_delete=True before removing KSM shares",
        )
    if not dry_run:
        for change in ordered_changes:
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                continue
            app_uid, secret_refs = _extract_mcp_binding_targets(_payload(change))
            if not app_uid or not secret_refs:
                raise CapabilityError(
                    reason=(
                        "mcp-secrets-binding.v1 live apply is unsupported without explicit "
                        "canonical ksm_app_uid and secret_uid_refs; typed MCP server bindings "
                        "are declaration/plan/mock only"
                    ),
                    uid_ref=change.uid_ref,
                    next_action=(
                        "use keeper-ksm.v1 for live KSM application shares or "
                        "--provider mock for offline MCP binding rehearsal"
                    ),
                )
            _require_canonical_ksm_uid(
                app_uid,
                label="ksm_app_uid",
                family="mcp-secrets-binding.v1",
            )
            for secret_ref in secret_refs:
                _require_canonical_ksm_uid(
                    secret_ref,
                    label="secret_uid_ref",
                    family="mcp-secrets-binding.v1",
                )

    outcomes: list[ApplyOutcome] = []
    for change in ordered_changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        app_uid, secret_refs = _extract_mcp_binding_targets(payload)
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "mcp-secrets-binding.v1",
                        "would": change.kind.value,
                        "ksm_app_uid": app_uid,
                        "secret_uids": secret_refs,
                    },
                    keeper_uid=app_uid,
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:

            def _remove_mcp_shares(
                ksm_cmd: Any,
                params: Any,
                api: Any,
                app_uid: str = app_uid,
                secret_refs: list[str] = secret_refs,
            ) -> None:
                intent = KsmShareMutateIntent(
                    action="remove",
                    target_uid=app_uid,
                    secret_uids=tuple(secret_refs),
                    editable=None,
                    family="mcp-secrets-binding.v1",
                )
                scope = startup_scope_from_params(params)
                observed_rev = _ksm_bridge_observed_revision(params, app_uid)
                _verified, write_lease = acquire_write_lease(
                    [{"uid": app_uid, "title": app_uid}],
                    id_key=lambda item: str(item["uid"]),
                    name_key=lambda item: str(item["title"]),
                    action="delete",
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type="ksm_share",
                    observed_revision=observed_rev,
                    owner_proof=True,
                    target_id=app_uid,
                    entity_label="KSM application share",
                )
                authority = IntentAuthorityIssuer.issue_direct_cli(
                    intent,
                    canonical_bytes=json.dumps(
                        {
                            "action": "remove",
                            "target_uid": intent.target_uid,
                            "secret_uids": list(intent.secret_uids),
                            "family": intent.family,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8"),
                    params=params,
                    scope=scope,
                    lease=write_lease,
                    observed_revision=observed_rev,
                )

                def _readback(
                    target_uid: str, _wo: Any, *, bypass_cache: bool = True
                ) -> KsmShareReadbackSnapshot:
                    _ = bypass_cache
                    app_info = _readback_ksm_app_info(api, ksm_cmd, params, target_uid)
                    return KsmShareReadbackSnapshot(
                        params=params, ksm_command=ksm_cmd, app_info=app_info
                    )

                execute_sealed_operation(
                    authority,
                    scope=scope,
                    params=params,
                    lease=write_lease,
                    command_cls=ksm_cmd,
                    observed_revision=observed_rev,
                    readback=_readback,
                    resource_type="ksm_share",
                )

            _run_owned_ksm_bridge_mutation(
                provider,
                app_uid=app_uid,
                family="mcp-secrets-binding.v1",
                operation=_remove_mcp_shares,
            )
        else:
            is_editable = str(payload.get("access_mode") or "read").lower() in {
                "write",
                "read_write",
                "edit",
            }

            def _share_mcp_secrets(
                ksm_cmd: Any,
                params: Any,
                api: Any,
                app_uid: str = app_uid,
                secret_refs: list[str] = secret_refs,
                is_editable: bool = is_editable,
            ) -> None:
                _share_verified_ksm_secrets_for_bridge(
                    ksm_cmd,
                    params,
                    api,
                    app_uid=app_uid,
                    secret_uids=secret_refs,
                    is_editable=is_editable,
                    family="mcp-secrets-binding.v1",
                )

            _run_owned_ksm_bridge_mutation(
                provider,
                app_uid=app_uid,
                family="mcp-secrets-binding.v1",
                operation=_share_mcp_secrets,
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "mcp-secrets-binding.v1",
                    "ksm_app_uid": app_uid,
                    "secret_uids": secret_refs,
                },
                keeper_uid=app_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 8. spiffe-binding.v1 -> KSMCommand client binding + SVID metadata
# ---------------------------------------------------------------------------


def discover_spiffe(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read SPIFFE bindings."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "rules",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "uid_ref"),
    )


def apply_spiffe_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``spiffe-binding.v1`` workload bindings via KSM client registration."""
    if any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in plan.changes):
        raise CapabilityError(
            reason="bridge UPDATE/DELETE lifecycle has no verified native identity/readback contract",
            next_action="use keeper-ksm.v1 for managed clients and shares; mock mode supports offline rehearsal",
        )
    ordered_changes = _plan_changes(plan)
    if not dry_run:
        for change in ordered_changes:
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                payload = _payload(change)
                cand_spiffe = str(payload.get("spiffe_id") or "").strip()
                cand_uid = _clean_ref(
                    payload.get("ksm_app_uid")
                    or payload.get("ksm_app_uid_ref")
                    or payload.get("app_uid")
                )
                if not cand_uid or not cand_spiffe:
                    raise CapabilityError(
                        reason=(
                            "spiffe-binding.v1 live apply requires explicit canonical "
                            "ksm_app_uid and spiffe_id"
                        ),
                        next_action="use keeper-ksm.v1 for managed clients or --provider mock",
                    )
                _require_canonical_ksm_uid(
                    cand_uid,
                    label="ksm_app_uid",
                    family="spiffe-binding.v1",
                )

    outcomes: list[ApplyOutcome] = []
    for change in ordered_changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        spiffe_id = str(payload.get("spiffe_id") or "").strip()
        app_uid = _clean_ref(
            payload.get("ksm_app_uid") or payload.get("ksm_app_uid_ref") or payload.get("app_uid")
        )
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "spiffe-binding.v1",
                        "would": change.kind.value,
                        "spiffe_id": spiffe_id,
                        "ksm_app_uid": app_uid,
                    },
                    keeper_uid=app_uid or spiffe_id,
                )
            )
            continue
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):

            def _add_spiffe_client(
                ksm_cmd: Any,
                params: Any,
                api: Any,
                app_uid: str = app_uid,
                spiffe_id: str = spiffe_id,
            ) -> None:
                _add_verified_ksm_client_for_bridge(
                    ksm_cmd,
                    params,
                    api,
                    app_uid=app_uid,
                    client_name=f"spiffe:{spiffe_id}",
                    unlock_ip=False,
                    first_access_expire_on=60,
                    access_expire_in_min=None,
                    family="spiffe-binding.v1",
                )

            _run_owned_ksm_bridge_mutation(
                provider,
                app_uid=app_uid,
                family="spiffe-binding.v1",
                operation=_add_spiffe_client,
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "spiffe-binding.v1",
                    "spiffe_id": spiffe_id,
                    "ksm_app_uid": app_uid,
                },
                keeper_uid=app_uid or spiffe_id,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 9. nhi-agent.v1 & ai-agent.v1 -> KSMCommand client + share bridge
# ---------------------------------------------------------------------------


def discover_nhi(provider: Any, manifest_source: Any) -> dict[str, Any] | None:
    """Read NHI identity resources from KSM/record_cache + Commander 18.1.9 ``NhiReportCommand``."""
    if manifest_source is None:
        return None
    discovered: dict[str, Any] = {}
    verified_report = False
    try:
        nhi_mod: Any = import_commander_module("keepercommander.commands.nhi_report")
        cmd_cls = getattr(nhi_mod, "NhiReportCommand", None)
        if cmd_cls is not None:

            def _run_nhi() -> Any:
                from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                    _ensure_enterprise_session_queried,
                    _ensure_vault_session_synced,
                )

                params = provider._get_keeper_params()
                ensure_ent = getattr(provider, "_ensure_enterprise_queried", None)
                if callable(ensure_ent):
                    ensure_ent(params)
                else:
                    _ensure_enterprise_session_queried(params)
                ensure_vault = getattr(provider, "_ensure_vault_synced", None)
                if callable(ensure_vault):
                    ensure_vault(params)
                else:
                    _ensure_vault_session_synced(params)
                return cmd_cls().execute(params, created="year_to_date", format="json")

            raw = provider._with_keeper_session_refresh(_run_nhi)
            if isinstance(raw, str) and raw.strip():
                import json as _json  # noqa: PLC0415

                parsed = _json.loads(raw)
            elif isinstance(raw, Mapping):
                parsed = dict(raw)
            else:
                parsed = {}
            if isinstance(parsed, Mapping) and isinstance(parsed.get("all"), list):
                verified_report = True
                discovered["nhi_report"] = dict(parsed)
                discovered.setdefault("resources", [])
                by_id: dict[str, dict[str, Any]] = {}
                for entry in parsed.get("all") or []:
                    if isinstance(entry, Mapping) and entry.get("identifier"):
                        ident = str(entry["identifier"])
                        by_id[ident] = dict(entry)
                if by_id:
                    existing_ids = {
                        str(r.get("record_uid") or r.get("uid_ref") or "")
                        for r in (discovered.get("resources") or [])
                        if isinstance(r, Mapping)
                    }
                    src = _source_dict(manifest_source)
                    for row in src.get("resources") or []:
                        if not isinstance(row, Mapping):
                            continue
                        for key in ("credential_ref", "record_uid", "gateway_uid_ref", "uid_ref"):
                            cand = _clean_ref(row.get(key))
                            if cand and cand in by_id and cand not in existing_ids:
                                item = by_id[cand]
                                discovered.setdefault("resources", []).append(
                                    {
                                        "uid_ref": str(row.get("uid_ref") or cand),
                                        "record_uid": cand,
                                        "nhi_type": str(item.get("type") or "")
                                        .lower()
                                        .replace(" ", "_"),
                                        "inventory_source": "nhi_report",
                                    }
                                )
                                existing_ids.add(cand)
    except Exception as exc:
        raise CapabilityError(
            reason="NHI inventory live readback failed",
            next_action="verify native nhi-report access before planning",
        ) from exc
    if not verified_report:
        raise CapabilityError(
            reason="NHI inventory live readback is unavailable",
            next_action="use native nhi-report or mock mode",
        )
    return discovered


def discover_ai_agent(provider: Any, manifest_source: Any) -> dict[str, Any] | None:
    """Read AI agent identity resources from KSM/record_cache when manifest_source is provided."""
    if manifest_source is None:
        return None
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "resources",
        ("credential_ref", "ksm_app_uid", "app_uid", "record_uid", "uid_ref"),
    )


def _apply_agent_identity_plan(
    provider: Any,
    plan: Plan,
    *,
    family: str,
    prefix: str,
    dry_run: bool = False,
) -> list[ApplyOutcome] | None:
    changes = _plan_changes(plan)
    has_real_target = any(
        any(
            k in _payload(c)
            for k in (
                "name",
                "type",
                "purpose",
                "credential_ref",
                "ksm_app_uid",
                "app_uid",
                "record_uid",
            )
        )
        for c in changes
    )
    if not dry_run and not has_real_target:
        return None
    if any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in plan.changes):
        raise CapabilityError(
            reason="bridge UPDATE/DELETE lifecycle has no verified native identity/readback contract",
            next_action="use keeper-ksm.v1 for managed clients and shares; mock mode supports offline rehearsal",
        )
    if not dry_run:
        for change in changes:
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                continue
            payload = _payload(change)
            cand_uid = _clean_ref(
                payload.get("credential_ref")
                or payload.get("ksm_app_uid")
                or payload.get("app_uid")
                or payload.get("record_uid")
            )
            if not cand_uid:
                raise CapabilityError(
                    reason=(
                        f"{family} live apply requires a target "
                        "credential_ref/ksm_app_uid/app_uid/record_uid"
                    ),
                    next_action="set credential_ref or ksm_app_uid on the manifest entry before live apply",
                )
            _require_canonical_ksm_uid(
                cand_uid,
                label="credential_ref/ksm_app_uid",
                family=family,
            )
            for scope_item in payload.get("scope") or []:
                cleaned_scope = _clean_ref(scope_item)
                if cleaned_scope:
                    _require_canonical_ksm_uid(
                        cleaned_scope,
                        label="scope secret UID",
                        family=family,
                    )

    outcomes: list[ApplyOutcome] = []
    for change in changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        agent_name = str(payload.get("name") or change.title or change.uid_ref or prefix)
        app_uid = _clean_ref(
            payload.get("credential_ref")
            or payload.get("ksm_app_uid")
            or payload.get("app_uid")
            or payload.get("record_uid")
        )
        scope_refs = [_clean_ref(s) for s in (payload.get("scope") or []) if _clean_ref(s)]
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": family,
                        "would": change.kind.value,
                        "agent_name": agent_name,
                        "credential_uid": app_uid,
                        "scope_uids": scope_refs,
                    },
                    keeper_uid=app_uid or agent_name,
                )
            )
            continue
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):

            def _apply_agent_ksm(
                ksm_cmd: Any,
                params: Any,
                api: Any,
                app_uid: str = app_uid,
                agent_name: str = agent_name,
                scope_refs: list[str] = scope_refs,
            ) -> None:
                _add_verified_ksm_client_for_bridge(
                    ksm_cmd,
                    params,
                    api,
                    app_uid=app_uid,
                    client_name=f"{prefix}:{agent_name}",
                    unlock_ip=False,
                    first_access_expire_on=60,
                    access_expire_in_min=None,
                    family=family,
                )
                if scope_refs:
                    _sync_ksm_bridge_session(api, params)
                    _assert_owned_ksm_app_for_bridge(params, ksm_cmd, app_uid, family=family)
                    _share_verified_ksm_secrets_for_bridge(
                        ksm_cmd,
                        params,
                        api,
                        app_uid=app_uid,
                        secret_uids=scope_refs,
                        is_editable=False,
                        family=family,
                    )

            _run_owned_ksm_bridge_mutation(
                provider,
                app_uid=app_uid,
                family=family,
                operation=_apply_agent_ksm,
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": family,
                    "agent_name": agent_name,
                    "credential_uid": app_uid,
                    "scope_uids": scope_refs,
                },
                keeper_uid=app_uid or agent_name,
            )
        )
    return outcomes


def apply_nhi_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome] | None:
    """Apply ``nhi-agent.v1`` via KSM client + scope share bridge when target fields are present."""
    return _apply_agent_identity_plan(
        provider, plan, family="nhi-agent.v1", prefix="nhi", dry_run=dry_run
    )


def apply_ai_agent_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome] | None:
    """Apply ``ai-agent.v1`` via KSM client + scope share bridge when target fields are present."""
    return _apply_agent_identity_plan(
        provider, plan, family="ai-agent.v1", prefix="ai-agent", dry_run=dry_run
    )


# ---------------------------------------------------------------------------
# 10. Remaining governance/remediation bridges for live Commander execution
# ---------------------------------------------------------------------------


def _apply_generic_bridge_plan(
    provider: Any,
    plan: Plan,
    *,
    family: str,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    from keeper_manifest.providers._commander_mixins.policy_artifacts import apply

    return apply(provider, plan, family, dry_run)


def discover_ai_token(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read AI tokens from KSM/record_cache."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "tokens",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "record_uid", "uid_ref"),
    )


def apply_ai_token_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``ai-token.v1`` via KSM client token registration."""
    return _apply_generic_bridge_plan(provider, plan, family="ai-token.v1", dry_run=dry_run)


def discover_pqc(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read PQC policy state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_pqc_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``pqc-policy.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(provider, plan, family="pqc-policy.v1", dry_run=dry_run)


def discover_trust_chain(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read AI agent trust chain state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "chains", ("record_uid", "ksm_app_uid", "uid_ref")
    )


def apply_trust_chain_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``ai-agent-trust-chain.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="ai-agent-trust-chain.v1", dry_run=dry_run
    )


_CNAPP_MOD = "keepercommander.commands.pam.cnapp_commands"


def discover_cspm(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read CSPM/CNAPP configuration and queue state via Commander 18.1.9 ``pam cnapp``."""
    src = _source_dict(manifest_source)
    webhook = src.get("webhook")
    needs_artifact = not src.get("cnapp") or (
        isinstance(webhook, Mapping) and bool(webhook.get("finding_rules"))
    )
    discovered = (
        _discover_from_record_cache(provider, manifest_source, "webhook", ("record_uid", "uid_ref"))
        if needs_artifact
        else {}
    )
    cnapp_block = src.get("cnapp") if isinstance(src, Mapping) else None
    network_uid = ""
    provider_name = "wiz"
    if isinstance(cnapp_block, Mapping):
        network_uid = _clean_ref(
            cnapp_block.get("network_uid") or cnapp_block.get("network_uid_ref")
        )
        provider_name = str(cnapp_block.get("provider") or "wiz").lower()
    if not network_uid:
        return discovered

    try:
        import contextlib as _contextlib  # noqa: PLC0415
        import io as _io  # noqa: PLC0415
        import json as _json  # noqa: PLC0415

        cnapp_cmds: Any = importlib.import_module(_CNAPP_MOD)
        read_cls = getattr(cnapp_cmds, "PAMCnappConfigReadCommand", None)
        queue_list_cls = getattr(cnapp_cmds, "PAMCnappQueueListCommand", None)
        params = provider._get_keeper_params()
        if read_cls is not None:
            buf = _io.StringIO()
            with _contextlib.redirect_stdout(buf):
                provider._with_keeper_session_refresh(
                    lambda read_cls=read_cls, params=params, network_uid=network_uid, provider_name=provider_name: (
                        read_cls().execute(
                            params,
                            network_uid=network_uid,
                            provider=provider_name,
                            format="json",
                        )
                    )
                )
            raw_cfg = buf.getvalue().strip()
            if raw_cfg:
                parsed_cfg = _json.loads(raw_cfg)
                if isinstance(parsed_cfg, Mapping):
                    cfg_entry = dict(parsed_cfg)
                    cfg_entry["network_uid"] = cfg_entry.get("networkUid") or network_uid
                    cfg_entry["provider"] = (
                        str(cfg_entry.get("provider") or provider_name)
                        .lower()
                        .removeprefix("cnapp_provider_")
                    )
                    if cfg_entry.get("clientId") and "client_id" not in cfg_entry:
                        cfg_entry["client_id"] = cfg_entry["clientId"]
                    if cfg_entry.get("apiEndpointUrl") and "api_endpoint_url" not in cfg_entry:
                        cfg_entry["api_endpoint_url"] = cfg_entry["apiEndpointUrl"]
                    if cfg_entry.get("authEndpointUrl") and "auth_endpoint_url" not in cfg_entry:
                        cfg_entry["auth_endpoint_url"] = cfg_entry["authEndpointUrl"]
                    if cfg_entry.get("cnappConfigRecordUid"):
                        cfg_entry["cnapp_config_record_uid"] = cfg_entry["cnappConfigRecordUid"]
                    if isinstance(cnapp_block, Mapping):
                        if "client_secret_env" not in cfg_entry and cnapp_block.get(
                            "client_secret_env"
                        ):
                            cfg_entry["client_secret_env"] = cnapp_block["client_secret_env"]
                        if "queue_items" not in cfg_entry and "queue_items" in cnapp_block:
                            cfg_entry["queue_items"] = cnapp_block["queue_items"]
                    discovered["cnapp"] = [cfg_entry]
        if queue_list_cls is not None:
            buf_q = _io.StringIO()
            with _contextlib.redirect_stdout(buf_q):
                provider._with_keeper_session_refresh(
                    lambda queue_list_cls=queue_list_cls, params=params, network_uid=network_uid, provider_name=provider_name: (
                        queue_list_cls().execute(
                            params,
                            network_uid=network_uid,
                            provider=provider_name,
                            no_decrypt=True,
                            format="json",
                        )
                    )
                )
            raw_q = buf_q.getvalue().strip()
            if raw_q:
                parsed_q = _json.loads(raw_q)
                if isinstance(parsed_q, Mapping):
                    norm_queue: list[dict[str, Any]] = []
                    for raw_item in parsed_q.get("items") or []:
                        if isinstance(raw_item, Mapping):
                            q_row = dict(raw_item)
                            if q_row.get("cnappQueueId") is not None and "queue_id" not in q_row:
                                q_row["queue_id"] = int(str(q_row["cnappQueueId"]))
                            if q_row.get("recordUid") and "record_uid_ref" not in q_row:
                                q_row["record_uid_ref"] = q_row["recordUid"]
                            norm_queue.append(q_row)
                    discovered["cnapp_queue"] = norm_queue
    except (ImportError, AttributeError, TypeError, ValueError, CapabilityError):
        pass
    return discovered


def _apply_cnapp_queue_item(
    provider: Any,
    change: Change,
    item_payload: Mapping[str, Any],
    *,
    default_provider: str,
    default_config_record_uid: str,
    cache: dict[str, Any],
) -> int | None:
    queue_id_raw = item_payload.get("queue_id") or item_payload.get("cnapp_queue_id")
    if queue_id_raw is None or queue_id_raw == "":
        return None
    queue_id = int(str(queue_id_raw))
    assoc_record_uid = _clean_ref(
        item_payload.get("record_uid_ref") or item_payload.get("record_uid")
    )
    if assoc_record_uid:
        _run_commander_verb(
            provider._with_keeper_session_refresh,
            provider._get_keeper_params,
            command_module=_CNAPP_MOD,
            command_name="PAMCnappQueueAssociateCommand",
            kwargs={
                "cnapp_queue_id": queue_id,
                "record_uid": assoc_record_uid,
            },
            change=change,
            cache=cache,
            cache_key="PAMCnappQueueAssociateCommand",
            failure_label="cspm-remediation.v1 pam cnapp queue associate",
            next_action=_UPGRADE_MSG,
        )
    action_type = str(
        item_payload.get("action") or item_payload.get("action_type") or "rotate_credentials"
    )
    rem_kwargs: dict[str, Any] = {
        "cnapp_queue_id": queue_id,
        "action_type": action_type,
    }
    prov_kw = str(item_payload.get("provider") or default_provider or "").strip()
    if prov_kw and prov_kw != "generic":
        rem_kwargs["provider"] = prov_kw
    cfg_rec = _clean_ref(item_payload.get("cnapp_config_record_uid") or default_config_record_uid)
    if cfg_rec:
        rem_kwargs["cnapp_config_record_uid"] = cfg_rec
    for opt_key in ("resource_ref", "pwd_complexity", "controller_uid", "group_name"):
        val = item_payload.get(opt_key)
        if val not in (None, ""):
            rem_kwargs[opt_key] = str(val)
    _run_commander_verb(
        provider._with_keeper_session_refresh,
        provider._get_keeper_params,
        command_module=_CNAPP_MOD,
        command_name="PAMCnappQueueRemediateCommand",
        kwargs=rem_kwargs,
        change=change,
        cache=cache,
        cache_key="PAMCnappQueueRemediateCommand",
        failure_label="cspm-remediation.v1 pam cnapp queue remediate",
        next_action=_UPGRADE_MSG,
    )
    return queue_id


def apply_cspm_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``cspm-remediation.v1`` via Commander 18.1.9 ``pam cnapp`` (KC-1290)."""
    changes = _plan_changes(plan)
    has_cnapp_changes = any(
        c.resource_type in ("cspm_cnapp_config", "cspm_cnapp_queue_item")
        or bool(
            _payload(c).get("network_uid")
            or _payload(c).get("queue_id")
            or _payload(c).get("cnapp_queue_id")
        )
        for c in changes
    )
    if not has_cnapp_changes:
        return _apply_generic_bridge_plan(
            provider, plan, family="cspm-remediation.v1", dry_run=dry_run
        )

    artifact_changes = [
        change
        for change in changes
        if change.resource_type in {"cspm_webhook", "cspm_remediation_policy"}
    ]
    artifact_plan = replace(plan, changes=artifact_changes)
    if artifact_changes and not dry_run:
        from keeper_manifest.providers._commander_mixins.policy_artifacts import (
            apply as apply_artifacts,
        )

        apply_artifacts(provider, artifact_plan, "cspm-remediation.v1", True, validate_only=True)
    changes = [change for change in changes if change not in artifact_changes]

    outcomes: list[ApplyOutcome] = []
    cache: dict[str, Any] = {}
    for change in changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        network_uid = _clean_ref(payload.get("network_uid") or payload.get("network_uid_ref"))
        provider_name = str(payload.get("provider") or "wiz").lower()
        cfg_record_uid = _clean_ref(
            payload.get("cnapp_config_record_uid") or payload.get("encrypter_record_uid_ref")
        )
        queue_id_raw = payload.get("queue_id") or payload.get("cnapp_queue_id")
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "cspm-remediation.v1",
                        "would": change.kind.value,
                        "network_uid": network_uid,
                        "provider": provider_name,
                        "cnapp_config_record_uid": cfg_record_uid,
                        "queue_id": int(queue_id_raw) if queue_id_raw is not None else None,
                    },
                    keeper_uid=network_uid or cfg_record_uid or (change.uid_ref or ""),
                )
            )
            continue

        remediated_queue_ids: list[int] = []
        if change.resource_type == "cspm_cnapp_queue_item" or (
            queue_id_raw is not None and change.resource_type != "cspm_cnapp_config"
        ):
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                q_id = _apply_cnapp_queue_item(
                    provider,
                    change,
                    payload,
                    default_provider=provider_name,
                    default_config_record_uid=cfg_record_uid,
                    cache=cache,
                )
                if q_id is not None:
                    remediated_queue_ids.append(q_id)
            elif change.kind is ChangeKind.DELETE and queue_id_raw is not None:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_CNAPP_MOD,
                    command_name="PAMCnappQueueDeleteCommand",
                    kwargs={"cnapp_queue_id": int(queue_id_raw)},
                    change=change,
                    cache=cache,
                    cache_key="PAMCnappQueueDeleteCommand",
                    failure_label="cspm-remediation.v1 pam cnapp queue delete",
                    next_action=_UPGRADE_MSG,
                )
        elif network_uid:
            if change.kind is ChangeKind.DELETE:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_CNAPP_MOD,
                    command_name="PAMCnappConfigDeleteCommand",
                    kwargs={"network_uid": network_uid},
                    change=change,
                    cache=cache,
                    cache_key="PAMCnappConfigDeleteCommand",
                    failure_label="cspm-remediation.v1 pam cnapp config delete",
                    next_action=_UPGRADE_MSG,
                )
            else:
                client_secret = str(payload.get("client_secret") or "").strip()
                if not client_secret:
                    from keeper_manifest.core.credential_refs import (  # noqa: PLC0415
                        CNAPP_SECRET_ENV_ALLOWLIST,
                        CNAPP_SECRET_ENV_PATTERN,
                        read_allowed_env_var,
                    )

                    raw_env_name = payload.get("client_secret_env")
                    if raw_env_name is None or raw_env_name == "":
                        env_name = "KEEPER_CNAPP_CLIENT_SECRET"
                    elif not isinstance(raw_env_name, str) or not _ENV_VAR_NAME_RE.fullmatch(
                        raw_env_name.strip()
                    ):
                        raise CapabilityError(
                            reason=f"Invalid client_secret_env variable name: {raw_env_name!r}",
                            next_action=(
                                "Set client_secret_env to KEEPER_CNAPP_CLIENT_SECRET or a "
                                "variable matching ^KEEPER_CNAPP_[A-Z0-9_]+$."
                            ),
                        )
                    else:
                        env_name = raw_env_name.strip()
                    client_secret = (
                        read_allowed_env_var(
                            env_name,
                            allowed_exact=CNAPP_SECRET_ENV_ALLOWLIST,
                            allowed_pattern=CNAPP_SECRET_ENV_PATTERN,
                            require_allowlist=True,
                            default="",
                            label="client_secret_env",
                        )
                        or ""
                    )
                if payload.get("encrypter_url"):
                    raise CapabilityError(
                        reason=(
                            "encrypter_url is not supported by pinned Commander "
                            "PAMCnappConfigSetCommand"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "provision the Encrypter vault record separately and set "
                            "cnapp_config_record_uid instead of encrypter_url"
                        ),
                    )
                set_kwargs: dict[str, Any] = {
                    "network_uid": network_uid,
                    "provider": provider_name,
                    "client_id": str(payload.get("client_id") or ""),
                    "client_secret": client_secret,
                    "api_endpoint_url": str(payload.get("api_endpoint_url") or ""),
                }
                if payload.get("auth_endpoint_url"):
                    set_kwargs["auth_endpoint_url"] = str(payload["auth_endpoint_url"])
                if cfg_record_uid:
                    set_kwargs["cnapp_config_record_uid"] = cfg_record_uid
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_CNAPP_MOD,
                    command_name="PAMCnappConfigSetCommand",
                    kwargs=set_kwargs,
                    change=change,
                    cache=cache,
                    cache_key="PAMCnappConfigSetCommand",
                    failure_label="cspm-remediation.v1 pam cnapp config set",
                    next_action=_UPGRADE_MSG,
                )
                for q_item in payload.get("queue_items") or []:
                    if isinstance(q_item, Mapping):
                        q_id = _apply_cnapp_queue_item(
                            provider,
                            change,
                            q_item,
                            default_provider=provider_name,
                            default_config_record_uid=cfg_record_uid,
                            cache=cache,
                        )
                        if q_id is not None:
                            remediated_queue_ids.append(q_id)

        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "cspm-remediation.v1",
                    "network_uid": network_uid,
                    "provider": provider_name,
                    "cnapp_config_record_uid": cfg_record_uid,
                    "remediated_queue_ids": remediated_queue_ids,
                },
                keeper_uid=network_uid or cfg_record_uid or (change.uid_ref or ""),
            )
        )
    if artifact_changes:
        outcomes.extend(
            _apply_generic_bridge_plan(
                provider, artifact_plan, family="cspm-remediation.v1", dry_run=dry_run
            )
        )
    return outcomes


def discover_secret_scanner(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read secret scanner bridge state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "scanners", ("record_uid", "uid_ref")
    )


def apply_secret_scanner_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``secret-scanner-bridge.v1`` via Commander bridge (with Keeper ``ss`` SARIF/JSON ingest)."""
    effective_dry_run = dry_run or any(
        bool(_payload(c).get("dry_run_mode")) for c in _plan_changes(plan)
    )
    outcomes = _apply_generic_bridge_plan(
        provider, plan, family="secret-scanner-bridge.v1", dry_run=effective_dry_run
    )
    from pathlib import Path as _Path  # noqa: PLC0415

    from keeper_manifest.migrate.from_keeper_ss import load_keeper_ss_findings  # noqa: PLC0415

    changes_by_ref = {c.uid_ref: c for c in _plan_changes(plan)}
    enriched: list[ApplyOutcome] = []
    for outcome in outcomes:
        change = changes_by_ref.get(outcome.uid_ref)
        payload = _payload(change) if change is not None else {}
        findings_file = str(payload.get("findings_file") or "").strip()
        if findings_file and _Path(findings_file).is_file():
            try:
                req_live = bool(payload.get("require_liveness_verified", False))
                candidates, bridge_meta = load_keeper_ss_findings(
                    _Path(findings_file),
                    require_liveness_verified=req_live,
                )
                details = dict(outcome.details or {})
                details["source"] = str(payload.get("source") or "keeper_ss")
                details["findings_file"] = findings_file
                details["ingested_findings"] = len(candidates)
                details["rotation_targets"] = [
                    str(m.get("keeper_uid_ref") or m.get("suggested_uid_ref") or "")
                    for m in bridge_meta
                ]
                outcome = ApplyOutcome(
                    uid_ref=outcome.uid_ref,
                    action=outcome.action,
                    keeper_uid=outcome.keeper_uid,
                    details=details,
                )
            except (PermissionError, OwnershipError):
                raise
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        enriched.append(outcome)
    return enriched


def discover_agent_kit_m(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read Keeper Agent Kit state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "agents", ("ksm_app_uid", "record_uid", "uid_ref")
    )


def apply_agent_kit_m_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``keeper-agent-kit.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(provider, plan, family="keeper-agent-kit.v1", dry_run=dry_run)


def discover_agentic_skill_policy(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read agentic skill policy state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_agentic_skill_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``agentic-skill-policy.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="agentic-skill-policy.v1", dry_run=dry_run
    )


def discover_agent_memory_policy(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read agent memory policy state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_agent_memory_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``agent-memory-policy.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="agent-memory-policy.v1", dry_run=dry_run
    )


def discover_mcp_allowlist(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read MCP server allowlist state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "servers", ("record_uid", "ksm_app_uid", "uid_ref")
    )


def apply_mcp_allowlist_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``mcp-server-allowlist.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="mcp-server-allowlist.v1", dry_run=dry_run
    )
