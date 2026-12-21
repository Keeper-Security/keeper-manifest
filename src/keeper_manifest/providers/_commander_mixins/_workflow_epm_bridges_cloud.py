"""Direct Commander SDK bridges for cloud, CSPM, SPIFFE, NHI, AI agent, and MCP policies."""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome as _outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _clean_ref,
    _discover_from_record_cache,
    _payload,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

_UPGRADE_MSG = "upgrade keepercommander to 18.1.9+ and verify Commander session permissions"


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
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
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
        if app_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")

            params = provider._get_keeper_params()
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, client_name=client_name, ttl_minutes=ttl_minutes: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=client_name,
                        unlock_ip=True,
                        first_access_expire_on=ttl_minutes,
                        access_expire_in_min=ttl_minutes,
                        count=1,
                    )
                )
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


def apply_mcp_binding_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``mcp-secrets-binding.v1`` via ``KSMCommand.add_app_share`` / ``remove_share``."""
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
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
        secret_refs = [
            _clean_ref(r)
            for r in (
                payload.get("secret_uid_refs")
                or payload.get("record_uid_refs")
                or ([payload["record_uid"]] if payload.get("record_uid") else [])
            )
            if _clean_ref(r)
        ]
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
        if app_uid and secret_refs:
            from keepercommander.commands.ksm import KSMCommand  # noqa: PLC0415

            params = provider._get_keeper_params()
            if change.kind is ChangeKind.DELETE:
                provider._with_keeper_session_refresh(
                    lambda params=params, app_uid=app_uid, secret_refs=secret_refs: (
                        KSMCommand.remove_share(params, app_uid, secret_refs)
                    )
                )
            else:
                is_editable = str(payload.get("access_mode") or "read").lower() in {
                    "write",
                    "read_write",
                    "edit",
                }
                provider._with_keeper_session_refresh(
                    lambda params=params, app_uid=app_uid, secret_refs=secret_refs, is_editable=is_editable: (
                        KSMCommand.add_app_share(
                            params,
                            secret_refs,
                            app_name_or_uid=app_uid,
                            is_editable=is_editable,
                        )
                    )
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
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        spiffe_id = str(payload.get("spiffe_id") or change.title or change.uid_ref or "")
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
        if app_uid and spiffe_id and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")

            params = provider._get_keeper_params()
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, spiffe_id=spiffe_id: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=f"spiffe:{spiffe_id}",
                        unlock_ip=False,
                        first_access_expire_on=60,
                        access_expire_in_min=None,
                        count=1,
                    )
                )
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
        nhi_mod: Any = importlib.import_module("keepercommander.commands.nhi_report")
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
        if not app_uid:
            raise CapabilityError(
                reason=f"{family} live apply requires a target credential_ref/ksm_app_uid/app_uid/record_uid",
                next_action="set credential_ref or ksm_app_uid on the manifest entry before live apply",
            )
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")
            params = provider._get_keeper_params()
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, agent_name=agent_name: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=f"{prefix}:{agent_name}",
                        unlock_ip=False,
                        first_access_expire_on=60,
                        access_expire_in_min=None,
                        count=1,
                    )
                )
            )
            if scope_refs:
                provider._with_keeper_session_refresh(
                    lambda params=params, app_uid=app_uid, scope_refs=scope_refs: (
                        ksm_mod.KSMCommand.add_app_share(
                            params,
                            scope_refs,
                            app_name_or_uid=app_uid,
                            is_editable=False,
                        )
                    )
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
    except Exception:  # noqa: BLE001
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

    import os as _os  # noqa: PLC0415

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
                    env_name = str(payload.get("client_secret_env") or "KEEPER_CNAPP_CLIENT_SECRET")
                    client_secret = _os.environ.get(env_name, "")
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
                    set_kwargs["config_record_uid"] = cfg_record_uid
                if payload.get("encrypter_url"):
                    set_kwargs["encrypter_url"] = str(payload["encrypter_url"])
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
    outcomes = _apply_generic_bridge_plan(
        provider, plan, family="secret-scanner-bridge.v1", dry_run=dry_run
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
            except Exception:  # noqa: BLE001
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
