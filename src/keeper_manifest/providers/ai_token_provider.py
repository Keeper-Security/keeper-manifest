"""REST-backed provider for ``ai-token.v1``."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.ai.ai_token_diff import compute_ai_token_diff
from keeper_manifest.core.domains.ai.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander_facade import import_commander_module
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_vault_session_synced,
    _is_live_commander_params,
)
from keeper_manifest.providers._gateway import (
    IntentAuthorityIssuer,
    KsmClientMutateIntent,
    KsmClientReadbackSnapshot,
    UncertainWriteEffectError,
    execute_sealed_operation,
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway._contracts_ksm import (
    _extract_ksm_clients_strict,
    _verify_ksm_app_owned,
)
from keeper_manifest.providers._write_leases import acquire_write_lease
from keeper_manifest.providers.rest_provider_base import (
    KeeperRestProvider,
    config_from_response,
    configuration_from_plan,
    endpoint_from_env_or_override,
    outcomes_from_plan,
    plan_has_mutations,
)

AI_TOKEN_FAMILY = "ai-token.v1"  # nosec B105
_BLOCKS = ("tokens",)
_RESOURCE_TO_BLOCK = {"ai_capability_token": "tokens"}  # nosec B105
_NEXT_ACTION = (
    "Keeper needs to ship or document AI capability-token bundle REST verbs; "
    "until then set KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE or the read/write endpoint "
    "overrides for a lab-proven API"
)


class AiTokenProvider(KeeperRestProvider):
    """Plan/apply AI credential bundle declarations through Keeper REST."""

    def __init__(self, *, endpoint_base: str | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._endpoint_base = endpoint_base

    def plan(self, manifest: AiTokenManifestV1, *, allow_delete: bool = False) -> Plan:
        del allow_delete
        self._last_desired_config = _desired_config(manifest)
        live = self.discover_ai_token_configuration()
        changes = compute_ai_token_diff(
            manifest,
            live if live.get("tokens") else None,
            manifest_name=self._manifest_name or manifest.name,
        )
        return build_plan(self._manifest_name or manifest.name, changes, _order(manifest))

    def apply(self, manifest: AiTokenManifestV1, *, dry_run: bool = False) -> list[Any]:
        return self.apply_ai_token_plan(self.plan(manifest), dry_run=dry_run)

    def discover_ai_token_configuration(self) -> dict[str, Any]:
        try:
            endpoint = self._endpoint(read=True)
        except CapabilityError:
            ksm_cfg = self._discover_ksm_ai_tokens()
            if ksm_cfg is not None:
                return ksm_cfg
            raise
        response = self._rest_post(endpoint, {"method": "GET", "family": AI_TOKEN_FAMILY})
        return config_from_response(response, blocks=_BLOCKS)

    def apply_ai_token_plan(self, plan: Plan, *, dry_run: bool = False) -> list[Any]:
        if dry_run or not plan_has_mutations(plan):
            return outcomes_from_plan(plan, dry_run=dry_run, family=AI_TOKEN_FAMILY)
        try:
            endpoint = self._endpoint(read=False)
        except CapabilityError:
            ksm_outcomes = self._apply_ksm_ai_token_plan(plan)
            if ksm_outcomes is not None:
                return ksm_outcomes
            raise
        config = getattr(
            self,
            "_last_desired_config",
            configuration_from_plan(plan, resource_to_block=_RESOURCE_TO_BLOCK),
        )
        self._rest_post(
            endpoint,
            {"method": "PUT", "family": AI_TOKEN_FAMILY, "configuration": config},
        )
        return outcomes_from_plan(plan, dry_run=dry_run, family=AI_TOKEN_FAMILY, endpoint=endpoint)

    def _discover_ksm_ai_tokens(self) -> dict[str, Any] | None:
        desired = getattr(self, "_last_desired_config", None) or self._manifest_source
        if not isinstance(desired, Mapping):
            return None
        tokens = desired.get("tokens") or []
        if not isinstance(tokens, list) or not tokens:
            return None
        app_uids = [
            str(t.get("ksm_app_uid") or t.get("ksm_app_uid_ref") or t.get("app_uid") or "").strip()
            for t in tokens
            if isinstance(t, Mapping)
            and (t.get("ksm_app_uid") or t.get("ksm_app_uid_ref") or t.get("app_uid"))
        ]
        if not app_uids:
            return None
        try:
            params = self._get_keeper_params()
            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(
                None, str(exc), extra_secrets=extract_structured_secrets(desired)
            )
            raise CapabilityError(
                reason=f"ai-token.v1 KSM discovery failed: {type(exc).__name__}: {clean_exc}",
                next_action="verify Commander login and KSM application access",
            ) from exc
        cache = getattr(params, "record_cache", None)
        found: list[dict[str, Any]] = []
        if isinstance(cache, Mapping):
            for tok in tokens:
                if not isinstance(tok, Mapping):
                    continue
                app_uid = str(
                    tok.get("ksm_app_uid") or tok.get("ksm_app_uid_ref") or tok.get("app_uid") or ""
                ).strip()
                if app_uid and app_uid in cache:
                    found.append(dict(tok))
        return {"tokens": found}

    def _apply_ksm_ai_token_plan(self, plan: Plan) -> list[ApplyOutcome] | None:
        actionable: list[tuple[Any, str, str, int, list[str]]] = []
        for change in plan.changes:
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                continue
            if change.kind is ChangeKind.DELETE and not getattr(plan, "allow_delete", False):
                raise CapabilityError(
                    reason="ai-token.v1 DELETE requires plan.allow_delete=True (--allow-delete)",
                    next_action="re-run with --allow-delete to remove KSM clients",
                )
            payload = change.after if change.kind is not ChangeKind.DELETE else change.before
            if not isinstance(payload, Mapping):
                return None
            app_uid = str(
                payload.get("ksm_app_uid")
                or payload.get("ksm_app_uid_ref")
                or payload.get("app_uid")
                or ""
            ).strip()
            if not app_uid:
                return None
            client_name = str(
                payload.get("name")
                or payload.get("subject")
                or change.title
                or change.uid_ref
                or "ai-token"
            )
            ttl_min = max(1, int(payload.get("ttl_seconds", 3600)) // 60)
            scopes = [str(s) for s in (payload.get("scopes") or []) if s]
            actionable.append((change, app_uid, client_name, ttl_min, scopes))
        if not actionable:
            return None
        try:
            ksm_mod: Any = import_commander_module("keepercommander.commands.ksm")
            params = self._get_keeper_params()
            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)

            def _readback_ai_token_app(
                target_uid: str, _wo: Any, *, bypass_cache: bool = True
            ) -> KsmClientReadbackSnapshot:
                _ = bypass_cache
                if _is_live_commander_params(params):
                    _ensure_vault_session_synced(params)
                info_fn = getattr(ksm_mod.KSMCommand, "get_app_info", None)
                app_info = info_fn(params, str(target_uid)) if callable(info_fn) else None
                return KsmClientReadbackSnapshot(
                    params=params,
                    ksm_command=ksm_mod.KSMCommand,
                    app_info=app_info,
                )

            def _app_observed_revision(target_uid: str) -> str:
                records = getattr(params, "record_cache", None)
                record = records.get(target_uid) if isinstance(records, Mapping) else None
                rev = record.get("revision") if isinstance(record, Mapping) else None
                if rev is not None and not isinstance(rev, bool) and str(rev).strip():
                    return str(rev).strip()
                return "verified-native-ksm-app-owner"

            def _read_before_client_ids(target_uid: str) -> tuple[str, ...]:
                info_fn = getattr(ksm_mod.KSMCommand, "get_app_info", None)
                if not callable(info_fn):
                    raise CapabilityError(
                        reason=(
                            f"{AI_TOKEN_FAMILY}: KSM client operation requires native "
                            "KSMCommand.get_app_info readback"
                        ),
                        next_action="upgrade keepercommander and retry",
                    )
                before_raw = info_fn(params, target_uid)
                before_map = _extract_ksm_clients_strict(
                    before_raw, target_uid, label=AI_TOKEN_FAMILY
                )
                if not isinstance(before_map, Mapping):
                    raise UncertainWriteEffectError(
                        reason=(
                            f"{AI_TOKEN_FAMILY}: get_app_info returned missing or empty "
                            "application state"
                        ),
                        resource_type="ksm_client",
                        next_action="verify KSM client state via get_app_info before retrying",
                    )
                return tuple(before_map.keys())

            outcomes: list[ApplyOutcome] = []
            for change, app_uid, client_name, ttl_min, scopes in actionable:
                scope = startup_scope_from_params(params)
                if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                    _verify_ksm_app_owned(
                        params,
                        ksm_mod.KSMCommand,
                        app_uid,
                        label=AI_TOKEN_FAMILY,
                        require_command_identity=True,
                    )
                    before_ids = _read_before_client_ids(app_uid)
                    observed_rev = _app_observed_revision(app_uid)
                    intent = KsmClientMutateIntent(
                        action="add",
                        target_uid=app_uid,
                        count=1,
                        before_client_ids=before_ids,
                        client_name=client_name,
                        unlock_ip=False,
                        first_access_expire_on=ttl_min,
                        access_expire_in_min=ttl_min,
                        use_keyword_app_arg=True,
                        silent=True,
                        require_tokens=False,
                        family=AI_TOKEN_FAMILY,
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
                        entity_label="AI token KSM client",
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
                    execute_sealed_operation(
                        authority,
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        command_cls=ksm_mod.KSMCommand,
                        observed_revision=observed_rev,
                        readback=_readback_ai_token_app,
                        uid_ref=change.uid_ref or "",
                        resource_type="ai_capability_token",
                    )
                    native_op = "KSMCommand.add_client"
                else:
                    if not hasattr(ksm_mod.KSMCommand, "remove_client"):
                        raise CapabilityError(
                            reason=(
                                "ai-token.v1 DELETE requires KSMCommand.remove_client, "
                                "which is unavailable in this keepercommander version"
                            ),
                            next_action="upgrade keepercommander or remove the KSM client manually",
                        )
                    before_payload: Mapping[str, Any] = (
                        change.before if isinstance(change.before, Mapping) else {}
                    )
                    raw_cid = (
                        before_payload.get("client_id")
                        or before_payload.get("client_uid")
                        or client_name
                    )
                    _verify_ksm_app_owned(
                        params,
                        ksm_mod.KSMCommand,
                        app_uid,
                        label=AI_TOKEN_FAMILY,
                        require_command_identity=True,
                    )
                    before_ids = _read_before_client_ids(app_uid)
                    observed_rev = _app_observed_revision(app_uid)
                    intent = KsmClientMutateIntent(
                        action="remove",
                        target_uid=app_uid,
                        client_ids=(raw_cid,),
                        before_client_ids=before_ids,
                        force=True,
                        use_keyword_app_arg=True,
                        family=AI_TOKEN_FAMILY,
                    )
                    _verified, write_lease = acquire_write_lease(
                        [{"uid": app_uid, "title": app_uid}],
                        id_key=lambda item: str(item["uid"]),
                        name_key=lambda item: str(item["title"]),
                        action="delete",
                        tenant_id=scope.tenant_id,
                        mc_context_id=scope.mc_context_id,
                        resource_type="ksm_client",
                        observed_revision=observed_rev,
                        owner_proof=True,
                        target_id=app_uid,
                        entity_label="AI token KSM client",
                    )
                    authority = IntentAuthorityIssuer.issue_direct_cli(
                        intent,
                        canonical_bytes=json.dumps(
                            {
                                "action": "remove",
                                "target_uid": intent.target_uid,
                                "client_count": len(intent.client_ids),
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
                    execute_sealed_operation(
                        authority,
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        command_cls=ksm_mod.KSMCommand,
                        observed_revision=observed_rev,
                        readback=_readback_ai_token_app,
                        uid_ref=change.uid_ref or "",
                        resource_type="ai_capability_token",
                    )
                    native_op = "KSMCommand.remove_client"
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=app_uid,
                        action=change.kind.value,
                        details={
                            "dry_run": False,
                            "family": AI_TOKEN_FAMILY,
                            "native": native_op,
                            "ksm_app_uid": app_uid,
                            "client_name": client_name,
                            "ttl_minutes": ttl_min,
                            "scopes": scopes,
                        },
                    )
                )
            return outcomes
        except (CapabilityError, OwnershipError, PermissionError, TypeError, ValueError):
            raise
        except Exception as exc:  # noqa: BLE001
            known_secrets = extract_structured_secrets([(c.before, c.after) for c in plan.changes])
            clean_exc = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError(
                reason=f"ai-token.v1 KSM apply failed: {type(exc).__name__}: {clean_exc}",
                next_action="verify Commander login and KSM application write permissions",
            ) from exc

    def _endpoint(self, *, read: bool) -> str:
        return endpoint_from_env_or_override(
            read=read,
            family=AI_TOKEN_FAMILY,
            endpoint_base=self._endpoint_base,
            base_env="KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE",
            read_env="KEEPER_MANIFEST_KEEPER_AI_TOKEN_READ_ENDPOINT",
            write_env="KEEPER_MANIFEST_KEEPER_AI_TOKEN_WRITE_ENDPOINT",
            next_action=_NEXT_ACTION,
        )


def _order(manifest: AiTokenManifestV1) -> list[str]:
    return [f"{manifest.name}.{index}" for index, _token in enumerate(manifest.tokens)]


def _desired_config(manifest: AiTokenManifestV1) -> dict[str, Any]:
    data = manifest.model_dump(mode="json", exclude_none=True, by_alias=True)
    return {"tokens": data.get("tokens") or []}


__all__ = ["AI_TOKEN_FAMILY", "AiTokenProvider"]
