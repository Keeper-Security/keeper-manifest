"""REST-backed provider for ``ai-token.v1``."""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.ai_token_diff import compute_ai_token_diff
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_vault_session_synced,
    _is_live_commander_params,
)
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
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")
            params = self._get_keeper_params()
            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)
            outcomes: list[ApplyOutcome] = []
            for change, app_uid, client_name, ttl_min, scopes in actionable:
                if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=client_name,
                        unlock_ip=False,
                        first_access_expire_on=ttl_min,
                        access_expire_in_min=ttl_min,
                        count=1,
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
                    ksm_mod.KSMCommand.remove_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_names_and_hashes=[client_name],
                        force=True,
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
        except CapabilityError:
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
