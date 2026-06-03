"""REST-backed provider for ``keeper-ai-policy.v1``."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.ai_policy_diff import compute_ai_policy_diff
from keeper_manifest.core.models_ai_policy import AI_POLICY_FAMILY, AiPolicyManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers.rest_provider_base import (
    KeeperRestProvider,
    config_from_response,
    configuration_from_plan,
    endpoint_from_env_or_override,
    outcomes_from_plan,
    plan_has_mutations,
)

_BLOCKS = ("policies",)
_RESOURCE_TO_BLOCK = {"ai_session_policy": "policies"}
_NEXT_ACTION = (
    "Keeper needs to ship or document AI session-monitoring policy REST verbs; "
    "until then set KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE or the read/write endpoint "
    "overrides for a lab-proven API"
)


class AiPolicyProvider(KeeperRestProvider):
    """Plan/apply AI session monitoring policies through Keeper REST."""

    def __init__(self, *, endpoint_base: str | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._endpoint_base = endpoint_base

    def plan(self, manifest: AiPolicyManifestV1, *, allow_delete: bool = False) -> Plan:
        del allow_delete
        self._last_desired_config = _desired_config(manifest)
        live = self.discover_ai_policy_configuration()
        changes = compute_ai_policy_diff(
            manifest,
            live if live.get("policies") else None,
            manifest_name=self._manifest_name or manifest.name,
        )
        return build_plan(self._manifest_name or manifest.name, changes, _order(manifest))

    def apply(self, manifest: AiPolicyManifestV1, *, dry_run: bool = False) -> list[Any]:
        return self.apply_ai_policy_plan(self.plan(manifest), dry_run=dry_run)

    def discover_ai_policy_configuration(self) -> dict[str, Any]:
        # ENDPOINT-UNKNOWN: no dedicated Keeper AI session-policy REST readback
        # API is confirmed. The path is override-driven.
        endpoint = self._endpoint(read=True)
        response = self._rest_post(endpoint, {"method": "GET", "family": AI_POLICY_FAMILY})
        return config_from_response(response, blocks=_BLOCKS)

    def apply_ai_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[Any]:
        if dry_run or not plan_has_mutations(plan):
            return outcomes_from_plan(plan, dry_run=dry_run, family=AI_POLICY_FAMILY)
        # ENDPOINT-UNKNOWN: see discover_ai_policy_configuration.
        endpoint = self._endpoint(read=False)
        config = getattr(
            self,
            "_last_desired_config",
            configuration_from_plan(plan, resource_to_block=_RESOURCE_TO_BLOCK),
        )
        self._rest_post(
            endpoint,
            {"method": "PUT", "family": AI_POLICY_FAMILY, "configuration": config},
        )
        return outcomes_from_plan(plan, dry_run=dry_run, family=AI_POLICY_FAMILY, endpoint=endpoint)

    def _endpoint(self, *, read: bool) -> str:
        return endpoint_from_env_or_override(
            read=read,
            family=AI_POLICY_FAMILY,
            endpoint_base=self._endpoint_base,
            base_env="KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE",
            read_env="KEEPER_MANIFEST_KEEPER_AI_POLICY_READ_ENDPOINT",
            write_env="KEEPER_MANIFEST_KEEPER_AI_POLICY_WRITE_ENDPOINT",
            next_action=_NEXT_ACTION,
        )


def _order(manifest: AiPolicyManifestV1) -> list[str]:
    return [f"{manifest.name}.{index}" for index, _policy in enumerate(manifest.policies)]


def _desired_config(manifest: AiPolicyManifestV1) -> dict[str, Any]:
    data = manifest.model_dump(mode="json", exclude_none=True, by_alias=True)
    return {"policies": data.get("policies") or []}


__all__ = ["AiPolicyProvider"]
