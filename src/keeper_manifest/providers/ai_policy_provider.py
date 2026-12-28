"""REST-backed provider for ``keeper-ai-policy.v1``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.ai.ai_policy_diff import compute_ai_policy_diff
from keeper_manifest.core.domains.ai.models_ai_policy import AI_POLICY_FAMILY, AiPolicyManifestV1
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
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
        try:
            endpoint = self._endpoint(read=True)
        except CapabilityError:
            dag_cfg = self._discover_pam_dag_ai_policies()
            if dag_cfg is not None:
                return dag_cfg
            raise
        response = self._rest_post(endpoint, {"method": "GET", "family": AI_POLICY_FAMILY})
        return config_from_response(response, blocks=_BLOCKS)

    def apply_ai_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[Any]:
        if dry_run or not plan_has_mutations(plan):
            return outcomes_from_plan(plan, dry_run=dry_run, family=AI_POLICY_FAMILY)
        try:
            endpoint = self._endpoint(read=False)
        except CapabilityError:
            dag_outcomes = self._apply_pam_dag_ai_policy_plan(plan)
            if dag_outcomes is not None:
                return dag_outcomes
            raise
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

    def _discover_pam_dag_ai_policies(self) -> dict[str, Any] | None:
        desired = getattr(self, "_last_desired_config", None) or self._manifest_source
        if not isinstance(desired, Mapping):
            return None
        policies = desired.get("policies") or []
        if not isinstance(policies, list) or not policies:
            return None
        targets: list[tuple[Mapping[str, Any], str, str]] = []
        for pol in policies:
            if not isinstance(pol, Mapping):
                continue
            res_uid, cfg_uid = _extract_dag_target(pol)
            if res_uid and cfg_uid:
                targets.append((pol, res_uid, cfg_uid))
        if not targets:
            return None
        try:
            from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                import_commander_module,
            )

            keeper_ai_settings = import_commander_module(
                "keepercommander.commands.pam_import.keeper_ai_settings"
            )
        except ImportError:
            return None
        try:
            params = self._get_keeper_params()
            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)
            live_policies: list[dict[str, Any]] = []
            for pol, res_uid, cfg_uid in targets:
                settings = keeper_ai_settings.get_resource_keeper_ai_settings(
                    params, res_uid, cfg_uid
                )
                if isinstance(settings, Mapping) and settings:
                    merged = dict(pol)
                    merged.update(settings)
                    live_policies.append(merged)
            return {"policies": live_policies}
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(
                None, str(exc), extra_secrets=extract_structured_secrets(desired)
            )
            raise CapabilityError(
                reason=(
                    f"keeper-ai-policy.v1 PAM DAG discovery failed: "
                    f"{type(exc).__name__}: {clean_exc}"
                ),
                next_action="verify Commander login and PAM configuration/resource access",
            ) from exc

    def _apply_pam_dag_ai_policy_plan(self, plan: Plan) -> list[ApplyOutcome] | None:
        actionable: list[tuple[Any, str, str, dict[str, Any]]] = []
        for change in plan.changes:
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                continue
            payload = change.after if change.kind is not ChangeKind.DELETE else change.before
            if not isinstance(payload, Mapping):
                return None
            res_uid, cfg_uid = _extract_dag_target(payload)
            if not (res_uid and cfg_uid):
                return None
            ai_dict = _extract_ai_settings_dict(payload)
            actionable.append((change, res_uid, cfg_uid, ai_dict))
        if not actionable:
            return None
        try:
            from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                import_commander_module,
            )

            keeper_ai_settings = import_commander_module(
                "keepercommander.commands.pam_import.keeper_ai_settings"
            )
        except ImportError:
            return None
        try:
            params = self._get_keeper_params()
            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)
            outcomes: list[ApplyOutcome] = []
            for change, res_uid, cfg_uid, ai_dict in actionable:
                if change.kind is ChangeKind.DELETE:
                    keeper_ai_settings.remove_resource_keeper_ai_settings(params, res_uid, cfg_uid)
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=res_uid,
                            action="delete",
                            details={
                                "dry_run": False,
                                "family": AI_POLICY_FAMILY,
                                "native": "keeper_ai_settings.remove_resource_keeper_ai_settings",
                                "resource_uid": res_uid,
                                "config_uid": cfg_uid,
                            },
                        )
                    )
                else:
                    keeper_ai_settings.set_resource_keeper_ai_settings(
                        params, res_uid, cfg_uid, ai_dict
                    )
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=res_uid,
                            action=change.kind.value,
                            details={
                                "dry_run": False,
                                "family": AI_POLICY_FAMILY,
                                "native": "keeper_ai_settings.set_resource_keeper_ai_settings",
                                "resource_uid": res_uid,
                                "config_uid": cfg_uid,
                                "ai_settings": ai_dict,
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
                reason=(
                    f"keeper-ai-policy.v1 PAM DAG apply failed: {type(exc).__name__}: {clean_exc}"
                ),
                next_action="verify Commander login and PAM configuration write permissions",
            ) from exc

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


def _clean_ref(raw: Any) -> str:
    text = str(raw or "").strip()
    for prefix in ("keeper-vault:records:", "pam-environment:pam_configurations:"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    return text


def _extract_dag_target(policy: Mapping[str, Any]) -> tuple[str, str]:
    res_raw = (
        policy.get("resource_uid")
        or policy.get("resource_uid_ref")
        or policy.get("record_uid")
        or policy.get("record_uid_ref")
    )
    cfg_raw = (
        policy.get("config_uid")
        or policy.get("pam_config_uid")
        or policy.get("pam_configuration_uid_ref")
        or policy.get("configuration_uid")
    )
    return (_clean_ref(res_raw), _clean_ref(cfg_raw))


def _extract_ai_settings_dict(policy: Mapping[str, Any]) -> dict[str, Any]:
    explicit = policy.get("ai_settings")
    if isinstance(explicit, Mapping):
        return dict(explicit)
    out: dict[str, Any] = {
        "enabled": bool(policy.get("enabled", True)),
        "recording_required": bool(policy.get("recording_required", False)),
    }
    for key in (
        "session_terminate",
        "anomaly_threshold",
        "baseline_window_days",
        "alert_channels",
        "blocked_commands",
    ):
        if key in policy and policy[key] is not None:
            out[key] = policy[key]
    return out


__all__ = ["AiPolicyProvider"]
