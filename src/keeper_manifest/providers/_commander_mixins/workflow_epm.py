"""Mixin wrapper - workflow_epm resource family of _WorkflowEpmMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.workflow_epm`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (all public,
preserving the characterization surface) and wires the handler with
provider-bound callables so monkeypatched provider methods keep working.

``_ensure_keepercommander_version_for_apply`` is exposed as a module-level
name so existing test monkeypatches continue to work:

* ``monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", ...)``

Private implementation module. Not a public API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
from keeper_manifest.providers._commander_handlers.workflow_epm import (
    WorkflowEpmHandler,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,  # noqa: F401 - tests monkeypatch workflow_epm._ensure_keepercommander_version_for_apply
)

if TYPE_CHECKING:
    pass


class _WorkflowEpmMixin:
    """Method carrier - workflow_epm resource family (delegates to WorkflowEpmHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _manifest_source: dict[str, Any]
        _workflow_apply_result: dict[str, Any] | None

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        def discover(self) -> list[LiveRecord]: ...
        # Cross-mixin methods (enterprise)
        def _apply_role_enforcements(self, *a: Any, **kw: Any) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _workflow_epm_handler(self) -> WorkflowEpmHandler:
        """Build a WorkflowEpmHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.

        ``ensure_commander_version`` is resolved through the mixin module's
        ``_ensure_keepercommander_version_for_apply`` name so that
        ``monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", ...)``
        keeps working in tests.
        """
        import keeper_manifest.providers._commander_mixins.workflow_epm as _self_module  # noqa: PLC0415

        return bind_provider_overrides(
            WorkflowEpmHandler(
                get_keeper_params=lambda: self._get_keeper_params(),
                with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
                get_manifest_source=lambda: getattr(self, "_manifest_source", None),
                get_workflow_apply_result=lambda: getattr(self, "_workflow_apply_result", None),
                set_workflow_apply_result=lambda cache: setattr(
                    self, "_workflow_apply_result", cache
                ),
                discover=lambda: self.discover(),
                apply_role_enforcements=lambda *a, **kw: self._apply_role_enforcements(*a, **kw),
                ensure_commander_version=(
                    lambda: _self_module._ensure_keepercommander_version_for_apply()
                ),
                get_folder_uid=lambda: getattr(self, "_folder_uid", None),
                get_policy_manifest_name=lambda: getattr(self, "_policy_manifest_name", None),
                get_manifest_name=lambda: getattr(self, "_manifest_name", None),
                run_cmd=lambda args: self._run_cmd(args),  # type: ignore[attr-defined]
                ensure_vault_synced=lambda params=None, force=False: (
                    self._ensure_vault_synced(params, force=force)  # type: ignore[attr-defined]
                    if hasattr(self, "_ensure_vault_synced")
                    else None
                ),
                ensure_enterprise_queried=lambda params=None, force=False: (
                    self._ensure_enterprise_queried(params, force=force)  # type: ignore[attr-defined]
                    if hasattr(self, "_ensure_enterprise_queried")
                    else None
                ),
                with_mc_context=(
                    (lambda mc, fn: self._with_mc_context(mc, fn))  # type: ignore[attr-defined]
                    if hasattr(self, "_with_mc_context")
                    else None
                ),
            ),
            self,
            _WorkflowEpmMixin,
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def discover_workflow_gates(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Read live workflow configs for record UIDs declared in ``workflow-gate.v1``."""
        return self._workflow_epm_handler().discover_workflow_gates(
            manifest_source, params_override
        )

    def discover_workflows(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Read live workflow configs for record UIDs declared in ``keeper-workflow.v1``."""
        return self._workflow_epm_handler().discover_workflows(manifest_source, params_override)

    def discover_privileged_access(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read privileged IdP users/groups for declared PAM configurations."""
        return self._workflow_epm_handler().discover_privileged_access(
            manifest_source, params_override
        )

    def discover_epm_policies(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read EPM policies via Commander PEDM and normalize for plan diffs."""
        return self._workflow_epm_handler().discover_epm_policies(manifest_source, params_override)

    def apply_workflow_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-workflow.v1`` rows through Commander ``pam workflow`` verbs."""
        return self._workflow_epm_handler().apply_workflow_plan(plan, dry_run=dry_run)

    def apply_workflow_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``workflow-gate.v1`` rows through Commander ``pam workflow`` verbs."""
        return self._workflow_epm_handler().apply_workflow_gate_plan(plan, dry_run=dry_run)

    def apply_connection_profile_m_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``pam-connection-profile.v1`` rows through Commander connection edit."""
        return self._workflow_epm_handler().apply_connection_profile_m_plan(plan, dry_run=dry_run)

    def discover_connection_profile_m(self, manifest_source: Any) -> dict[str, Any]:
        """Read manifest-scoped PAM connection settings from target resource records."""
        return self._workflow_epm_handler().discover_connection_profile_m(manifest_source)

    def apply_saas_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-saas-rotation.v1`` rows through Commander ``pam action saas``."""
        return self._workflow_epm_handler().apply_saas_rotation_plan(plan, dry_run=dry_run)

    def apply_secrets_sync_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-secrets-sync.v1`` rows through Commander ``pam universal-sync-config``."""
        return self._workflow_epm_handler().apply_secrets_sync_plan(plan, dry_run=dry_run)

    def discover_epm_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_epm_policies for epm-policy.v1."""
        return self._workflow_epm_handler().discover_epm_policy(manifest_source)

    def apply_epm_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``epm-policy.v1`` / policy rows from ``keeper-epm.v1`` through PEDM."""
        return self._workflow_epm_handler().apply_epm_policy_plan(plan, dry_run=dry_run)

    def discover_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_policies for keeper-policy.v1."""
        return self._workflow_epm_handler().discover_policy(manifest_source)

    def apply_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-policy.v1`` rows through enterprise role enforcements."""
        return self._workflow_epm_handler().apply_policy_plan(plan, dry_run=dry_run)

    def discover_jit(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Discover live PAM JIT sessions once Commander exposes the upstream API."""
        return self._workflow_epm_handler().discover_jit(manifest_source)

    def discover_jit_access(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Discover live PAM JIT access policy sets once Commander exposes the API."""
        return self._workflow_epm_handler().discover_jit_access(manifest_source)

    def apply_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Backward-compatible alias for ``jit-access.v1`` apply dispatch."""
        return self._workflow_epm_handler().apply_jit_plan(plan, dry_run=dry_run)

    def apply_jit_access_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply ``jit-access.v1`` via the current PAM workflow workaround."""
        return self._workflow_epm_handler().apply_jit_access_plan(plan, dry_run=dry_run)

    def _apply_jit_workflow_gate(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        self._workflow_epm_handler()._apply_jit_workflow_gate(
            change, dry_run, command_classes, outcomes
        )

    def _apply_jit_user_provision(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        self._workflow_epm_handler()._apply_jit_user_provision(
            change, dry_run, command_classes, outcomes
        )

    def _apply_jit_user_deprovision(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        self._workflow_epm_handler()._apply_jit_user_deprovision(
            change, dry_run, command_classes, outcomes
        )

    def _apply_jit_release_rotation(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        self._workflow_epm_handler()._apply_jit_release_rotation(
            change, dry_run, command_classes, outcomes
        )

    def apply_privileged_access_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply keeper-privileged-access.v1 rows via Commander pam access verbs."""
        return self._workflow_epm_handler().apply_privileged_access_plan(plan, dry_run=dry_run)

    def _apply_privileged_user(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        self._workflow_epm_handler()._apply_privileged_user(
            change, dry_run, command_classes, outcomes
        )

    def _apply_privileged_group_membership(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        self._workflow_epm_handler()._apply_privileged_group_membership(
            change, dry_run, command_classes, outcomes
        )

    def _manifest_source_is_ai_agent(self, plan: object) -> bool:
        """True when ``manifest_source`` declares the AI capability manifest schema."""
        return self._workflow_epm_handler()._manifest_source_is_ai_agent(plan)

    def _manifest_source_is_nhi(self, plan: object) -> bool:
        """True when ``manifest_source`` declares the NHI capability manifest schema."""
        return self._workflow_epm_handler()._manifest_source_is_nhi(plan)

    def discover_ai_agent(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Discover AI agent configurations once Commander exposes the AI Agent API."""
        return self._workflow_epm_handler().discover_ai_agent(manifest_source)

    def apply_ai_agent_plan(self, _plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Raise until the NHI / AI identity Commander surface GA (no declarative hooks yet)."""
        return self._workflow_epm_handler().apply_ai_agent_plan(_plan, dry_run=dry_run)

    def discover_nhi(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Discover NHI agent configurations once Commander exposes the NHI API."""
        return self._workflow_epm_handler().discover_nhi(manifest_source)

    def apply_nhi_plan(self, _plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Raise until NHI declarative Commander hooks GA (upstream product dependency)."""
        return self._workflow_epm_handler().apply_nhi_plan(_plan, dry_run=dry_run)

    def discover_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return live role enforcement flags keyed by role_id string."""
        return self._workflow_epm_handler().discover_policies(manifest_source)

    def discover_saas_rotation(self, manifest_source: Any) -> dict[str, Any]:
        """Return live SaaS rotation configs keyed by config_uid."""
        return self._workflow_epm_handler().discover_saas_rotation(manifest_source)

    def discover_secrets_sync(self, manifest_source: Any) -> dict[str, Any]:
        """Return live Universal Secrets Sync configs keyed by network record UID."""
        return self._workflow_epm_handler().discover_secrets_sync(manifest_source)

    def discover_ai_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read PAM DAG ``ai_settings`` for resources declared in ``keeper-ai-policy.v1``."""
        return self._workflow_epm_handler().discover_ai_policy(manifest_source)

    def discover_ai_policy_configuration(self, manifest_source: Any = None) -> dict[str, Any]:
        """Read PAM DAG ``ai_settings`` for ``live_state`` discovery."""
        return self._workflow_epm_handler().discover_ai_policy_configuration(manifest_source)

    def apply_ai_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-ai-policy.v1`` rows to PAM DAG via ``keeper_ai_settings``."""
        return self._workflow_epm_handler().apply_ai_policy_plan(plan, dry_run=dry_run)

    def discover_cloud_jit(self, manifest_source: Any) -> dict[str, Any]:
        """Read cloud JIT state via Commander privileged access / workflow discovery."""
        return self._workflow_epm_handler().discover_cloud_jit(manifest_source)

    def apply_cloud_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``cloud-jit.v1`` policies via PAM privileged access + workflow gates."""
        return self._workflow_epm_handler().apply_cloud_jit_plan(plan, dry_run=dry_run)

    def discover_itsm_gate(self, manifest_source: Any) -> dict[str, Any]:
        """Read ITSM-gated PAM workflows."""
        return self._workflow_epm_handler().discover_itsm_gate(manifest_source)

    def apply_itsm_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``itsm-approval-gate.v1`` via Commander ``pam workflow`` with ``require_ticket``."""
        return self._workflow_epm_handler().apply_itsm_gate_plan(plan, dry_run=dry_run)

    def discover_slack_gate(self, manifest_source: Any) -> dict[str, Any]:
        """Read Slack-gated PAM workflows."""
        return self._workflow_epm_handler().discover_slack_gate(manifest_source)

    def apply_slack_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``slack-approval-gate.v1`` via Commander ``pam workflow`` + ``AuditAlertAddCommand``."""
        return self._workflow_epm_handler().apply_slack_gate_plan(plan, dry_run=dry_run)

    def discover_db_access(self, manifest_source: Any) -> dict[str, Any]:
        """Read DB access policies from target database records."""
        return self._workflow_epm_handler().discover_db_access(manifest_source)

    def apply_db_access_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``db-access-policy.v1`` via ``PAMConnectionEditCommand`` and ``pam workflow``."""
        return self._workflow_epm_handler().apply_db_access_plan(plan, dry_run=dry_run)

    def discover_pipeline_env(self, manifest_source: Any) -> dict[str, Any]:
        """Read pipeline ephemeral environments."""
        return self._workflow_epm_handler().discover_pipeline_env(manifest_source)

    def apply_pipeline_env_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``pipeline-ephemeral-environment.v1`` via KSM client token + PAM workflow."""
        return self._workflow_epm_handler().apply_pipeline_env_plan(plan, dry_run=dry_run)

    def discover_mcp_binding(self, manifest_source: Any) -> dict[str, Any]:
        """Read MCP secrets bindings via KSM state."""
        return self._workflow_epm_handler().discover_mcp_binding(manifest_source)

    def apply_mcp_binding_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``mcp-secrets-binding.v1`` via ``KSMCommand.add_app_share`` / ``remove_share``."""
        return self._workflow_epm_handler().apply_mcp_binding_plan(plan, dry_run=dry_run)

    def discover_spiffe(self, manifest_source: Any) -> dict[str, Any]:
        """Read SPIFFE workload bindings."""
        return self._workflow_epm_handler().discover_spiffe(manifest_source)

    def apply_spiffe_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``spiffe-binding.v1`` workload bindings via KSM client registration."""
        return self._workflow_epm_handler().apply_spiffe_plan(plan, dry_run=dry_run)

    def discover_ai_token(self, manifest_source: Any) -> dict[str, Any]:
        """Read AI tokens from KSM/record_cache."""
        return self._workflow_epm_handler().discover_ai_token(manifest_source)

    def discover_ai_token_configuration(self, manifest_source: Any = None) -> dict[str, Any]:
        """Read AI tokens for ``live_state`` discovery."""
        return self._workflow_epm_handler().discover_ai_token_configuration(manifest_source)

    def apply_ai_token_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``ai-token.v1`` via KSM client token registration."""
        return self._workflow_epm_handler().apply_ai_token_plan(plan, dry_run=dry_run)

    def discover_pqc(self, manifest_source: Any) -> dict[str, Any]:
        """Read PQC policies from record_cache."""
        return self._workflow_epm_handler().discover_pqc(manifest_source)

    def apply_pqc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``pqc-policy.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_pqc_plan(plan, dry_run=dry_run)

    def discover_trust_chain(self, manifest_source: Any) -> dict[str, Any]:
        """Read AI agent trust chains from record_cache."""
        return self._workflow_epm_handler().discover_trust_chain(manifest_source)

    def apply_trust_chain_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``ai-agent-trust-chain.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_trust_chain_plan(plan, dry_run=dry_run)

    def discover_cspm(self, manifest_source: Any) -> dict[str, Any]:
        """Read CSPM remediation policies from record_cache."""
        return self._workflow_epm_handler().discover_cspm(manifest_source)

    def apply_cspm_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``cspm-remediation.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_cspm_plan(plan, dry_run=dry_run)

    def discover_secret_scanner(self, manifest_source: Any) -> dict[str, Any]:
        """Read secret scanner bridges from record_cache."""
        return self._workflow_epm_handler().discover_secret_scanner(manifest_source)

    def apply_secret_scanner_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``secret-scanner-bridge.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_secret_scanner_plan(plan, dry_run=dry_run)

    def discover_agent_kit_m(self, manifest_source: Any) -> dict[str, Any]:
        """Read Keeper Agent Kit definitions from record_cache."""
        return self._workflow_epm_handler().discover_agent_kit_m(manifest_source)

    def apply_agent_kit_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-agent-kit.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_agent_kit_m_plan(plan, dry_run=dry_run)

    def discover_agentic_skill_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read agentic skill policies from record_cache."""
        return self._workflow_epm_handler().discover_agentic_skill_policy(manifest_source)

    def apply_agentic_skill_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``agentic-skill-policy.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_agentic_skill_policy_plan(plan, dry_run=dry_run)

    def discover_agent_memory_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read agent memory policies from record_cache."""
        return self._workflow_epm_handler().discover_agent_memory_policy(manifest_source)

    def apply_agent_memory_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``agent-memory-policy.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_agent_memory_policy_plan(plan, dry_run=dry_run)

    def discover_mcp_allowlist(self, manifest_source: Any) -> dict[str, Any]:
        """Read MCP server allowlists from record_cache."""
        return self._workflow_epm_handler().discover_mcp_allowlist(manifest_source)

    def apply_mcp_allowlist_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``mcp-server-allowlist.v1`` via Commander bridge."""
        return self._workflow_epm_handler().apply_mcp_allowlist_plan(plan, dry_run=dry_run)


__all__ = [
    "WorkflowEpmHandler",
    "_WorkflowEpmMixin",
    "_ensure_keepercommander_version_for_apply",
]
