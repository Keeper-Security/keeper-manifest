"""Discovery mixin for workflow/EPM Commander handler."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _read_workflow_records,
)
from keeper_manifest.providers._commander_handlers.privileged_access import (
    discover_privileged_access as _privileged_discover_access,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_agent_kit_m as _bridge_discover_agent_kit_m,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_agent_memory_policy as _bridge_discover_agent_memory_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_agentic_skill_policy as _bridge_discover_agentic_skill_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_ai_agent as _bridge_discover_ai_agent,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_ai_policy as _bridge_discover_ai_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_ai_token as _bridge_discover_ai_token,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_cloud_jit as _bridge_discover_cloud_jit,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_cspm as _bridge_discover_cspm,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_db_access as _bridge_discover_db_access,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_itsm_gate as _bridge_discover_itsm_gate,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_mcp_allowlist as _bridge_discover_mcp_allowlist,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_mcp_binding as _bridge_discover_mcp_binding,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_nhi as _bridge_discover_nhi,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_pipeline_env as _bridge_discover_pipeline_env,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_pqc as _bridge_discover_pqc,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_secret_scanner as _bridge_discover_secret_scanner,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_slack_gate as _bridge_discover_slack_gate,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_spiffe as _bridge_discover_spiffe,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_trust_chain as _bridge_discover_trust_chain,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    discover_epm_policies as _epm_discover_policies,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    discover_jit_dag_settings as _jit_discover_dag_settings,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_saas import (
    discover_saas_rotation as _saas_discover_rotation,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_uss import (
    discover_secrets_sync as _uss_discover_secrets_sync,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    _workflow_gate_manifest_rows,
    _workflow_gate_record_uid,
    _workflow_manifest_record_uid,
    _workflow_manifest_rows,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    discover_connection_profile_m as _connection_discover_profile,
)


class _WorkflowEpmDiscoverMixin:
    """Discovery methods for WorkflowEpmHandler."""

    _discover: Any
    _with_keeper_session_refresh: Any
    _get_keeper_params: Any
    _ensure_commander_version: Any
    _get_workflow_apply_result: Any
    _get_manifest_source: Any

    def discover(self) -> list[Any]:
        """Satellite compat: provider.discover() → injected discover callable."""
        return self._discover()

    # ------------------------------------------------------------------ #
    # Discover helpers                                                     #
    # ------------------------------------------------------------------ #

    def discover_workflow_gates(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Read live workflow configs for record UIDs declared in ``workflow-gate.v1``."""
        record_uids: list[str] = []
        for row in _workflow_gate_manifest_rows(manifest_source):
            record_uid = _workflow_gate_record_uid(row)
            if record_uid and record_uid not in record_uids:
                record_uids.append(record_uid)
        if not record_uids:
            return {}

        return _read_workflow_records(
            self._with_keeper_session_refresh,
            self._get_keeper_params,
            record_uids=record_uids,
            params_override=params_override,
            resource_type="workflow_gate",
            failure_label="workflow-gate.v1",
            ensure_commander_version=self._ensure_commander_version,
        )

    def discover_workflows(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Read live workflow configs for record UIDs declared in ``keeper-workflow.v1``."""
        record_uids: list[str] = []
        for row in _workflow_manifest_rows(manifest_source):
            record_uid = _workflow_manifest_record_uid(row)
            if record_uid and record_uid not in record_uids:
                record_uids.append(record_uid)
        discovered = _read_workflow_records(
            self._with_keeper_session_refresh,
            self._get_keeper_params,
            record_uids=record_uids,
            params_override=params_override,
            resource_type="workflow_config",
            failure_label="keeper-workflow.v1",
            ensure_commander_version=self._ensure_commander_version,
        )
        cache = self._get_workflow_apply_result()
        if isinstance(cache, dict):
            for record_uid in record_uids:
                if record_uid in cache and record_uid not in discovered:
                    discovered[record_uid] = dict(cache[record_uid])
        return discovered

    def discover_privileged_access(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read privileged IdP users/groups for declared PAM configurations."""
        return _privileged_discover_access(
            self,
            manifest_source,
            params_override=params_override,
        )

    def discover_epm_policies(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read EPM policies via Commander PEDM and normalize for plan diffs."""
        return _epm_discover_policies(
            self,
            manifest_source,
            params_override=params_override,
        )

    def discover_epm_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_epm_policies for epm-policy.v1."""
        return self.discover_epm_policies(manifest_source)

    def discover_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_policies for keeper-policy.v1."""
        return self.discover_policies(manifest_source)

    def discover_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return live role enforcement flags keyed by role_id string."""
        _ = manifest_source
        try:
            params = self._get_keeper_params()
            from keeper_manifest.providers._commander_mixins._shared import (
                _hydrate_enterprise_session,
            )

            _hydrate_enterprise_session(params)
            enforcements = (getattr(params, "enterprise", None) or {}).get("role_enforcements", [])
        except Exception as exc:
            raise CapabilityError(
                reason=f"Commander policy discovery failed: {type(exc).__name__}: {exc}",
                next_action="run keeper login or provide a valid Commander/KSM login helper",
            ) from exc
        result: dict[str, Any] = {}
        for row in enforcements or []:
            role_id = row.get("role_id")
            flags = row.get("enforcements") or {}
            if role_id is not None:
                result[str(role_id)] = flags
        return result

    def discover_saas_rotation(self, manifest_source: Any) -> dict[str, Any]:
        """Return live SaaS rotation configs keyed by config_uid."""
        return _saas_discover_rotation(self, manifest_source)

    def discover_secrets_sync(self, manifest_source: Any) -> dict[str, Any]:
        """Return live Universal Secrets Sync configs keyed by network record UID."""
        return _uss_discover_secrets_sync(self, manifest_source)

    def discover_jit(self, manifest_source: Any) -> dict[str, Any]:
        """Discover live PAM JIT settings from PAM DAG when manifest_source has targets."""
        dag_settings = _jit_discover_dag_settings(self, manifest_source)
        if dag_settings is not None:
            return dag_settings
        raise CapabilityError(
            reason=(
                "jit-access discover requires Vendor PAM v0.2.0 JIT session list support "
                "(tracking: upstream-gap/jit-access). Commander currently has no "
                "`pam action jit --list` readback API."
            ),
            resource_type="jit-access.v1",
            next_action=("upgrade Commander/Vendor PAM once `pam action jit --list` is available"),
        )

    def discover_jit_access(self, manifest_source: Any) -> dict[str, Any]:
        """Discover live PAM JIT access policy sets from PAM DAG when manifest_source has targets."""
        dag_settings = _jit_discover_dag_settings(self, manifest_source)
        if dag_settings is not None:
            return dag_settings
        raise CapabilityError(
            reason=(
                "jit-access policy discover requires Vendor PAM v0.2.0 access-policy "
                "readback support (tracking: upstream-gap/jit-access). Commander "
                "currently has no `pam action jit-access` readback API."
            ),
            resource_type="jit-access.v1",
            next_action=("upgrade Commander/Vendor PAM once `pam action jit-access` is available"),
        )

    def discover_ai_agent(self, manifest_source: Any) -> dict[str, Any]:
        """Discover AI agent configurations from KSM/record_cache or raise when None."""
        discovered = _bridge_discover_ai_agent(self, manifest_source)
        if discovered is not None:
            return discovered
        raise CapabilityError(
            reason=(
                "ai-agent discover requires a Keeper AI Agent lifecycle API. "
                "Keeper NHI / AI governance roadmap work covers the target model; "
                "Commander 18.0.3 does not expose the declarative AI Agent readback API yet."
            ),
            resource_type="ai-agent.v1",
            next_action="track Keeper NHI / AI governance roadmap and recheck when the lifecycle writer ships",
        )

    def discover_nhi(self, manifest_source: Any) -> dict[str, Any]:
        """Discover NHI agent configurations from KSM/record_cache or raise when None."""
        discovered = _bridge_discover_nhi(self, manifest_source)
        if discovered is not None:
            return discovered
        raise CapabilityError(
            reason=(
                "nhi-agent discover requires a Keeper NHI PAM identity lifecycle API. "
                "Keeper NHI roadmap work covers inventory/governance, but Commander "
                "18.0.3 does not expose declarative NHI create/update/delete/readback yet."
            ),
            resource_type="nhi-agent.v1",
            next_action="track Keeper NHI roadmap and recheck when lifecycle/readback commands ship",
        )

    def discover_connection_profile_m(self, manifest_source: Any) -> dict[str, Any]:
        """Read manifest-scoped PAM connection settings from target resource records."""
        return _connection_discover_profile(self, manifest_source)

    def discover_ai_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read PAM DAG ``ai_settings`` for resources declared in ``keeper-ai-policy.v1``."""
        return _bridge_discover_ai_policy(self, manifest_source)

    def discover_ai_policy_configuration(self, manifest_source: Any = None) -> dict[str, Any]:
        """Compatibility alias for ``live_state`` discovery of ``keeper-ai-policy.v1``."""
        source = self._get_manifest_source() if manifest_source is None else manifest_source
        return self.discover_ai_policy(source)

    def discover_cloud_jit(self, manifest_source: Any) -> dict[str, Any]:
        """Read cloud JIT state via Commander privileged access / workflow discovery."""
        return _bridge_discover_cloud_jit(self, manifest_source)

    def discover_itsm_gate(self, manifest_source: Any) -> dict[str, Any]:
        """Read ITSM-gated PAM workflows."""
        return _bridge_discover_itsm_gate(self, manifest_source)

    def discover_slack_gate(self, manifest_source: Any) -> dict[str, Any]:
        """Read Slack-gated PAM workflows."""
        return _bridge_discover_slack_gate(self, manifest_source)

    def discover_db_access(self, manifest_source: Any) -> dict[str, Any]:
        """Read DB access policies from target database records."""
        return _bridge_discover_db_access(self, manifest_source)

    def discover_pipeline_env(self, manifest_source: Any) -> dict[str, Any]:
        """Read pipeline ephemeral environments."""
        return _bridge_discover_pipeline_env(self, manifest_source)

    def discover_mcp_binding(self, manifest_source: Any) -> dict[str, Any]:
        """Read MCP secrets bindings via KSM state."""
        return _bridge_discover_mcp_binding(self, manifest_source)

    def discover_spiffe(self, manifest_source: Any) -> dict[str, Any]:
        """Read SPIFFE workload bindings."""
        return _bridge_discover_spiffe(self, manifest_source)

    def discover_ai_token(self, manifest_source: Any) -> dict[str, Any]:
        """Read AI tokens from KSM/record_cache."""
        return _bridge_discover_ai_token(self, manifest_source)

    def discover_ai_token_configuration(self, manifest_source: Any = None) -> dict[str, Any]:
        """Compatibility alias for ``live_state`` discovery of ``ai-token.v1``."""
        source = self._get_manifest_source() if manifest_source is None else manifest_source
        return self.discover_ai_token(source)

    def discover_pqc(self, manifest_source: Any) -> dict[str, Any]:
        """Read PQC policies from record_cache."""
        return _bridge_discover_pqc(self, manifest_source)

    def discover_trust_chain(self, manifest_source: Any) -> dict[str, Any]:
        """Read AI agent trust chains from record_cache."""
        return _bridge_discover_trust_chain(self, manifest_source)

    def discover_cspm(self, manifest_source: Any) -> dict[str, Any]:
        """Read CSPM remediation policies from record_cache."""
        return _bridge_discover_cspm(self, manifest_source)

    def discover_secret_scanner(self, manifest_source: Any) -> dict[str, Any]:
        """Read secret scanner bridges from record_cache."""
        return _bridge_discover_secret_scanner(self, manifest_source)

    def discover_agent_kit_m(self, manifest_source: Any) -> dict[str, Any]:
        """Read Keeper Agent Kit definitions from record_cache."""
        return _bridge_discover_agent_kit_m(self, manifest_source)

    def discover_agentic_skill_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read agentic skill policies from record_cache."""
        return _bridge_discover_agentic_skill_policy(self, manifest_source)

    def discover_agent_memory_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read agent memory policies from record_cache."""
        return _bridge_discover_agent_memory_policy(self, manifest_source)

    def discover_mcp_allowlist(self, manifest_source: Any) -> dict[str, Any]:
        """Read MCP server allowlists from record_cache."""
        return _bridge_discover_mcp_allowlist(self, manifest_source)

    # ------------------------------------------------------------------ #
