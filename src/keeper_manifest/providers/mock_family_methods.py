"""MockProvider family apply method mixin."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Protocol, cast

from keeper_manifest.core.interfaces import ApplyOutcome

try:
    from keeper_manifest.core.domains.ai.models_ai_agent import AI_AGENT_FAMILY
except ImportError:
    AI_AGENT_FAMILY = "ai-agent.v1"
try:
    from keeper_manifest.core.domains.vault.models_keeper_drive import KEEPER_DRIVE_FAMILY
except ImportError:
    KEEPER_DRIVE_FAMILY = "keeper-drive.v1"
try:
    from keeper_manifest.core.domains.ai.models_nhi import NHI_FAMILY
except ImportError:
    NHI_FAMILY = "nhi-agent.v1"
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.schema import TRUST_CHAIN_FAMILY
from keeper_manifest.providers import mock_apply_capabilities, mock_family_apply
from keeper_manifest.providers.mock_enterprise_msp import stable_mock_uid as _stable_uid
from keeper_manifest.providers.mock_family_state import retain_family_state


class _MockFamilyState(Protocol):
    _jit_bindings: dict[str, dict[str, Any]]
    _workflow_state: dict[str, dict[str, Any]]

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]: ...


def _state(provider: object) -> _MockFamilyState:
    return cast(_MockFamilyState, provider)


class MockFamilyApplyMixin:
    """Family apply methods backed by in-memory mock helper functions."""

    def apply_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-policy.v1`` rows to the in-memory record store."""

        return _state(self).apply_plan(plan, dry_run=dry_run)

    def jit_bindings_snapshot(self) -> dict[str, dict[str, Any]]:
        """In-memory JIT policy binding keyed by PAM ``uid_ref`` (mock only)."""
        return {key: deepcopy(val) for key, val in _state(self)._jit_bindings.items()}

    def apply_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``jit-access.v1`` apply by recording desired bindings in memory."""
        return mock_family_apply.apply_jit_plan(
            _state(self)._jit_bindings,
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    def apply_jit_access_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Compatibility alias for older JIT apply dispatch/tests."""
        return self.apply_jit_plan(plan, dry_run=dry_run)

    def apply_scim_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-scim.v1`` apply (offline; no live enterprise readback)."""
        return mock_family_apply.apply_scim_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    def apply_privileged_access_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``keeper-privileged-access.v1`` apply (offline stub)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    @retain_family_state("nhi-agent.v1")
    def apply_nhi_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate NHI capability manifest apply (offline stub for demos/tests)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family=NHI_FAMILY,
        )

    @retain_family_state("ai-agent.v1")
    def apply_ai_agent_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate AI capability manifest apply (offline stub for demos/tests)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family=AI_AGENT_FAMILY,
        )

    def apply_workflow_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-workflow.v1`` apply (offline stub - Commander 17.2.14+ required live)."""
        return mock_family_apply.apply_workflow_plan(
            _state(self)._workflow_state,
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    def apply_saas_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-saas-rotation.v1`` apply (offline stub - Commander 18.0.0+ required live)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-saas-rotation.v1",
        )

    def apply_secrets_sync_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-secrets-sync.v1`` apply (offline stub - Commander 18.0.5+ required live)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-secrets-sync.v1",
        )

    @retain_family_state("ai-act-profile.v1")
    def apply_ai_act_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``ai-act-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="ai-act-profile.v1",
        )

    @retain_family_state("keeper-ai-policy.v1")
    def apply_ai_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-ai-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-ai-policy.v1",
        )

    def apply_epm_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``epm-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="epm-policy.v1",
        )

    def apply_siem_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-siem.v1`` audit-alert apply (offline stub)."""
        return mock_apply_capabilities.apply_siem_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    @retain_family_state("ai-token.v1")
    def apply_ai_token_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``ai-token.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="ai-token.v1",
        )

    @retain_family_state("cmmc-profile.v1")
    def apply_cmmc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cmmc-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_mapping_report_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="cmmc-profile.v1",
        )

    @retain_family_state("dora-profile.v1")
    def apply_dora_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``dora-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_mapping_report_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="dora-profile.v1",
        )

    @retain_family_state("pqc-policy.v1")
    def apply_pqc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``pqc-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="pqc-policy.v1",
        )

    @retain_family_state("itsm-approval-gate.v1")
    def apply_itsm_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``itsm-approval-gate.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="itsm-approval-gate.v1",
        )

    @retain_family_state("slack-approval-gate.v1")
    def apply_slack_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``slack-approval-gate.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="slack-approval-gate.v1",
        )

    @retain_family_state("mcp-secrets-binding.v1")
    def apply_mcp_binding_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``mcp-secrets-binding.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="mcp-secrets-binding.v1",
        )

    @retain_family_state("agentic-skill-policy.v1")
    def apply_agentic_skill_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``agentic-skill-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_agent_policy_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="agentic-skill-policy.v1",
        )

    @retain_family_state("agent-memory-policy.v1")
    def apply_agent_memory_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``agent-memory-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_agent_policy_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="agent-memory-policy.v1",
        )

    @retain_family_state("mcp-server-allowlist.v1")
    def apply_mcp_allowlist_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``mcp-server-allowlist.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_agent_policy_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="mcp-server-allowlist.v1",
        )

    @retain_family_state("spiffe-binding.v1")
    def apply_spiffe_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``spiffe-binding.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="spiffe-binding.v1",
        )

    def apply_workflow_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``workflow-gate.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="workflow-gate.v1",
        )

    @retain_family_state("ai-agent-trust-chain.v1")
    def apply_trust_chain_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate agent trust-chain capability manifest apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family=TRUST_CHAIN_FAMILY,
        )

    def apply_connection_profile_m_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``pam-connection-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="pam-connection-profile.v1",
        )

    @retain_family_state("db-access-policy.v1")
    def apply_db_access_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``db-access-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="db-access-policy.v1",
        )

    def apply_gateway_ha_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``gateway-ha.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="gateway-ha.v1",
        )

    def apply_tunnel_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-tunnel.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-tunnel.v1",
        )

    @retain_family_state("pipeline-ephemeral-environment.v1")
    def apply_pipeline_env_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``pipeline-ephemeral-environment.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="pipeline-ephemeral-environment.v1",
        )

    @retain_family_state("cloud-jit.v1")
    def apply_cloud_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cloud-jit.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="cloud-jit.v1",
        )

    @retain_family_state("compliance-bundle.v1")
    def apply_compliance_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``compliance-bundle.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_compliance_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    @retain_family_state("cspm-remediation.v1")
    def apply_cspm_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cspm-remediation.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="cspm-remediation.v1",
        )

    @retain_family_state("continuous-evidence-stream.v1")
    def apply_evidence_stream_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``continuous-evidence-stream.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="continuous-evidence-stream.v1",
        )

    @retain_family_state("secret-scanner-bridge.v1")
    def apply_secret_scanner_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``secret-scanner-bridge.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="secret-scanner-bridge.v1",
        )

    def apply_keeper_drive_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate Keeper Drive capability manifest apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family=KEEPER_DRIVE_FAMILY,
        )

    @retain_family_state("keeper-agent-kit.v1")
    def apply_agent_kit_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-agent-kit.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-agent-kit.v1",
        )

    @retain_family_state("device-approval.v1")
    def apply_device_approval_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``device-approval.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_device_approval_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    @retain_family_state("keeper-automator.v1")
    def apply_automator_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate keeper-automator.v1 apply (offline stub)."""
        return mock_apply_capabilities.apply_automator_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    def apply_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``rotation-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="rotation-policy.v1",
        )

    def apply_events_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Mock stub - keeper-integrations-events.v1 provider wired but endpoint-unknown (REST env-driven)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-integrations-events.v1",
        )

    def apply_identity_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Mock stub - keeper-integrations-identity.v1 provider wired but endpoint-unknown (REST env-driven)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-integrations-identity.v1",
        )


__all__ = ["MockFamilyApplyMixin"]
