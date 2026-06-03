"""In-memory provider. Deterministic, zero-I/O, used by tests and dry runs.

State is kept in ``self._records``, keyed by the generated keeper_uid. Each
record carries an ownership marker so later runs see themselves as managed.
"""

from __future__ import annotations

import uuid
from copy import deepcopy
from dataclasses import replace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    encode_marker,
    serialize_marker,
    utc_timestamp,
)

try:
    from keeper_manifest.core.models_ai_agent import AI_AGENT_FAMILY
except ImportError:
    AI_AGENT_FAMILY = "ai-agent.v1"
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1

try:
    from keeper_manifest.core.models_keeper_drive import KEEPER_DRIVE_FAMILY
except ImportError:
    KEEPER_DRIVE_FAMILY = "keeper-drive.v1"
from keeper_manifest.core.models_msp import managed_company_marker

try:
    from keeper_manifest.core.models_nhi import NHI_FAMILY
except ImportError:
    NHI_FAMILY = "nhi-agent.v1"
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.schema import TRUST_CHAIN_FAMILY
from keeper_manifest.providers import mock_apply_capabilities, mock_family_apply, mock_record_apply
from keeper_manifest.providers.mock_ksm import KsmMockProvider

_MANAGED_COMPANY_RESOURCE = "managed_company"
_ENTERPRISE_BLOCKS = ("nodes", "users", "roles", "teams", "enforcements", "aliases")
_ENTERPRISE_BLOCK_BY_RESOURCE = {
    "enterprise_node": "nodes",
    "enterprise_user": "users",
    "enterprise_role": "roles",
    "enterprise_team": "teams",
    "enterprise_enforcement": "enforcements",
    "enterprise_alias": "aliases",
}
_ENTERPRISE_RESOURCE_BY_BLOCK = {
    block: resource for resource, block in _ENTERPRISE_BLOCK_BY_RESOURCE.items()
}
_KSM_BLOCKS = ("apps", "tokens", "clients", "record_shares", "config_outputs")
_KSM_BLOCK_BY_RESOURCE = {
    "ksm_app": "apps",
    "ksm_token": "tokens",
    "ksm_client": "clients",
    "ksm_record_share": "record_shares",
    "ksm_config_output": "config_outputs",
}
_KSM_RESOURCE_BY_BLOCK = {block: resource for resource, block in _KSM_BLOCK_BY_RESOURCE.items()}


class MockProvider(Provider):
    """In-memory provider suitable for tests and offline demos."""

    def __init__(
        self,
        manifest_name: str | None = None,
        *,
        pam_manifest_source: dict[str, Any] | None = None,
    ) -> None:
        self._records: dict[str, LiveRecord] = {}
        self._managed_companies: dict[str, dict[str, Any]] = {}
        self._managed_company_markers: dict[str, dict[str, str]] = {}
        self._enterprise_state: dict[str, dict[str, dict[str, Any]]] = {
            block: {} for block in _ENTERPRISE_BLOCKS
        }
        self._enterprise_markers: dict[str, dict[str, Any]] = {}
        self._governance_transfers: dict[str, dict[str, Any]] = {}
        self._manifest_name = manifest_name
        self._jit_bindings: dict[str, dict[str, Any]] = {}
        self._workflow_state: dict[str, dict[str, Any]] = {}
        self._pam_manifest_source = pam_manifest_source

    # ------------------------------------------------------------------
    # Provider protocol

    def discover(self) -> list[LiveRecord]:
        return list(self._records.values())

    def discover_workflow_gates(
        self,
        manifest_source: Any,  # noqa: ARG002 - mock provider has no live workflow service
        params_override: Any | None = None,  # noqa: ARG002 - Commander-only hook
    ) -> dict[str, dict[str, Any]]:
        return {}

    def discover_workflows(
        self,
        manifest_source: Any,  # noqa: ARG002 - mock provider uses in-memory workflow state
        params_override: Any | None = None,  # noqa: ARG002 - Commander-only hook
    ) -> dict[str, dict[str, Any]]:
        return deepcopy(self._workflow_state)

    def restamp_managed_manifest_name(self, manifest_name: str) -> None:
        """Rewrite ``manifest`` in ownership markers on all vault rows Mock manages.

        The vault orphan classifier skips managed records whose ``manifest`` tag
        does not match the *current* manifest file stem before deciding whether
        a missing desired row constitutes a DELETE. After ``--state-from`` seeds
        the mock provider from a different YAML name, callers re-stamp tags so a
        follow-on plan against the target manifest sees prior creates as eligible
        DELETE rows instead of drifting foreign-managed orphans.
        """
        from keeper_manifest.core.metadata import (  # noqa: PLC0415
            MANAGER_NAME,
            MARKER_FIELD_LABEL,
            serialize_marker,
            utc_timestamp,
        )

        updated: dict[str, LiveRecord] = {}
        for key, live in self._records.items():
            marker = dict(live.marker or {})
            if marker.get("manager") != MANAGER_NAME:
                updated[key] = live
                continue
            merged_marker = {
                **marker,
                "manifest": manifest_name,
                "last_applied_at": utc_timestamp(),
            }
            payload = deepcopy(live.payload)
            custom_fields = dict(payload.get("custom_fields") or {})
            custom_fields[MARKER_FIELD_LABEL] = serialize_marker(merged_marker)
            payload["custom_fields"] = custom_fields
            updated[key] = replace(
                live,
                marker=merged_marker,
                payload=payload,
            )
        self._records = updated

    def unsupported_capabilities(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """Mock fiat: every schema-valid manifest is supported.

        The in-memory provider doesn't actually drive rotation/JIT/etc, it
        just stores payloads — so from the operator's perspective there's
        nothing the mock refuses that the schema allows. Real providers
        override this (see :class:`CommanderCliProvider`).
        """
        return []

    def check_tenant_bindings(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """In-memory provider has no tenant to bind against — always [].

        Real providers override this with gateway / pam_configuration /
        shared-folder existence checks; see
        :meth:`CommanderCliProvider.check_tenant_bindings`.
        """
        return []

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return mock_record_apply.apply_plan_to_records(
            self._records,
            plan,
            dry_run=dry_run,
            pam_manifest_source=self._pam_manifest_source,
            discover=self.discover,
        )

    def apply_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-policy.v1`` rows to the in-memory record store."""

        return self.apply_plan(plan, dry_run=dry_run)

    def jit_bindings_snapshot(self) -> dict[str, dict[str, Any]]:
        """In-memory JIT policy binding keyed by PAM ``uid_ref`` (mock only)."""
        return {key: deepcopy(val) for key, val in self._jit_bindings.items()}

    def apply_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``jit-access.v1`` apply by recording desired bindings in memory."""
        return mock_family_apply.apply_jit_plan(
            self._jit_bindings,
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

    def apply_nhi_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate NHI capability manifest apply (offline stub for demos/tests)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family=NHI_FAMILY,
        )

    def apply_ai_agent_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate AI capability manifest apply (offline stub for demos/tests)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family=AI_AGENT_FAMILY,
        )

    def apply_workflow_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-workflow.v1`` apply (offline stub — Commander 17.2.14+ required live)."""
        return mock_family_apply.apply_workflow_plan(
            self._workflow_state,
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    def apply_saas_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-saas-rotation.v1`` apply (offline stub — Commander 18.0.0+ required live)."""
        return mock_family_apply.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-saas-rotation.v1",
        )

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        """Return raw MSP managed-company rows sorted by case-insensitive name."""
        return sorted(
            (deepcopy(row) for row in self._managed_companies.values()),
            key=lambda row: str(row["name"]).casefold(),
        )

    def seed_managed_companies(self, rows: list[dict[str, Any]]) -> None:
        """Replace mock MSP state, assigning deterministic mock enterprise ids."""
        self._managed_companies = {}
        self._managed_company_markers = {}
        for row in rows:
            payload = deepcopy(row)
            name = str(payload["name"])
            if payload.get("mc_enterprise_id") is None:
                payload["mc_enterprise_id"] = _stable_mc_id(name)
            marker = _managed_company_marker_from_payload(
                payload,
                manifest_name=self._manifest_name or "msp-environment",
            )
            if marker is not None:
                payload["marker"] = marker
                payload["manager"] = marker["manager"]
                self._managed_company_markers[str(payload["mc_enterprise_id"])] = marker
            self._managed_companies[_mc_key(name)] = payload

    def discover_enterprise(self) -> dict[str, list[dict[str, Any]]]:
        """Return raw keeper-enterprise.v1 mock rows sorted by uid_ref."""
        return {
            block: sorted(
                (deepcopy(row) for row in self._enterprise_state[block].values()),
                key=lambda row: str(row.get("uid_ref") or ""),
            )
            for block in _ENTERPRISE_BLOCKS
        }

    def discover_enterprise_for_target_mc(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, list[dict[str, Any]]]:
        """Mock: ignore ``target_mc`` framing and return the seeded enterprise tree.

        The mock provider has no MC-switching semantics — it returns the
        single in-memory enterprise state seed regardless of ``target_mc``.
        Matches the contract of
        :meth:`keeper_manifest.providers._commander_mixins.pam_core._PamCoreMixin.discover_enterprise_for_target_mc`.
        """
        del target_mc, dry_run
        return self.discover_enterprise()

    def discover_target_admin_bootstrap_users(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Mock helper for ``msp-target-admin-bootstrap.v1`` plan-time discover.

        Mirrors the live mixin contract (see
        :class:`keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap._MspTargetAdminBootstrapMixin`)
        so the CLI plan dispatch can drive offline simulations against
        the mock provider. Returns the seeded enterprise tree's
        ``users[]`` block.
        """
        tree = self.discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)
        users = tree.get("users") or []
        return [dict(u) for u in users]

    def apply_msp_target_admin_bootstrap_plan(
        self,
        plan: Any,
        manifest: Any,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Mock apply — never calls Commander, never returns a password."""
        return mock_apply_capabilities.apply_msp_target_admin_bootstrap_plan(
            plan,
            manifest,
            dry_run=dry_run,
        )

    def seed_enterprise_state(self, rows: dict[str, list[dict[str, Any]]]) -> None:
        """Replace mock enterprise state, assigning deterministic mock ids."""
        self._enterprise_state = {block: {} for block in _ENTERPRISE_BLOCKS}
        self._enterprise_markers = {}
        manifest_name = self._manifest_name or "keeper-enterprise"
        for block in _ENTERPRISE_BLOCKS:
            for row in rows.get(block) or []:
                payload = deepcopy(row)
                keeper_uid = str(
                    payload.get("keeper_uid")
                    or _stable_uid(
                        f"enterprise:{manifest_name}:{_ENTERPRISE_RESOURCE_BY_BLOCK[block]}:"
                        f"{_enterprise_uid_ref_for_payload(payload)}"
                    )
                )
                payload["keeper_uid"] = keeper_uid
                marker = _enterprise_marker_from_payload(
                    payload,
                    block=block,
                    manifest_name=manifest_name,
                )
                if marker is not None:
                    payload["marker"] = marker
                    if marker.get("manager") is not None:
                        payload["manager"] = marker["manager"]
                    self._enterprise_markers[keeper_uid] = marker
                self._enterprise_state[block][_enterprise_key_for_payload(payload)] = payload

    def adopt_enterprise_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Write ownership markers for keeper-enterprise.v1 import rows."""
        offenders = sorted(
            str(change.uid_ref or change.title or "<unknown>")
            for change in plan.changes
            if change.resource_type not in _ENTERPRISE_BLOCK_BY_RESOURCE
        )
        if offenders:
            joined = ", ".join(offenders)
            raise ValueError(
                "enterprise mock adoption only accepts enterprise rows; "
                f"offending uid_refs: {joined}; "
                "next_action: build an enterprise-only adoption plan"
            )

        outcomes: list[ApplyOutcome] = []
        for change in _all_plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            if change.kind is ChangeKind.NOOP:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"reason": change.reason or "no drift"},
                    )
                )
                continue
            if change.kind is not ChangeKind.UPDATE:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"reason": change.reason or "non-adoption-row"},
                    )
                )
                continue

            block = _ENTERPRISE_BLOCK_BY_RESOURCE[change.resource_type]
            keeper_uid = change.keeper_uid or ""
            existing_key = _enterprise_key_by_keeper_uid(self._enterprise_state[block], keeper_uid)
            if existing_key is None:
                candidate_key = _enterprise_key_for_change(change)
                if candidate_key is not None and candidate_key in self._enterprise_state[block]:
                    existing_key = candidate_key
                    keeper_uid = str(self._enterprise_state[block][existing_key]["keeper_uid"])
            if existing_key is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="update",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
            )
            if not dry_run:
                payload = {**deepcopy(self._enterprise_state[block][existing_key]), **change.after}
                payload["keeper_uid"] = keeper_uid
                payload["marker"] = marker
                payload["manager"] = marker["manager"]
                self._enterprise_state[block].pop(existing_key, None)
                self._enterprise_state[block][_enterprise_key_for_payload(payload)] = payload
                self._enterprise_markers[keeper_uid] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="update",
                    details={"dry_run": dry_run, "marker_written": not dry_run},
                )
            )
        return outcomes

    def apply_ai_act_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``ai-act-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="ai-act-profile.v1",
        )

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

    def apply_ai_token_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``ai-token.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="ai-token.v1",
        )

    def apply_cmmc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cmmc-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_mapping_report_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="cmmc-profile.v1",
        )

    def apply_dora_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``dora-profile.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_mapping_report_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="dora-profile.v1",
        )

    def apply_pqc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``pqc-policy.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="pqc-policy.v1",
        )

    def apply_itsm_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``itsm-approval-gate.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="itsm-approval-gate.v1",
        )

    def apply_slack_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``slack-approval-gate.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="slack-approval-gate.v1",
        )

    def apply_mcp_binding_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``mcp-secrets-binding.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="mcp-secrets-binding.v1",
        )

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

    def apply_mcp_allowlist_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``mcp-server-allowlist.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_agent_policy_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="mcp-server-allowlist.v1",
        )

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

    def apply_pipeline_env_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``pipeline-ephemeral-environment.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="pipeline-ephemeral-environment.v1",
        )

    def apply_cloud_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cloud-jit.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="cloud-jit.v1",
        )

    def apply_compliance_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``compliance-bundle.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_compliance_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

    def apply_cspm_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cspm-remediation.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="cspm-remediation.v1",
        )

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

    def apply_agent_kit_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-agent-kit.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-agent-kit.v1",
        )

    def apply_device_approval_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``device-approval.v1`` apply (offline stub)."""
        return mock_apply_capabilities.apply_device_approval_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
        )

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
        """Mock stub — keeper-integrations-events.v1 provider wired but endpoint-unknown (REST env-driven)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-integrations-events.v1",
        )

    def apply_identity_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Mock stub — keeper-integrations-identity.v1 provider wired but endpoint-unknown (REST env-driven)."""
        return mock_apply_capabilities.apply_simple_family_plan(
            plan,
            dry_run=dry_run,
            stable_uid=_stable_uid,
            family="keeper-integrations-identity.v1",
        )

    def apply_enterprise_plan(
        self,
        plan: Plan,
        manifest: EnterpriseManifestV1,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Simulate ``keeper-enterprise.v1`` apply against in-memory enterprise rows."""
        del manifest  # manifest owns ordering via ``plan``; kept for provider API parity
        return _apply_enterprise_plan_to_state(
            self._enterprise_state,
            self._enterprise_markers,
            plan,
            dry_run=dry_run,
        )

    def enterprise_markers(self) -> dict[str, dict[str, Any]]:
        """Return decoded enterprise ownership markers for assertions."""
        return deepcopy(self._enterprise_markers)

    def managed_company_markers(self) -> dict[str, dict[str, str]]:
        """Return mock MSP ownership markers keyed by managed-company id."""
        return deepcopy(self._managed_company_markers)

    def adopt_managed_companies(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Write ownership markers for existing mock MSP managed companies."""
        offenders = sorted(
            str(change.uid_ref or change.title or "<unknown>")
            for change in plan.changes
            if change.resource_type != _MANAGED_COMPANY_RESOURCE
        )
        if offenders:
            joined = ", ".join(offenders)
            raise ValueError(
                "MSP mock adoption only accepts managed_company rows; "
                f"offending uid_refs: {joined}; "
                "next_action: build an MSP-only adoption plan"
            )

        outcomes: list[ApplyOutcome] = []
        for change in _msp_plan_changes(plan):
            name = _msp_change_name(change)
            key = _mc_key(name)

            if change.kind is ChangeKind.UPDATE:
                existing = self._managed_companies.get(key)
                if existing is None:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=name,
                            keeper_uid=change.keeper_uid or "",
                            action="update",
                            details={"dry_run": dry_run, "skipped": "record_missing"},
                        )
                    )
                    continue

                marker, payload = _managed_company_marker_payload(
                    existing={**existing, **deepcopy(change.after)},
                    name=name,
                    manifest_name=plan.manifest_name,
                    uid_ref=change.uid_ref or name,
                )
                if not dry_run:
                    self._managed_companies[key] = payload
                    self._managed_company_markers[str(payload["mc_enterprise_id"])] = marker
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=str(payload["mc_enterprise_id"]),
                        action="update",
                        details={"dry_run": dry_run, "marker_written": not dry_run},
                    )
                )
                continue

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue

            details: dict[str, Any] = {"dry_run": dry_run}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
        return outcomes

    def apply_msp_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply an MSP managed-company plan against raw row-dict mock state.

        MSP rows live in ``self._managed_companies`` as raw dicts.  Ownership
        markers are stored alongside those rows, not in vault custom fields.
        """
        return _apply_msp_plan_to_state(
            self._managed_companies,
            self._managed_company_markers,
            plan,
            dry_run=dry_run,
        )

    def apply_governance_transfer_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply governance transfer rows to an in-memory audit ledger."""
        return mock_apply_capabilities.apply_governance_transfer_plan(
            self._governance_transfers,
            plan,
            dry_run=dry_run,
        )

    def governance_transfers(self) -> dict[str, dict[str, Any]]:
        """Return mock governance-transfer audit rows for assertions."""
        return deepcopy(self._governance_transfers)

    # ------------------------------------------------------------------
    # Test helpers

    def seed(self, records: list[LiveRecord]) -> None:
        """Populate the store directly (test convenience)."""
        for record in records:
            self._records[record.keeper_uid] = record

    def seed_payload(
        self,
        *,
        title: str,
        resource_type: str,
        payload: dict[str, Any],
        marker_uid_ref: str | None = None,
        manifest_name: str | None = None,
    ) -> str:
        payload = deepcopy(payload)
        keeper_uid = _stable_uid(f"{resource_type}:{title}")
        marker = None
        if marker_uid_ref:
            marker = encode_marker(
                uid_ref=marker_uid_ref,
                manifest=manifest_name or self._manifest_name or "unknown",
                resource_type=resource_type,
            )
            custom_fields = dict(payload.get("custom_fields") or {})
            custom_fields[MARKER_FIELD_LABEL] = serialize_marker(marker)
            payload["custom_fields"] = custom_fields
        self._records[keeper_uid] = LiveRecord(
            keeper_uid=keeper_uid,
            title=title,
            resource_type=resource_type,
            payload=payload,
            marker=marker,
        )
        return keeper_uid

    # ------------------------------------------------------------------ #
    # Discover stubs — return empty state for offline plan/apply tests     #
    # ------------------------------------------------------------------ #

    def discover_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty enforcement map (no live enterprise in mock)."""
        _ = manifest_source
        return {}

    def discover_saas_rotation(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty SaaS rotation config map (no live PAM in mock)."""
        _ = manifest_source
        return {}

    def discover_scim_endpoints(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty SCIM endpoint map (no live SCIM in mock)."""
        _ = manifest_source
        return {}

    def discover_rotation_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty rotation policy map (no live rotation in mock)."""
        _ = manifest_source
        return {}

    def discover_tunnel_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty tunnel config map (no live tunnels in mock)."""
        _ = manifest_source
        return {}


def _apply_enterprise_plan_to_state(
    enterprise_state: dict[str, dict[str, dict[str, Any]]],
    enterprise_markers: dict[str, dict[str, Any]],
    plan: Plan,
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Apply enterprise plan rows to mock in-memory enterprise state."""
    outcomes: list[ApplyOutcome] = []
    for change in _all_plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        block = _ENTERPRISE_BLOCK_BY_RESOURCE.get(change.resource_type)
        if block is None:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"reason": change.reason or "non-enterprise-plan-row"},
                )
            )
            continue

        if change.kind is ChangeKind.CREATE:
            keeper_uid = _stable_uid(
                f"enterprise:{plan.manifest_name}:{change.resource_type}:"
                f"{change.uid_ref or change.title}"
            )
            payload = deepcopy(dict(change.after))
            payload["keeper_uid"] = keeper_uid
            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
            )
            payload["marker"] = marker
            payload["manager"] = marker["manager"]
            if not dry_run:
                enterprise_state[block][_enterprise_key_for_payload(payload)] = payload
                enterprise_markers[keeper_uid] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="create",
                    details={"dry_run": dry_run, "marker_written": not dry_run},
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            keeper_uid = change.keeper_uid or ""
            existing_key = _enterprise_key_by_keeper_uid(enterprise_state[block], keeper_uid)
            if existing_key is None:
                candidate_key = _enterprise_key_for_change(change)
                if candidate_key is not None and candidate_key in enterprise_state[block]:
                    existing_key = candidate_key
                    keeper_uid = str(enterprise_state[block][existing_key]["keeper_uid"])
            if existing_key is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="update",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
            )
            marker = {
                **marker,
                "manifest": plan.manifest_name,
                "resource_type": change.resource_type,
                "last_applied_at": utc_timestamp(),
            }
            if not dry_run:
                payload = {
                    **deepcopy(enterprise_state[block][existing_key]),
                    **deepcopy(dict(change.after)),
                }
                payload["keeper_uid"] = keeper_uid
                payload["marker"] = marker
                payload["manager"] = marker["manager"]
                enterprise_state[block].pop(existing_key, None)
                enterprise_state[block][_enterprise_key_for_payload(payload)] = payload
                enterprise_markers[keeper_uid] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="update",
                    details={"dry_run": dry_run, "marker_written": not dry_run},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            keeper_uid = change.keeper_uid or ""
            existing_key = _enterprise_key_by_keeper_uid(enterprise_state[block], keeper_uid)
            if existing_key is None:
                candidate_key = _enterprise_key_for_change(change)
                if candidate_key is not None and candidate_key in enterprise_state[block]:
                    existing_key = candidate_key
                    keeper_uid = str(enterprise_state[block][existing_key]["keeper_uid"])
            if existing_key is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="delete",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue
            if not dry_run:
                enterprise_state[block].pop(existing_key, None)
                enterprise_markers.pop(keeper_uid, None)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="delete",
                    details={"dry_run": dry_run},
                )
            )
            continue

        details: dict[str, Any] = {"dry_run": dry_run}
        if change.reason is not None:
            details["reason"] = change.reason
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details=details,
            )
        )
    return outcomes


def _apply_msp_plan_to_state(
    managed_companies: dict[str, dict[str, Any]],
    managed_company_markers: dict[str, dict[str, str]],
    plan: Plan,
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Apply MSP managed-company rows to mock in-memory MSP state."""
    offenders = sorted(
        str(change.uid_ref or change.title or "<unknown>")
        for change in plan.changes
        if change.resource_type != _MANAGED_COMPANY_RESOURCE
    )
    if offenders:
        joined = ", ".join(offenders)
        raise ValueError(
            "MSP mock apply only accepts managed_company rows; "
            f"offending uid_refs: {joined}; "
            "next_action: build an MSP-only plan or call apply_plan for PAM/vault rows"
        )

    outcomes: list[ApplyOutcome] = []
    for change in _msp_plan_changes(plan):
        name = _msp_change_name(change)
        key = _mc_key(name)

        if change.kind is ChangeKind.CREATE:
            create_mc_id = _stable_mc_id(name)
            marker, payload = _managed_company_marker_payload(
                existing=deepcopy(change.after),
                name=name,
                manifest_name=plan.manifest_name,
                uid_ref=change.uid_ref or name,
            )
            payload["mc_enterprise_id"] = create_mc_id
            if not dry_run:
                managed_companies[key] = payload
                managed_company_markers[str(create_mc_id)] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(create_mc_id),
                    action="create",
                    details={
                        "dry_run": dry_run,
                        "mc_enterprise_id": create_mc_id,
                        "marker_written": not dry_run,
                    },
                )
            )

        elif change.kind is ChangeKind.UPDATE:
            existing = managed_companies.get(key)
            if existing is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="update",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            update_mc_id = _managed_company_id(existing, name)
            marker, payload = _managed_company_marker_payload(
                existing={**existing, **deepcopy(change.after)},
                name=name,
                manifest_name=plan.manifest_name,
                uid_ref=change.uid_ref or name,
            )
            payload["mc_enterprise_id"] = update_mc_id
            if not dry_run:
                managed_companies.pop(key, None)
                managed_companies[_mc_key(payload["name"])] = payload
                managed_company_markers[str(update_mc_id)] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(update_mc_id),
                    action="update",
                    details={
                        "dry_run": dry_run,
                        "mc_enterprise_id": update_mc_id,
                        "marker_written": not dry_run,
                    },
                )
            )

        elif change.kind is ChangeKind.DELETE:
            existing = managed_companies.get(key)
            if existing is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="delete",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            delete_mc_id = _managed_company_id(existing, name)
            if not dry_run:
                managed_companies.pop(key, None)
                managed_company_markers.pop(str(delete_mc_id), None)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(delete_mc_id),
                    action="delete",
                    details={"dry_run": dry_run, "mc_enterprise_id": delete_mc_id},
                )
            )

        elif change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason},
                )
            )

        else:
            details: dict[str, Any] = {"dry_run": dry_run}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
    return outcomes


def _stable_uid(seed: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"keeper-declarative://{seed}").hex[:22]


def _stable_mc_id(name: str) -> int:
    """Return deterministic MOCK enterprise id, not a real Commander id.

    Slice 1 derives the mock id from name. A rename therefore becomes a
    create+delete pair with a new mock id. Commander-backed MSP updates use the
    tenant's durable ``mc_enterprise_id`` when present, so this mock helper stays
    name-derived only for offline deterministic state.
    """
    return int(uuid.uuid5(uuid.NAMESPACE_URL, f"managed-company:{name.casefold()}").int) % (10**9)


def _mc_key(name: Any) -> str:
    return str(name).casefold()


def _managed_company_id(row: dict[str, Any], name: str) -> Any:
    value = row.get("mc_enterprise_id")
    return _stable_mc_id(name) if value is None else value


def _managed_company_marker_from_payload(
    payload: dict[str, Any],
    *,
    manifest_name: str,
) -> dict[str, str] | None:
    marker = payload.get("marker")
    if isinstance(marker, dict):
        return {
            "manager": str(marker["manager"]),
            "uid_ref": str(marker["uid_ref"]),
            "manifest": str(marker["manifest"]),
            "resource_type": "managed_company",
        }
    manager = payload.get("manager")
    if manager is None or not str(manager).strip():
        return None
    name = str(payload.get("name") or "").strip()
    return managed_company_marker(
        manager=str(manager).strip(),
        uid_ref=name,
        manifest=str(payload.get("manifest") or manifest_name),
    )


def _managed_company_marker_payload(
    *,
    existing: dict[str, Any],
    name: str,
    manifest_name: str,
    uid_ref: str,
) -> tuple[dict[str, str], dict[str, Any]]:
    payload = deepcopy(existing)
    payload.setdefault("name", name)
    manager = str(payload.get("manager") or manifest_name).strip()
    marker = managed_company_marker(
        manager=manager,
        uid_ref=str(uid_ref),
        manifest=str(payload.get("manifest") or manifest_name),
    )
    payload["marker"] = marker
    payload["manager"] = marker["manager"]
    return marker, payload


def _enterprise_marker_from_payload(
    payload: dict[str, Any],
    *,
    block: str,
    manifest_name: str,
) -> dict[str, Any] | None:
    marker = payload.get("marker")
    if isinstance(marker, dict):
        return deepcopy(marker)
    manager = payload.get("manager")
    if manager is None or not str(manager).strip():
        return None
    return {
        "manager": str(manager).strip(),
        "uid_ref": _enterprise_uid_ref_for_payload(payload),
        "manifest": str(payload.get("manifest") or manifest_name),
        "resource_type": _ENTERPRISE_RESOURCE_BY_BLOCK[block],
    }


def _enterprise_key_by_keeper_uid(
    rows: dict[str, dict[str, Any]],
    keeper_uid: str,
) -> str | None:
    for key, row in rows.items():
        if row.get("keeper_uid") == keeper_uid:
            return key
    return None


def _enterprise_key_for_change(change: Change) -> str | None:
    for payload in (change.after, change.before):
        value = payload.get("uid_ref")
        if value is not None:
            return str(value)
    if change.uid_ref:
        return change.uid_ref
    return None


def _enterprise_key_for_payload(payload: dict[str, Any]) -> str:
    return str(payload["uid_ref"])


def _enterprise_uid_ref_for_payload(payload: dict[str, Any]) -> str:
    return str(payload["uid_ref"])


def _msp_change_name(change: Change) -> str:
    for payload in (change.after, change.before):
        value = payload.get("name")
        if value is not None:
            return str(value)
    return str(change.uid_ref or change.title)


def _msp_plan_changes(plan: Plan) -> list[Change]:
    return _all_plan_changes(plan)


def _all_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _ksm_key_by_keeper_uid(rows: dict[str, dict[str, Any]], keeper_uid: str) -> str | None:
    for key, row in rows.items():
        if row.get("keeper_uid") == keeper_uid:
            return key
    return None


def _ksm_key_for_payload(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens", "clients"):
        return f"{block}:{payload['uid_ref']}"
    if block == "record_shares":
        return f"{block}:{payload['app_uid_ref']}|{payload['record_uid_ref']}"
    if block == "config_outputs":
        return f"{block}:{payload['app_uid_ref']}|{payload['output_path']}"
    raise KeyError(block)


def _ksm_uid_ref_for_payload(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens", "clients"):
        return str(payload["uid_ref"])
    if block == "record_shares":
        return f"share:{payload['app_uid_ref']}:{payload['record_uid_ref']}"
    if block == "config_outputs":
        return f"config:{payload['app_uid_ref']}:{payload['output_path']}"
    raise KeyError(block)


__all__ = ["KsmMockProvider", "MockProvider"]
