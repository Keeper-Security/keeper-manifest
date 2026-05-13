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
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.governance import (
    GOVERNANCE_TRANSFER_RESOURCE,
    governance_transfer_from_change,
)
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
from keeper_manifest.core.vault_models import (
    VAULT_SUPPORTED_RECORD_TYPES,
    normalize_vault_record_type,
)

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
_VAULT_SHARING_RESOURCE_TYPES = {
    "sharing_folder",
    "sharing_shared_folder",
    "sharing_record_share",
    "sharing_share_folder",
}
_SHARING_PERMISSION_FIELDS = (
    "manage_records",
    "manage_users",
    "can_edit",
    "can_share",
    "read_only",
)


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
        self._pam_manifest_source = pam_manifest_source

    # ------------------------------------------------------------------
    # Provider protocol

    def discover(self) -> list[LiveRecord]:
        return list(self._records.values())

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
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name

        if not dry_run:
            _guard_vault_sharing_deletes(plan)

        for change in plan.ordered():
            if change.kind is ChangeKind.CREATE:
                keeper_uid = _stable_uid(f"{manifest_name}:{change.uid_ref or change.title}")
                marker = encode_marker(
                    uid_ref=change.uid_ref or change.title,
                    manifest=manifest_name,
                    resource_type=change.resource_type,
                )
                payload = _normalise_mock_payload(change.resource_type, dict(change.after))
                custom_fields = payload.get("custom_fields") or {}
                custom_fields[MARKER_FIELD_LABEL] = serialize_marker(marker)
                payload["custom_fields"] = custom_fields
                if not dry_run:
                    self._records[keeper_uid] = LiveRecord(
                        keeper_uid=keeper_uid,
                        title=change.title,
                        resource_type=change.resource_type,
                        payload=payload,
                        marker=marker,
                    )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="create",
                        details={"dry_run": dry_run},
                    )
                )

            elif change.kind is ChangeKind.UPDATE:
                keeper_uid = change.keeper_uid or ""
                existing = self._records.get(keeper_uid)
                if existing is None:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=keeper_uid,
                            action="update",
                            details={"dry_run": dry_run, "skipped": "record_missing"},
                        )
                    )
                    continue
                new_payload = _normalise_mock_payload(
                    change.resource_type,
                    {**existing.payload, **change.after},
                )
                marker = existing.marker or encode_marker(
                    uid_ref=change.uid_ref or change.title,
                    manifest=manifest_name,
                    resource_type=change.resource_type,
                )
                marker = {
                    **marker,
                    "manifest": manifest_name,
                    "resource_type": change.resource_type,
                    "last_applied_at": utc_timestamp(),
                }
                existing_cf = new_payload.get("custom_fields") or {}
                existing_cf[MARKER_FIELD_LABEL] = serialize_marker(marker)
                new_payload["custom_fields"] = existing_cf
                if not dry_run:
                    self._records[keeper_uid] = replace(
                        existing,
                        payload=new_payload,
                        marker=marker,
                    )
                details: dict[str, Any] = {"dry_run": dry_run}
                if dry_run and change.resource_type in (
                    "pamMachine",
                    "pamDatabase",
                    "pamDirectory",
                ):
                    after = change.after or {}
                    ws = after.get("workflow_settings")
                    if isinstance(ws, dict) and any(v not in (None, [], {}) for v in ws.values()):
                        from keeper_manifest.providers import pam_workflow_argv

                        resource_shape = {
                            **existing.payload,
                            **after,
                            "type": existing.resource_type,
                        }
                        details["workflow_argvs"] = (
                            pam_workflow_argv.build_pam_workflow_apply_argvs(
                                keeper_uid,
                                resource_shape,
                                change_kind=change.kind,
                                manifest=None,
                            )
                        )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="update",
                        details=details,
                    )
                )

            elif change.kind is ChangeKind.DELETE:
                keeper_uid = change.keeper_uid or ""
                if not dry_run:
                    self._records.pop(keeper_uid, None)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="delete",
                        details={"dry_run": dry_run},
                    )
                )

            elif change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )

            else:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                    )
                )
        if dry_run and self._pam_manifest_source:
            from keeper_manifest.providers.commander_cli import (
                build_pam_user_saas_plugin_remove_argvs,
                build_pam_user_saas_plugin_set_entries,
            )

            src = self._pam_manifest_source
            live = self.discover()
            for uid_ref_val, user_uid, argv in build_pam_user_saas_plugin_set_entries(src, live):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref_val,
                        keeper_uid=user_uid,
                        action="would_apply",
                        details={"dry_run": True, "would": "saas_plugin_set", "command": argv},
                    )
                )
            for uid_ref_val, argv in build_pam_user_saas_plugin_remove_argvs(plan, src, live):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref_val,
                        keeper_uid="",
                        action="would_apply",
                        details={"dry_run": True, "would": "saas_plugin_remove", "command": argv},
                    )
                )
        return outcomes

    def apply_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-policy.v1`` rows to the in-memory record store."""

        return self.apply_plan(plan, dry_run=dry_run)

    def jit_bindings_snapshot(self) -> dict[str, dict[str, Any]]:
        """In-memory JIT policy binding keyed by PAM ``uid_ref`` (mock only)."""
        return {key: deepcopy(val) for key, val in self._jit_bindings.items()}

    def apply_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``jit-access.v1`` apply by recording desired bindings in memory."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{uid}") if uid else ""
            if change.kind is ChangeKind.NOOP:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="noop",
                        details={"dry_run": dry_run},
                    )
                )
                continue
            if change.kind is ChangeKind.CREATE:
                if not dry_run:
                    self._jit_bindings[uid] = deepcopy(dict(change.after))
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create",
                        details={"dry_run": dry_run},
                    )
                )
                continue
            if change.kind is ChangeKind.UPDATE:
                if not dry_run:
                    self._jit_bindings[uid] = deepcopy(dict(change.after))
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="update",
                        details={"dry_run": dry_run},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_scim_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-scim.v1`` apply (offline; no live enterprise readback)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                if change.resource_type == "scim_push" and not dry_run:
                    after = change.after or {}
                    source = after.get("source", "record")
                    creds = after.get("creds_record_uid")
                    if source == "google" and not creds:
                        raise CapabilityError(
                            reason=(
                                "mock apply: source=google requires creds_record_uid — "
                                "vault record with Google SCIM config (login + credentials.json)"
                            ),
                            uid_ref=uid,
                            resource_type=change.resource_type,
                            next_action="set endpoints[].creds_record_uid on the manifest",
                        )
                    if source == "ad" and not creds:
                        raise CapabilityError(
                            reason=(
                                "mock apply: source=ad requires creds_record_uid — "
                                "vault record with AD SCIM configuration for Commander scim push"
                            ),
                            uid_ref=uid,
                            resource_type=change.resource_type,
                            next_action="set endpoints[].creds_record_uid on the manifest",
                        )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_privileged_access_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``keeper-privileged-access.v1`` apply (offline stub)."""

        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_nhi_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate NHI capability manifest apply (offline stub for demos/tests)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": NHI_FAMILY,
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_ai_agent_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate AI capability manifest apply (offline stub for demos/tests)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": AI_AGENT_FAMILY,
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_workflow_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-workflow.v1`` apply (offline stub — Commander 17.2.14+ required live)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "keeper-workflow.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_saas_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-saas-rotation.v1`` apply (offline stub — Commander 18.0.0+ required live)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "keeper-saas-rotation.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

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
        """Mock apply — never calls Commander, never returns a password.

        Emits a deterministic synthetic ``stashed_record_uid`` (``"mock-rec-<uid_ref>"``)
        so consumers can assert the shape end-to-end. The mock never has
        real Commander state to inspect, so ``keeper_uid`` is synthesised
        from a stable hash of the row's email.

        Defence-in-depth: by design the synthetic outcome does NOT include
        a ``password`` field — operators verifying redaction against the
        mock provider are exercising the exact same plumbing the live
        Commander wire uses (see
        :meth:`._commander_mixins.msp_target_admin_bootstrap._MspTargetAdminBootstrapMixin.apply_msp_target_admin_bootstrap_plan`).
        """
        outcomes: list[ApplyOutcome] = []
        row_by_uid_ref = {row.uid_ref: row for row in manifest.admin_bootstraps}
        for change in plan.changes:
            uid_ref = change.uid_ref or ""
            if change.kind.value == "noop":
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref,
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={
                            "reason": change.reason or "email match",
                            "resource_type": "msp_target_admin_bootstrap",
                        },
                    )
                )
                continue
            if change.kind.value == "conflict":
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref,
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={
                            "reason": change.reason or "",
                            "resource_type": "msp_target_admin_bootstrap",
                        },
                    )
                )
                continue
            row = row_by_uid_ref.get(uid_ref)
            if row is None:
                continue
            details: dict[str, Any] = {
                "dry_run": dry_run,
                "resource_type": "msp_target_admin_bootstrap",
                "email": row.email,
                "target_mc": manifest.target_mc,
            }
            if not dry_run:
                details["stashed_record_uid"] = f"mock-rec-{uid_ref}"
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref,
                    keeper_uid=f"mock-uid-{uid_ref}" if not dry_run else "",
                    action="create",
                    details=details,
                )
            )
        return outcomes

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
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "ai-act-profile.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_ai_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-ai-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "keeper-ai-policy.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_epm_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``epm-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "epm-policy.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_ai_token_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``ai-token.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "ai-token.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_cmmc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cmmc-profile.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "cmmc-profile.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_dora_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``dora-profile.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "dora-profile.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_pqc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``pqc-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "pqc-policy.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_itsm_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``itsm-approval-gate.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "itsm-approval-gate.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_slack_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``slack-approval-gate.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "slack-approval-gate.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_mcp_binding_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``mcp-secrets-binding.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "mcp-secrets-binding.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_agentic_skill_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``agentic-skill-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            uid = change.uid_ref or ""
            keeper_uid = (
                _stable_uid(f"{plan.manifest_name}:{change.resource_type}:{uid}") if uid else ""
            )
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "agentic-skill-policy.v1",
                        },
                    )
                )
            else:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.kind.value},
                    )
                )
        return outcomes

    def apply_agent_memory_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``agent-memory-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            uid = change.uid_ref or ""
            keeper_uid = (
                _stable_uid(f"{plan.manifest_name}:{change.resource_type}:{uid}") if uid else ""
            )
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "agent-memory-policy.v1",
                        },
                    )
                )
            else:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.kind.value},
                    )
                )
        return outcomes

    def apply_mcp_allowlist_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``mcp-server-allowlist.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            uid = change.uid_ref or ""
            keeper_uid = (
                _stable_uid(f"{plan.manifest_name}:{change.resource_type}:{uid}") if uid else ""
            )
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "mcp-server-allowlist.v1",
                        },
                    )
                )
            else:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.kind.value},
                    )
                )
        return outcomes

    def apply_spiffe_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``spiffe-binding.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "spiffe-binding.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_workflow_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``workflow-gate.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "workflow-gate.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_trust_chain_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate agent trust-chain capability manifest apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": TRUST_CHAIN_FAMILY,
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_connection_profile_m_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``pam-connection-profile.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "pam-connection-profile.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_db_access_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``db-access-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "db-access-policy.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_gateway_ha_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``gateway-ha.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "gateway-ha.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_tunnel_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-tunnel.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "keeper-tunnel.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_pipeline_env_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``pipeline-ephemeral-environment.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "pipeline-ephemeral-environment.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_cloud_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cloud-jit.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "cloud-jit.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_compliance_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``compliance-bundle.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "compliance-bundle.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_cspm_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``cspm-remediation.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "cspm-remediation.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_evidence_stream_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Simulate ``continuous-evidence-stream.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "continuous-evidence-stream.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_secret_scanner_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``secret-scanner-bridge.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={
                            "dry_run": dry_run,
                            "mock": True,
                            "family": "secret-scanner-bridge.v1",
                        },
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_keeper_drive_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate Keeper Drive capability manifest apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": KEEPER_DRIVE_FAMILY},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_agent_kit_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``keeper-agent-kit.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "keeper-agent-kit.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Simulate ``rotation-policy.v1`` apply (offline stub)."""
        outcomes: list[ApplyOutcome] = []
        manifest_name = plan.manifest_name
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            uid = change.uid_ref or ""
            keeper_uid = _stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid,
                        keeper_uid=keeper_uid,
                        action="create" if change.kind == ChangeKind.CREATE else "update",
                        details={"dry_run": dry_run, "mock": True, "family": "rotation-policy.v1"},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
        return outcomes

    def apply_enterprise_plan(
        self,
        plan: Plan,
        manifest: EnterpriseManifestV1,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Simulate ``keeper-enterprise.v1`` apply against in-memory enterprise rows."""
        del manifest  # manifest owns ordering via ``plan``; kept for provider API parity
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
                    self._enterprise_state[block][_enterprise_key_for_payload(payload)] = payload
                    self._enterprise_markers[keeper_uid] = marker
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
                existing_key = _enterprise_key_by_keeper_uid(
                    self._enterprise_state[block], keeper_uid
                )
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
                marker = {
                    **marker,
                    "manifest": plan.manifest_name,
                    "resource_type": change.resource_type,
                    "last_applied_at": utc_timestamp(),
                }
                if not dry_run:
                    payload = {
                        **deepcopy(self._enterprise_state[block][existing_key]),
                        **deepcopy(dict(change.after)),
                    }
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
                continue

            if change.kind is ChangeKind.DELETE:
                keeper_uid = change.keeper_uid or ""
                existing_key = _enterprise_key_by_keeper_uid(
                    self._enterprise_state[block], keeper_uid
                )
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
                            action="delete",
                            details={"dry_run": dry_run, "skipped": "record_missing"},
                        )
                    )
                    continue
                if not dry_run:
                    self._enterprise_state[block].pop(existing_key, None)
                    self._enterprise_markers.pop(keeper_uid, None)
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
                    self._managed_companies[key] = payload
                    self._managed_company_markers[str(create_mc_id)] = marker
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

                update_mc_id = _managed_company_id(existing, name)
                marker, payload = _managed_company_marker_payload(
                    existing={**existing, **deepcopy(change.after)},
                    name=name,
                    manifest_name=plan.manifest_name,
                    uid_ref=change.uid_ref or name,
                )
                payload["mc_enterprise_id"] = update_mc_id
                if not dry_run:
                    self._managed_companies.pop(key, None)
                    self._managed_companies[_mc_key(payload["name"])] = payload
                    self._managed_company_markers[str(update_mc_id)] = marker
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
                existing = self._managed_companies.get(key)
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
                    self._managed_companies.pop(key, None)
                    self._managed_company_markers.pop(str(delete_mc_id), None)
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

    def apply_governance_transfer_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply governance transfer rows to an in-memory audit ledger."""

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
            if change.resource_type != GOVERNANCE_TRANSFER_RESOURCE:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.resource_type},
                    )
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.kind.value},
                    )
                )
                continue

            transfer = governance_transfer_from_change(change)
            keeper_uid = transfer.object_uid
            key = change.uid_ref or f"{transfer.object_type}:{transfer.object_uid}"
            payload = transfer.model_dump(mode="python", exclude_none=True)
            if not dry_run:
                self._governance_transfers[key] = payload
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or key,
                    keeper_uid=keeper_uid,
                    action="update",
                    details={
                        "dry_run": dry_run,
                        "object_type": transfer.object_type,
                        "target_user": transfer.target_user,
                    },
                )
            )
        return outcomes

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
        keeper_uid = _stable_uid(f"{resource_type}:{title}")
        marker = None
        if marker_uid_ref:
            marker = encode_marker(
                uid_ref=marker_uid_ref,
                manifest=manifest_name or self._manifest_name or "unknown",
                resource_type=resource_type,
            )
            custom_fields = payload.get("custom_fields") or {}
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


class KsmMockProvider:
    """In-memory keeper-ksm.v1 provider for offline plan/apply tests."""

    def __init__(self, manifest_name: str | None = None) -> None:
        self._manifest_name = manifest_name or "keeper-ksm"
        self._ksm_state: dict[str, dict[str, dict[str, Any]]] = {block: {} for block in _KSM_BLOCKS}
        self._ksm_markers: dict[str, dict[str, Any]] = {}

    def discover_ksm_apps(self) -> list[dict[str, Any]]:
        """Return the live mock app rows; fresh providers return ``[]``."""
        return [deepcopy(row) for row in self._ksm_state["apps"].values()]

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Return a Commander-like keeper-ksm.v1 live snapshot."""
        return {
            block: [deepcopy(row) for row in self._ksm_state[block].values()]
            for block in _KSM_BLOCKS
        }

    def unsupported_capabilities(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """Mock KSM provider supports every schema-valid offline KSM row."""
        return []

    def check_tenant_bindings(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """Offline KSM provider has no tenant-side binding checks."""
        return []

    def apply_ksm_plan(self, plan: Plan, *, dry_run: bool = False, manifest: Any = None) -> list[ApplyOutcome]:
        """Apply keeper-ksm.v1 plan rows to in-memory state."""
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

            block = _KSM_BLOCK_BY_RESOURCE.get(change.resource_type)
            if block is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"reason": change.reason or "non-ksm-plan-row"},
                    )
                )
                continue

            if change.kind is ChangeKind.CREATE:
                keeper_uid = _stable_uid(
                    f"ksm:{plan.manifest_name}:{change.resource_type}:"
                    f"{change.uid_ref or change.title}"
                )
                payload = deepcopy(change.after)
                payload["keeper_uid"] = keeper_uid
                marker = encode_marker(
                    uid_ref=change.uid_ref or change.title,
                    manifest=plan.manifest_name,
                    resource_type=change.resource_type,
                )
                if not dry_run:
                    self._ksm_state[block][_ksm_key_for_payload(block, payload)] = payload
                    self._ksm_markers[keeper_uid] = marker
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
                existing_key = _ksm_key_by_keeper_uid(self._ksm_state[block], keeper_uid)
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

                existing = self._ksm_state[block][existing_key]
                payload = {**deepcopy(existing), **deepcopy(change.after)}
                payload["keeper_uid"] = keeper_uid
                marker = self._ksm_markers.get(keeper_uid) or encode_marker(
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
                    self._ksm_state[block].pop(existing_key, None)
                    self._ksm_state[block][_ksm_key_for_payload(block, payload)] = payload
                    self._ksm_markers[keeper_uid] = marker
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
                existing_key = _ksm_key_by_keeper_uid(self._ksm_state[block], keeper_uid)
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
                    self._ksm_state[block].pop(existing_key, None)
                    self._ksm_markers.pop(keeper_uid, None)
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

    def seed_ksm_state(self, rows: dict[str, list[dict[str, Any]]]) -> None:
        """Replace mock KSM state; test helper."""
        self._ksm_state = {block: {} for block in _KSM_BLOCKS}
        self._ksm_markers = {}
        for block in _KSM_BLOCKS:
            for row in rows.get(block) or []:
                payload = deepcopy(row)
                keeper_uid = str(
                    payload.get("keeper_uid")
                    or _stable_uid(
                        f"ksm:{self._manifest_name}:"
                        f"{_KSM_RESOURCE_BY_BLOCK[block]}:{_ksm_uid_ref_for_payload(block, payload)}"
                    )
                )
                payload["keeper_uid"] = keeper_uid
                marker = encode_marker(
                    uid_ref=_ksm_uid_ref_for_payload(block, payload),
                    manifest=self._manifest_name,
                    resource_type=_KSM_RESOURCE_BY_BLOCK[block],
                )
                self._ksm_state[block][_ksm_key_for_payload(block, payload)] = payload
                self._ksm_markers[keeper_uid] = marker

    def ksm_markers(self) -> dict[str, dict[str, Any]]:
        """Return decoded ownership markers for assertions."""
        return deepcopy(self._ksm_markers)


def _guard_vault_sharing_deletes(plan: Plan) -> None:
    guarded_delete = next(
        (
            change
            for change in plan.deletes
            if change.resource_type in _VAULT_SHARING_RESOURCE_TYPES
        ),
        None,
    )
    if guarded_delete is None or not hasattr(plan, "allow_delete"):
        return
    if getattr(plan, "allow_delete", False) is True:
        return
    raise CapabilityError(
        reason="keeper-vault-sharing delete requires --allow-delete",
        uid_ref=guarded_delete.uid_ref,
        resource_type=guarded_delete.resource_type,
        next_action="rerun plan/apply with --allow-delete before deleting sharing rows",
    )


def _normalise_mock_payload(resource_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_vault_record_type(payload.get("type") or resource_type)
    if normalized in VAULT_SUPPORTED_RECORD_TYPES:
        payload["type"] = normalized
    if resource_type in {"sharing_record_share", "sharing_share_folder"}:
        payload = _normalise_mock_sharing_email(payload)
    if resource_type == "sharing_share_folder":
        payload = _sync_mock_sharing_permissions(payload)
    return payload


def _normalise_mock_sharing_email(payload: dict[str, Any]) -> dict[str, Any]:
    grantee = payload.get("grantee")
    if isinstance(grantee, dict) and grantee.get("kind") == "user":
        email = grantee.get("user_email")
        if email is not None:
            normalised = str(email).strip().casefold()
            payload["grantee"] = {**grantee, "user_email": normalised}
            payload["user_email"] = normalised
            return payload

    if payload.get("user_email") is not None:
        payload["user_email"] = str(payload["user_email"]).strip().casefold()
    return payload


def _sync_mock_sharing_permissions(payload: dict[str, Any]) -> dict[str, Any]:
    permissions = payload.get("permissions")
    permissions = dict(permissions) if isinstance(permissions, dict) else {}
    for field in _SHARING_PERMISSION_FIELDS:
        if field not in payload and field in permissions:
            payload[field] = permissions[field]
        if field in payload:
            permissions[field] = payload[field]
    if permissions:
        payload["permissions"] = permissions
    return payload


def _stable_uid(seed: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"keeper-declarative://{seed}").hex[:22]


def _stable_mc_id(name: str) -> int:
    """Return deterministic MOCK enterprise id, not a real Commander id.

    Slice 1 derives the mock id from name. A rename therefore becomes a
    create+delete pair with a new mock id; live rename semantics are TBD.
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
