"""In-memory provider. Deterministic, zero-I/O, used by tests and dry runs.

State is kept in ``self._records``, keyed by the generated keeper_uid. Each
record carries an ownership marker so later runs see themselves as managed.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from typing import Any

from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    encode_marker,
    serialize_marker,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import mock_record_apply
from keeper_manifest.providers.mock_discovery import MockDiscoveryMixin
from keeper_manifest.providers.mock_enterprise_msp import (
    ENTERPRISE_BLOCKS as _ENTERPRISE_BLOCKS,
)
from keeper_manifest.providers.mock_enterprise_msp import (
    MockEnterpriseMspMixin,
)
from keeper_manifest.providers.mock_enterprise_msp import (
    stable_mock_uid as _stable_uid,
)
from keeper_manifest.providers.mock_family_methods import MockFamilyApplyMixin
from keeper_manifest.providers.mock_ksm import KsmMockProvider


class MockProvider(MockEnterpriseMspMixin, MockDiscoveryMixin, MockFamilyApplyMixin, Provider):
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

    def family_state_snapshot(self, manifest: Any, *, manifest_name: str) -> dict[str, Any]:
        from keeper_manifest.providers.mock_family_state import family_state_snapshot

        return family_state_snapshot(self, manifest, manifest_name=manifest_name)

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
            is_accepted_manager,
            MARKER_FIELD_LABEL,
            serialize_marker,
            utc_timestamp,
        )

        updated: dict[str, LiveRecord] = {}
        for key, live in self._records.items():
            marker = dict(live.marker or {})
            if not is_accepted_manager(marker.get("manager")):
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
        just stores payloads - so from the operator's perspective there's
        nothing the mock refuses that the schema allows. Real providers
        override this (see :class:`CommanderCliProvider`).
        """
        return []

    def check_tenant_bindings(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """In-memory provider has no tenant to bind against - always [].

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


__all__ = ["KsmMockProvider", "MockProvider"]
