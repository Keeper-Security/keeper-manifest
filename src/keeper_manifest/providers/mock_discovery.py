"""MockProvider discovery and email-config helper mixin."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Protocol, cast

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers.mock_enterprise_msp import stable_mock_uid as _stable_uid


class _MockDiscoveryState(Protocol):
    _workflow_state: dict[str, dict[str, Any]]


def _state(provider: object) -> _MockDiscoveryState:
    return cast(_MockDiscoveryState, provider)


class MockDiscoveryMixin:
    """Offline discovery stubs and small mock-only apply helpers."""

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
        return deepcopy(_state(self)._workflow_state)

    # ------------------------------------------------------------------ #
    # Discover stubs - return empty state for offline plan/apply tests     #
    # ------------------------------------------------------------------ #

    def discover_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty enforcement map (no live enterprise in mock)."""
        _ = manifest_source
        return {}

    def discover_saas_rotation(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty SaaS rotation config map (no live PAM in mock)."""
        _ = manifest_source
        return {}

    def discover_secrets_sync(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty Universal Secrets Sync config map (no live PAM in mock)."""
        _ = manifest_source
        return {}

    def discover_email_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty email-config map (no live email-config in mock)."""
        _ = manifest_source
        return {}

    def discover_scim_endpoints(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty SCIM endpoint map (no live SCIM in mock)."""
        _ = manifest_source
        return {}

    def _discover_scim_structural_state(self) -> dict[str, list[dict[str, Any]]]:
        """Return optional seeded enterprise structural rows for offline SCIM diff (C328)."""
        ent_state = getattr(self, "_enterprise_state", None)
        if not isinstance(ent_state, dict):
            return {}
        return {
            key: [deepcopy(row) for row in ent_state[key].values()]
            for key in ("nodes", "roles", "teams", "users")
            if isinstance(ent_state.get(key), dict) and ent_state[key]
        }

    def discover_rotation_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty rotation policy map (no live rotation in mock)."""
        _ = manifest_source
        return {}

    def discover_rotation_schedules(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty tenant-wide rotation schedule map (no live router in mock)."""
        _ = manifest_source
        return {}

    def apply_email_config_plan(
        self,
        manifest: Any,
        live: dict[str, Any] | None = None,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Simulate ``keeper-email.v1`` apply (offline; no Commander email-config call).

        Computes the desired-vs-live diff and reports the would-be action for
        each config without invoking ``email-config create/delete``.
        """
        from keeper_manifest.core.diff import ChangeKind
        from keeper_manifest.core.domains.integrations.email_diff import compute_email_diff

        changes = compute_email_diff(manifest, live)
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            action = (
                "noop" if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP) else change.kind.value
            )
            details: dict[str, Any] = {"dry_run": dry_run}
            if change.reason:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid="" if dry_run else _stable_uid(change.uid_ref or change.title or ""),
                    action=action,
                    details=details,
                )
            )
        return outcomes

    def discover_tunnel_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Return empty tunnel config map (no live tunnels in mock)."""
        _ = manifest_source
        return {}


__all__ = ["MockDiscoveryMixin"]
