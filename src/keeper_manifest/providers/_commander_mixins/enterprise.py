"""Mixin wrapper - enterprise resource family of CommanderCliProvider.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.enterprise`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (public
dispatch verbs and the private ``_apply_enterprise_plan_inner`` /
``_apply_role_enforcements`` entry points, preserving the characterization
surface) and wires the handler with provider-bound callables so
monkeypatched provider methods keep working.

Private implementation module. Not a public API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.enterprise import (
    _ENTERPRISE_NODE_REF_PREFIX,
    _ENTERPRISE_ROLE_REF_PREFIX,
    _ENTERPRISE_TEAM_REF_PREFIX,
    EnterpriseHandler,
    _ensure_enterprise_snapshot_for_role_enforcement,
    _resolve_external_node_uid_refs,
    _resolve_external_role_uid_refs,
    _resolve_node_ref_to_display_name,
    _resolve_role_label,
    _row_field,
    _strip_node_ref,
    _strip_role_ref,
    _strip_team_ref,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1


class _EnterpriseMixin:
    """Compatibility surface - enterprise family (delegates to EnterpriseHandler)."""

    if TYPE_CHECKING:

        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _enterprise_handler(self) -> EnterpriseHandler:
        """Build an EnterpriseHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        The keepercommander version gate resolves through this module's
        global so both ``enterprise_mixin.*`` and (via the ``_shared``
        proxy) ``commander_cli.*`` monkeypatch routes keep working.
        """
        return EnterpriseHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
            with_mc_context=lambda mc, fn: self._with_mc_context(mc, fn),
            apply_enterprise_plan_inner=(
                lambda plan, manifest, mc_params, *, dry_run=False, adopt=False: (
                    self._apply_enterprise_plan_inner(
                        plan, manifest, mc_params, dry_run=dry_run, adopt=adopt
                    )
                )
            ),
            apply_role_enforcements=(
                lambda role_identifier, enforcement_flags: self._apply_role_enforcements(
                    role_identifier, enforcement_flags
                )
            ),
            ensure_keepercommander_version_for_apply=(
                lambda: _ensure_keepercommander_version_for_apply()
            ),
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def apply_scim_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-scim.v1`` - SCIM sync via Commander :class:`ScimPushCommand`."""
        return self._enterprise_handler().apply_scim_plan(plan, dry_run=dry_run)

    def apply_enterprise_plan(
        self,
        plan: Plan,
        manifest: EnterpriseManifestV1 | None = None,
        *,
        dry_run: bool = False,
        adopt: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-enterprise.v1`` through Commander enterprise commands.

        When ``manifest.target_mc`` is set and not ``dry_run``, wraps the entire
        inner apply in ``self._with_mc_context(target_mc, ...)`` so every Commander
        verb runs against the managed-company tenant via switched session params.
        Dry-run short-circuits the switch - no live Commander state is touched.
        """
        return self._enterprise_handler().apply_enterprise_plan(
            plan, manifest, dry_run=dry_run, adopt=adopt
        )

    def _apply_enterprise_plan_inner(
        self,
        plan: Plan,
        manifest: Any,
        mc_params: Any,
        *,
        dry_run: bool = False,
        adopt: bool = False,
    ) -> list[ApplyOutcome]:
        """Inner body of :meth:`apply_enterprise_plan` - see the handler docstring."""
        return self._enterprise_handler().apply_enterprise_plan_inner(
            plan, manifest, mc_params, dry_run=dry_run, adopt=adopt
        )

    def discover_governance_transfer(self, manifest_source: Any) -> dict[str, Any]:
        """Commander readback for governance_transfer not yet available."""
        return self._enterprise_handler().discover_governance_transfer(manifest_source)

    def apply_governance_transfer_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply governance ownership-transfer rows through Commander."""
        return self._enterprise_handler().apply_governance_transfer_plan(plan, dry_run=dry_run)

    def _apply_role_enforcements(
        self,
        role_identifier: str,
        enforcement_flags: list[str],
    ) -> None:
        return self._enterprise_handler().apply_role_enforcements(
            role_identifier, enforcement_flags
        )

    def discover_scim_endpoints(self, manifest_source: Any) -> dict[str, Any]:
        """Return live SCIM endpoints keyed by scim_id string."""
        return self._enterprise_handler().discover_scim_endpoints(manifest_source)

    def _discover_scim_structural_state(
        self, *, manifest_name: str | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        """Return fresh enterprise structural rows (nodes/roles/teams/users) for SCIM diff (C328)."""
        return self._enterprise_handler()._discover_scim_structural_state(
            manifest_name=manifest_name
        )

    def apply_device_approval_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Approve pending Keeper devices via ``enterprise/approve_user_devices``."""
        return self._enterprise_handler().apply_device_approval_plan(plan, dry_run=dry_run)

    def discover_device_approval(self, manifest_source: Any) -> dict[str, Any]:
        """Return live pending device-approval state for the enterprise."""
        return self._enterprise_handler().discover_device_approval(manifest_source)


__all__ = [
    "_ENTERPRISE_NODE_REF_PREFIX",
    "_ENTERPRISE_ROLE_REF_PREFIX",
    "_ENTERPRISE_TEAM_REF_PREFIX",
    "EnterpriseHandler",
    "_EnterpriseMixin",
    "_ensure_enterprise_snapshot_for_role_enforcement",
    "_ensure_keepercommander_version_for_apply",
    "_resolve_external_node_uid_refs",
    "_resolve_external_role_uid_refs",
    "_resolve_node_ref_to_display_name",
    "_resolve_role_label",
    "_row_field",
    "_strip_node_ref",
    "_strip_role_ref",
    "_strip_team_ref",
]
