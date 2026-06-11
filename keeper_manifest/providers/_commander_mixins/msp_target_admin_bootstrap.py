"""Mixin wrapper — ``msp-target-admin-bootstrap.v1`` resource family.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap`.
The mixin keeps every historical method name on ``CommanderCliProvider`` (all
public, preserving the characterization surface) and wires the handler with
provider-bound callables so monkeypatched provider methods keep working.

Private implementation module. Not a public API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
    LOGGER,
    MspTargetAdminBootstrapHandler,
    _build_otpauth_uri,
    _find_user_keeper_uid_by_email,
    _import_authenticate_as_bootstrapped_user,
    _import_commander_api,
    _import_commander_record_management,
    _import_commander_vault,
    _import_create_enterprise_user_command,
    _import_enterprise_user_command,
    _import_pyotp,
    _read_msp_device_identity,
    _TotpWriteSkipped,
)

if TYPE_CHECKING:
    pass


class _MspTargetAdminBootstrapMixin:
    """Method carrier — ``msp-target-admin-bootstrap.v1`` resource family (delegates to handler)."""

    if TYPE_CHECKING:
        # Cross-mixin contracts the apply wire relies on.
        def _get_keeper_params(self) -> Any: ...
        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...
        def discover_enterprise_for_target_mc(
            self, target_mc: str | int | None, *, dry_run: bool = False
        ) -> dict[str, Any]: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _msp_target_admin_bootstrap_handler(self) -> MspTargetAdminBootstrapHandler:
        """Build a MspTargetAdminBootstrapHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time — class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        import keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap as _self_module  # noqa: PLC0415

        return MspTargetAdminBootstrapHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_mc_context=lambda mc, fn: self._with_mc_context(mc, fn),
            discover_enterprise_for_target_mc=(
                lambda target_mc, *, dry_run=False: self.discover_enterprise_for_target_mc(
                    target_mc, dry_run=dry_run
                )
            ),
            import_create_enterprise_user_command=lambda: (
                _self_module._import_create_enterprise_user_command()
            ),
            import_commander_api=lambda: _self_module._import_commander_api(),
            import_commander_vault=lambda: _self_module._import_commander_vault(),
            import_commander_record_management=lambda: (
                _self_module._import_commander_record_management()
            ),
            import_pyotp=lambda: _self_module._import_pyotp(),
            import_authenticate_as_bootstrapped_user=lambda: (
                _self_module._import_authenticate_as_bootstrapped_user()
            ),
            import_enterprise_user_command=lambda: _self_module._import_enterprise_user_command(),
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def discover_target_admin_bootstrap_users(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Return the list of users in the target MC for diff-engine input."""
        return self._msp_target_admin_bootstrap_handler().discover_target_admin_bootstrap_users(
            target_mc, dry_run=dry_run
        )

    def discover_msp_target_admin_bootstrap(self, manifest_source: Any) -> list[dict[str, Any]]:
        """Return live bootstrap admin users for a target managed company."""
        return self._msp_target_admin_bootstrap_handler().discover_msp_target_admin_bootstrap(
            manifest_source
        )

    def apply_msp_target_admin_bootstrap_plan(
        self,
        plan: Plan,
        manifest: MspTargetAdminBootstrapManifestV1,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply each plan change. CREATE goes through Commander; NOOP/CONFLICT pass through."""
        handler = self._msp_target_admin_bootstrap_handler()
        # Wire patchable private methods through self so instance-level
        # monkeypatches (tests set provider._try_enrol_totp_via_auth_as_user = ...)
        # are respected at call time.
        handler._try_enrol_totp_via_auth_as_user = (  # type: ignore[method-assign]
            lambda **kw: self._try_enrol_totp_via_auth_as_user(**kw)
        )
        handler._write_totp_to_stash_record = (  # type: ignore[method-assign]
            lambda **kw: self._write_totp_to_stash_record(**kw)
        )
        return handler.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=dry_run)

    def _try_enrol_totp_via_auth_as_user(
        self,
        *,
        mc_params: Any,
        row: Any,
        stashed_record_uid: str,
    ) -> Any:
        """Delegation stub — private method exposed for test monkeypatching."""
        return self._msp_target_admin_bootstrap_handler()._try_enrol_totp_via_auth_as_user(
            mc_params=mc_params, row=row, stashed_record_uid=stashed_record_uid
        )

    def _write_totp_to_stash_record(
        self,
        *,
        mc_params: Any,
        stashed_record_uid: str,
        otpauth_uri: str,
    ) -> None:
        """Delegation stub — private method exposed for direct test calls."""
        return self._msp_target_admin_bootstrap_handler()._write_totp_to_stash_record(
            mc_params=mc_params, stashed_record_uid=stashed_record_uid, otpauth_uri=otpauth_uri
        )


__all__ = [
    "LOGGER",
    "MspTargetAdminBootstrapHandler",
    "_MspTargetAdminBootstrapMixin",
    "_TotpWriteSkipped",
    "_build_otpauth_uri",
    "_find_user_keeper_uid_by_email",
    "_import_authenticate_as_bootstrapped_user",
    "_import_commander_api",
    "_import_commander_record_management",
    "_import_commander_vault",
    "_import_create_enterprise_user_command",
    "_import_enterprise_user_command",
    "_import_pyotp",
    "_read_msp_device_identity",
]
