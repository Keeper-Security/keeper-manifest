"""Handler for the ``msp-target-admin-bootstrap.v1`` resource family.

Holds the Commander-touching bootstrap logic previously carried by
``keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap._MspTargetAdminBootstrapMixin``.
All provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import logging
import re as _re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.domains.msp.msp_target_admin_bootstrap_diff import RESOURCE_TYPE
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
    resource_conflict_outcome,
    resource_noop_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.executor import execute_sealed_operation
from keeper_manifest.providers._gateway.operations import (
    VaultRecordUpdateIntent,
    VaultRecordUpdateReadbackSnapshot,
)
from keeper_manifest.providers._gateway.scope import startup_scope_from_params
from keeper_manifest.providers._write_leases import (
    acquire_write_lease,
    require_verified_owner_flag,
)

LOGGER = logging.getLogger("keeper_manifest.providers.commander.msp_target_admin_bootstrap")


class _TotpWriteSkipped(RuntimeError):
    """Internal signal - TOTP seed-stash write is not possible on these params.

    Raised by :meth:`MspTargetAdminBootstrapHandler._write_totp_to_stash_record`
    when the stash record is not present in ``mc_params.record_cache`` (e.g.
    test stubs, or a Commander session that hydrates records lazily). The
    caller catches the signal, logs it at WARN, and marks the apply outcome
    with ``totp_stash_write_succeeded=False`` + ``totp_enrolment_required=True``
    so operators can see exactly what happened.

    Never escapes the handler - strictly an internal control-flow primitive.
    """


# ── COMMANDER IMPORT HOOKS ──────────────────────────────────────────────────


def _import_create_enterprise_user_command() -> type:
    """Lazy import - raise :class:`CapabilityError` on missing Commander."""
    try:
        from keeper_manifest.providers._commander_facade import import_commander_attr

        return import_commander_attr(
            "keepercommander.commands.enterprise_create_user",
            "CreateEnterpriseUserCommand",
        )
    except (ImportError, AttributeError) as exc:
        raise CapabilityError.from_command(
            family="msp-target-admin-bootstrap.v1",
            command="CreateEnterpriseUserCommand",
            exc=exc,
            reason=(
                f"Commander CreateEnterpriseUserCommand is unavailable: {type(exc).__name__}: {exc}"
            ),
            resource_type=RESOURCE_TYPE,
            next_action=(
                "pip install 'keepercommander>=18.0.0,<19' to provision MC admin "
                "users; or run keeper-manifest against the mock provider for "
                "plan-only smoke."
            ),
        ) from exc


def _import_commander_module_or_error(module_name: str) -> Any:
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        return import_commander_module(module_name)
    except ImportError as exc:
        raise CapabilityError(
            reason=f"{module_name} unavailable: {exc}",
            resource_type=RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc


def _import_commander_api() -> Any:
    """Lazy import for ``keepercommander.api`` - same capability-error wrapping."""
    return _import_commander_module_or_error("keepercommander.api")


def _import_commander_vault() -> Any:
    """Lazy import for ``keepercommander.vault`` (typed record / typed field)."""
    return _import_commander_module_or_error("keepercommander.vault")


def _import_commander_record_management() -> Any:
    """Lazy import for ``keepercommander.record_management``."""
    return _import_commander_module_or_error("keepercommander.record_management")


def _import_enterprise_user_command() -> type:
    """Lazy import - Y₂.2 role-attach wire."""
    try:
        from keeper_manifest.providers._commander_facade import import_commander_attr

        return import_commander_attr("keepercommander.commands.enterprise", "EnterpriseUserCommand")
    except (ImportError, AttributeError) as exc:
        raise CapabilityError.from_command(
            family="msp-target-admin-bootstrap.v1",
            command="EnterpriseUserCommand",
            exc=exc,
            reason=(f"Commander EnterpriseUserCommand is unavailable: {type(exc).__name__}: {exc}"),
            resource_type=RESOURCE_TYPE,
            next_action=(
                "pip install 'keepercommander>=18.0.0,<19' to attach the "
                "Keeper Administrator role to bootstrapped MC admins; or set "
                "admin: false on the row to skip role attach"
            ),
        ) from exc


def _import_authenticate_as_bootstrapped_user() -> Any:
    """Lazy import for the auth-as-user helper."""
    from keeper_manifest.providers._commander_mixins.auth_as_user import (
        authenticate_as_bootstrapped_user,
    )

    return authenticate_as_bootstrapped_user


def _import_two_factor_pb2() -> Any:
    """Lazy import for ``keepercommander.proto.APIRequest_pb2``."""
    return _import_commander_module_or_error("keepercommander.proto.APIRequest_pb2")


# ── TOTP / MFA HELPERS ──────────────────────────────────────────────────────

_BASE32_SEED_RE = _re.compile(r"^[A-Z2-7]+=*$")


def _import_pyotp() -> Any:
    """Lazy import for :mod:`pyotp` - base32 secret generation."""
    try:
        import pyotp
    except ImportError as exc:
        raise CapabilityError(
            reason=f"pyotp unavailable: {exc}",
            resource_type=RESOURCE_TYPE,
            next_action=(
                "pip install pyotp (already a transitive dep of keepercommander); "
                "or set enrol_totp: false on the admin_bootstraps row to opt out"
            ),
        ) from exc
    return pyotp


def _generate_channel_uid() -> bytes:
    """Generate a 16-byte random channel UID for ``TwoFactorAddRequest``."""
    import secrets

    return secrets.token_bytes(16)


def _build_otpauth_uri(*, issuer: str, email: str, secret_base32: str) -> str:
    """Build the standard ``otpauth://totp/...`` URI for authenticator apps."""
    from urllib.parse import quote

    label = quote(f"{issuer}:{email}", safe="")
    issuer_q = quote(issuer, safe="")
    return f"otpauth://totp/{label}?secret={secret_base32}&issuer={issuer_q}"


# ── DEVICE APPROVAL ────────────────────────────────────────────────────────


def _read_msp_device_identity(msp_params: Any) -> tuple[str, str]:
    """Read device_token + private_key from MSP ``KeeperParams``."""
    config = getattr(msp_params, "config", None) or {}
    device_token = (
        getattr(msp_params, "device_token", None)
        or (config.get("device_token") if isinstance(config, Mapping) else None)
        or ""
    )
    device_private_key = (
        getattr(msp_params, "device_private_key", None)
        or (config.get("private_key") if isinstance(config, Mapping) else None)
        or ""
    )
    device_token = str(device_token).strip()
    device_private_key = str(device_private_key).strip()
    if not device_token:
        raise CapabilityError.from_command(
            family="msp-target-admin-bootstrap.v1",
            command="CreateEnterpriseUserCommand",
            reason=(
                "MSP admin session has no approved device_token; "
                "CreateEnterpriseUserCommand cannot provision the MC admin"
            ),
            resource_type=RESOURCE_TYPE,
            next_action=(
                "log in with an approved MSP Commander device "
                "(`keeper login --device-token <token>`) and retry"
            ),
        )
    if not device_private_key:
        raise CapabilityError.from_command(
            family="msp-target-admin-bootstrap.v1",
            command="CreateEnterpriseUserCommand",
            reason=(
                "MSP admin session is missing device_private_key; "
                "the Commander config must include the approved device's private key"
            ),
            resource_type=RESOURCE_TYPE,
            next_action=(
                "ensure your MSP admin's Commander config carries `private_key` "
                "(re-login with the existing approved device or use `keeper device-add`)"
            ),
        )
    return device_token, device_private_key


# ── ENTERPRISE SCAFFOLD ────────────────────────────────────────────────────


def _create_user_kwargs(row: Any) -> dict[str, Any]:
    """Build Commander kwargs for ``CreateEnterpriseUserCommand.execute``."""
    kwargs: dict[str, Any] = {
        "email": row.email,
        "verbose": False,
    }
    if row.name:
        kwargs["name"] = row.name
    if row.node:
        kwargs["node"] = row.node
    if row.folder:
        kwargs["folder"] = row.folder
    return kwargs


def _find_user_keeper_uid_by_email(mc_params: Any, email: str) -> str | None:
    """Resolve a newly-provisioned user's ``enterpriseUserId`` by email."""
    enterprise = getattr(mc_params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        return None
    users = enterprise.get("users")
    if not isinstance(users, Iterable):
        return None
    target = email.strip().casefold()
    for user in users:
        if not isinstance(user, Mapping):
            continue
        live_email = str(user.get("username") or user.get("email") or "").strip().casefold()
        if live_email == target:
            uid = user.get("enterprise_user_id") or user.get("enterpriseUserId")
            return str(uid) if uid is not None else None
    return None


# ── TYPE ALIASES ────────────────────────────────────────────────────────────

GetKeeperParams = Callable[[], Any]
WithMcContext = Callable[[Any, Callable], Any]
DiscoverEnterpriseForTargetMc = Callable[..., dict[str, Any]]


# ── HANDLER ────────────────────────────────────────────────────────────────


class MspTargetAdminBootstrapHandler:
    """Commander plan/apply + discover helpers for ``msp-target-admin-bootstrap.v1``.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_mc_context: WithMcContext,
        discover_enterprise_for_target_mc: DiscoverEnterpriseForTargetMc,
        import_create_enterprise_user_command: Callable[[], type],
        import_commander_api: Callable[[], Any],
        import_commander_vault: Callable[[], Any],
        import_commander_record_management: Callable[[], Any],
        import_pyotp: Callable[[], Any],
        import_authenticate_as_bootstrapped_user: Callable[[], Any],
        import_enterprise_user_command: Callable[[], type],
        try_enrol_totp_via_auth_as_user_route: Callable[..., Any] | None = None,
        write_totp_to_stash_record_route: Callable[..., Any] | None = None,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_mc_context = with_mc_context
        self._discover_enterprise_for_target_mc = discover_enterprise_for_target_mc
        self._import_create_enterprise_user_command = import_create_enterprise_user_command
        self._import_commander_api = import_commander_api
        self._import_commander_vault = import_commander_vault
        self._import_commander_record_management = import_commander_record_management
        self._import_pyotp = import_pyotp
        self._import_authenticate_as_bootstrapped_user = import_authenticate_as_bootstrapped_user
        self._import_enterprise_user_command = import_enterprise_user_command
        # Provider-routed seams
        self._try_enrol_totp_via_auth_as_user_route = try_enrol_totp_via_auth_as_user_route
        self._write_totp_to_stash_record_route = write_totp_to_stash_record_route

    # ── PROVIDER-ROUTED DISPATCH HELPERS ──────────────────────────────

    def _route_try_enrol_totp_via_auth_as_user(
        self, **kwargs: Any
    ) -> tuple[str, str | None] | None:
        if self._try_enrol_totp_via_auth_as_user_route is not None:
            return self._try_enrol_totp_via_auth_as_user_route(**kwargs)
        return self._try_enrol_totp_via_auth_as_user(**kwargs)

    def _route_write_totp_to_stash_record(self, **kwargs: Any) -> None:
        if self._write_totp_to_stash_record_route is not None:
            self._write_totp_to_stash_record_route(**kwargs)
            return
        self._write_totp_to_stash_record(**kwargs)

    # ── PLAN-TIME DISCOVERY ────────────────────────────────────────────

    def discover_target_admin_bootstrap_users(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Return the list of users in the target MC for diff-engine input."""
        tree = self._discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)
        users = tree.get("users") if isinstance(tree, Mapping) else None
        if not isinstance(users, list):
            return []
        return [dict(u) for u in users if isinstance(u, Mapping)]

    def discover_msp_target_admin_bootstrap(self, manifest_source: Any) -> list[dict[str, Any]]:
        """Return live bootstrap admin users for a target managed company."""
        target_mc = (
            manifest_source.get("target_mc")
            if isinstance(manifest_source, Mapping)
            else getattr(manifest_source, "target_mc", manifest_source)
        )
        return self.discover_target_admin_bootstrap_users(target_mc)

    # ── ADMIN BOOTSTRAP APPLY ──────────────────────────────────────────

    def apply_msp_target_admin_bootstrap_plan(
        self,
        plan: Plan,
        manifest: MspTargetAdminBootstrapManifestV1,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply each plan change. CREATE goes through Commander; NOOP/CONFLICT pass through."""
        outcomes: list[ApplyOutcome] = []
        row_by_uid_ref = {row.uid_ref: row for row in manifest.admin_bootstraps}

        for change in plan.changes:
            uid_ref = change.uid_ref or ""

            if change.kind is ChangeKind.NOOP:
                outcomes.append(
                    resource_noop_outcome(
                        change,
                        uid_ref=uid_ref,
                        resource_type=RESOURCE_TYPE,
                        default_reason="email match",
                    )
                )
                continue

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    resource_conflict_outcome(
                        change,
                        uid_ref=uid_ref,
                        resource_type=RESOURCE_TYPE,
                    )
                )
                continue

            if change.kind is not ChangeKind.CREATE:
                outcomes.append(self._unsupported_change_outcome(uid_ref=uid_ref, change=change))
                continue

            row = self._row_for_create_change(uid_ref=uid_ref, row_by_uid_ref=row_by_uid_ref)

            if dry_run:
                outcomes.append(
                    self._dry_run_create_outcome(
                        uid_ref=uid_ref,
                        row=row,
                        target_mc=manifest.target_mc,
                    )
                )
                continue

            outcomes.append(self._apply_one_create(row=row, target_mc=manifest.target_mc))
        return outcomes

    def _unsupported_change_outcome(self, *, uid_ref: str, change: Any) -> ApplyOutcome:
        """Build the guard outcome for non-CREATE changes in a bootstrap-only family."""
        return outcome(
            change,
            change.kind.value,
            {
                "reason": (
                    "msp-target-admin-bootstrap.v1 is bootstrap-only; "
                    f"refusing to apply {change.kind.value!r} change"
                ),
                "resource_type": RESOURCE_TYPE,
            },
            uid_ref=uid_ref,
        )

    def _row_for_create_change(
        self,
        *,
        uid_ref: str,
        row_by_uid_ref: Mapping[str, Any],
    ) -> Any:
        """Return the manifest row for a CREATE change or raise on desync."""
        row = row_by_uid_ref.get(uid_ref)
        if row is not None:
            return row
        raise CapabilityError(
            reason=(
                f"plan CREATE row uid_ref={uid_ref!r} has no matching "
                f"manifest admin_bootstraps[] entry - plan/manifest mismatch"
            ),
            uid_ref=uid_ref,
            resource_type=RESOURCE_TYPE,
            next_action=("regenerate plan from the same manifest you intend to apply"),
        )

    def _dry_run_create_outcome(
        self,
        *,
        uid_ref: str,
        row: Any,
        target_mc: str | int,
    ) -> ApplyOutcome:
        """Build the dry-run outcome for a CREATE row without touching Commander."""
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid="",
            action="create",
            details={
                "dry_run": True,
                "resource_type": RESOURCE_TYPE,
                "email": row.email,
                "target_mc": target_mc,
            },
        )

    # ── SINGLE-ROW CREATE ──────────────────────────────────────────────

    def _apply_one_create(self, *, row: Any, target_mc: str | int) -> ApplyOutcome:
        """Provision one MC admin via ``CreateEnterpriseUserCommand``."""
        command_cls = self._import_create_enterprise_user_command()
        api = self._import_commander_api()

        msp_params = self._get_keeper_params()
        device_token, device_private_key = _read_msp_device_identity(msp_params)

        result = self._with_mc_context(
            target_mc,
            lambda mc_params: self._run_create_inside_mc(
                mc_params=mc_params,
                row=row,
                target_mc=target_mc,
                command_cls=command_cls,
                api=api,
                device_token=device_token,
                device_private_key=device_private_key,
            ),
        )

        record_uid = result.get("record_uid")
        if record_uid is None:
            return self._create_failed_outcome(row=row)

        keeper_uid = result.get("keeper_uid") or ""
        details = self._create_success_details(
            row=row,
            target_mc=target_mc,
            record_uid=record_uid,
            result=result,
        )
        return ApplyOutcome(
            uid_ref=row.uid_ref,
            keeper_uid=str(keeper_uid),
            action="create",
            details=details,
        )

    def _run_create_inside_mc(
        self,
        *,
        mc_params: Any,
        row: Any,
        target_mc: str | int,
        command_cls: type,
        api: Any,
        device_token: str,
        device_private_key: str,
    ) -> dict[str, Any]:
        """Run the Commander CREATE flow inside an MC-scoped params object."""
        self._bind_msp_device_identity(
            mc_params=mc_params,
            device_token=device_token,
            device_private_key=device_private_key,
        )

        LOGGER.info(
            "msp-target-admin-bootstrap apply: provisioning %s in MC %s",
            row.email,
            target_mc,
        )

        record_uid = command_cls().execute(mc_params, **_create_user_kwargs(row))
        if record_uid is None:
            return {"record_uid": None}

        api.sync_down(mc_params)
        api.query_enterprise(mc_params)
        keeper_uid = _find_user_keeper_uid_by_email(mc_params, row.email)

        totp_state = self._maybe_enrol_totp_on_stash_record(
            mc_params=mc_params,
            row=row,
            stashed_record_uid=str(record_uid),
        )

        # Requested server-side TOTP enrollment is a success invariant for
        # EVERY created bootstrap user, independent of row.admin. Never attach
        # the privileged admin role or report action="create" success when
        # server-side 2FA enrollment did not complete/verify or stash
        # persistence failed. A locally written oneTimeCode stash field is not
        # proof of Keeper-side enrollment.
        if totp_state.get("totp_requested") and (
            not totp_state.get("totp_enrolled_server_side", False)
            or totp_state.get("totp_enrolment_required", False)
            or not totp_state.get("totp_stash_write_succeeded", False)
        ):
            is_admin = bool(getattr(row, "admin", True))
            role_note = (
                "admin role attachment was intentionally skipped"
                if is_admin
                else "non-admin user provisioning is incomplete and not login-ready"
            )
            server_enrolled = bool(totp_state.get("totp_enrolled_server_side", False))
            if server_enrolled:
                reason = (
                    "bootstrap user created and server-side TOTP enrolled, but "
                    f"stash record write failed; {role_note}"
                )
                next_action = (
                    f"do not treat {row.email} as login-ready; user exists in Keeper "
                    f"with server-side 2FA enrolled, but stash record {record_uid} is "
                    f"incomplete. Recover stash record {record_uid} or clean up via "
                    f"`enterprise-user --delete {row.email}` before retrying"
                )
            else:
                reason = (
                    "bootstrap user created but server-side TOTP enrollment did not "
                    f"complete; {role_note} (a locally written oneTimeCode stash field "
                    "is not proof of Keeper-side 2FA enrollment)"
                )
                next_action = (
                    f"do not treat {row.email} as login-ready; user was created in "
                    f"Keeper (stash record {record_uid}) without verified server-side "
                    f"2FA. Complete server-side TOTP enrollment and verify both Keeper "
                    f"2FA status and stash record {record_uid}, or clean up via "
                    f"`enterprise-user --delete {row.email}` before retrying"
                )
            mfa_status = {
                "requested": bool(totp_state.get("totp_requested", False)),
                "enrolled_server_side": server_enrolled,
                "enrolment_required": bool(totp_state.get("totp_enrolment_required", False)),
                "stash_write_succeeded": bool(totp_state.get("totp_stash_write_succeeded", False)),
                "restash_succeeded": bool(totp_state.get("restash_succeeded", False)),
                "seed_source": totp_state.get("totp_seed_source"),
                "issuer": totp_state.get("totp_issuer"),
            }
            raise CapabilityError.from_command(
                family=RESOURCE_TYPE,
                reason=reason,
                resource_type=RESOURCE_TYPE,
                next_action=next_action,
                context={
                    "provisioning_state": "incomplete_totp_enrolment",
                    "email": str(row.email),
                    "admin": is_admin,
                    "keeper_uid": keeper_uid,
                    "record_uid": str(record_uid),
                    "login_ready": False,
                    "mfa_status": mfa_status,
                },
            )

        role_state = self._maybe_attach_admin_role(
            mc_params=mc_params,
            row=row,
        )

        return {
            "record_uid": str(record_uid),
            "keeper_uid": keeper_uid,
            **totp_state,
            **role_state,
        }

    @staticmethod
    def _bind_msp_device_identity(
        *,
        mc_params: Any,
        device_token: str,
        device_private_key: str,
    ) -> None:
        """Bind the MSP admin's approved device identity onto MC params."""
        mc_params.device_token = device_token
        mc_params.device_private_key = device_private_key
        try:
            mc_params.config["device_token"] = device_token
            mc_params.config["private_key"] = device_private_key
        except (AttributeError, TypeError):
            pass

    def _create_failed_outcome(self, *, row: Any) -> ApplyOutcome:
        """Build the CREATE failure outcome when Commander returns no record UID."""
        return ApplyOutcome(
            uid_ref=row.uid_ref,
            keeper_uid="",
            action="create",
            details={
                "apply_failed": True,
                "resource_type": RESOURCE_TYPE,
                "email": row.email,
                "reason": (
                    "CreateEnterpriseUserCommand returned None - Commander "
                    "skipped the provision (verbose=True printed credentials "
                    "to stdout instead of returning record_uid, or the call "
                    "errored silently)"
                ),
                "next_action": (
                    "rerun the apply with the manifest row's verbose=false "
                    "(default) and check the upstream Commander logs for "
                    "reserved-domain / node-not-found warnings"
                ),
            },
        )

    def _create_success_details(
        self,
        *,
        row: Any,
        target_mc: str | int,
        record_uid: Any,
        result: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Build non-secret CREATE outcome details from the MC apply result."""
        details: dict[str, Any] = {
            "dry_run": False,
            "resource_type": RESOURCE_TYPE,
            "email": row.email,
            "stashed_record_uid": record_uid,
            "target_mc": target_mc,
        }
        details["totp_requested"] = bool(result.get("totp_requested"))
        details["totp_enrolled_server_side"] = bool(result.get("totp_enrolled_server_side"))
        details["totp_enrolment_required"] = bool(result.get("totp_enrolment_required"))
        if result.get("totp_issuer"):
            details["totp_issuer"] = result["totp_issuer"]
        if result.get("totp_requested"):
            details["totp_seed_source"] = result.get("totp_seed_source") or "operator-vault"
            details["restash_succeeded"] = bool(result.get("restash_succeeded"))
        details["role_attached"] = list(result.get("role_attached") or [])
        if result.get("role_attach_skipped_no_admin_role"):
            details["role_attach_skipped_no_admin_role"] = True
        if result.get("role_attach_failed"):
            details["role_attach_failed"] = True
            details["role_attach_next_action"] = result.get("role_attach_next_action") or (
                "rerun `enterprise-user --add-role 'Keeper Administrator' "
                f"{row.email}` against the MC manually"
            )
        return details

    # ── TOTP / MFA ENROLMENT ───────────────────────────────────────────

    def _maybe_enrol_totp_on_stash_record(
        self,
        *,
        mc_params: Any,
        row: Any,
        stashed_record_uid: str,
    ) -> dict[str, Any]:
        """Generate + stash a TOTP secret on a freshly-created bootstrap user."""
        enrol_totp = bool(getattr(row, "enrol_totp", True))
        if not enrol_totp:
            return {
                "totp_requested": False,
                "totp_enrolled_server_side": False,
                "totp_enrolment_required": False,
                "totp_issuer": None,
            }

        issuer = str(getattr(row, "totp_issuer", "Keeper Manifest") or "Keeper Manifest")
        email = str(row.email)

        try:
            pyotp = self._import_pyotp()
            secret_base32 = pyotp.random_base32()
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            LOGGER.error(
                "TOTP secret generation failed for %s: %s - falling back to "
                "no-TOTP state, operator must remediate manually",
                email,
                type(exc).__name__,
            )
            return {
                "totp_requested": True,
                "totp_enrolled_server_side": False,
                "totp_enrolment_required": True,
                "totp_issuer": issuer,
                "totp_secret_generation_failed": True,  # nosec B105
            }

        local_otpauth_uri = _build_otpauth_uri(
            issuer=issuer, email=email, secret_base32=secret_base32
        )

        auth_as_user_result = self._route_try_enrol_totp_via_auth_as_user(
            mc_params=mc_params,
            row=row,
            stashed_record_uid=stashed_record_uid,
        )
        rotated_password: str | None = None
        if auth_as_user_result is not None:
            server_seed, rotated_password = auth_as_user_result
            authoritative_uri = _build_otpauth_uri(
                issuer=issuer, email=email, secret_base32=server_seed
            )
            seed_source = "server-generated"
            enrolled_server_side = True
            LOGGER.info(
                "TOTP seed rotated: locally-generated seed replaced with "
                "server-enrolled seed for %s",
                email,
            )
        else:
            authoritative_uri = local_otpauth_uri
            seed_source = "operator-vault"
            enrolled_server_side = False

        if enrolled_server_side and not rotated_password:
            # The auth-as-user flow rotates the MC-admin master password as a
            # side effect of authentication. If we can't recover the new
            # password here, the account is left with a lost/inaccessible
            # credential - fail closed rather than silently discarding it.
            raise CapabilityError.from_command(
                family=RESOURCE_TYPE,
                reason=(
                    "auth-as-user TOTP enrolment rotated the bootstrap "
                    "admin's master password but no new password was "
                    "returned to persist to the stash record"
                ),
                resource_type=RESOURCE_TYPE,
                next_action=(
                    "reset the account's password manually via the MC "
                    "console and re-stash it before retrying the bootstrap"
                ),
                context={"email": email, "stashed_record_uid": stashed_record_uid},
            )

        try:
            self._route_write_totp_to_stash_record(
                mc_params=mc_params,
                stashed_record_uid=stashed_record_uid,
                otpauth_uri=authoritative_uri,
                new_password=rotated_password,
            )
            wrote_to_stash = True
        except _TotpWriteSkipped as skipped:
            LOGGER.warning(
                "TOTP seed-stash write skipped for %s (record_uid=%s): %s",
                email,
                stashed_record_uid,
                skipped,
            )
            wrote_to_stash = False
        except (CapabilityError, PermissionError):
            raise
        except Exception as exc:  # noqa: BLE001
            LOGGER.error(
                "TOTP seed-stash write failed for %s (record_uid=%s): %s - "
                "operator must remediate manually",
                email,
                stashed_record_uid,
                type(exc).__name__,
            )
            wrote_to_stash = False

        return {
            "totp_requested": True,
            "totp_enrolled_server_side": bool(enrolled_server_side),
            "totp_enrolment_required": not bool(enrolled_server_side),
            "totp_issuer": issuer,
            "totp_stash_write_succeeded": wrote_to_stash,
            "totp_seed_source": seed_source,
            "restash_succeeded": wrote_to_stash,
        }

    # ── AUTH-AS-USER TOTP ENROLMENT ────────────────────────────────────

    def _try_enrol_totp_via_auth_as_user(
        self,
        *,
        mc_params: Any,
        row: Any,
        stashed_record_uid: str,
    ) -> tuple[str, str | None] | None:
        """Authenticate AS the user and run the standard TOTP self-enrolment.

        Returns a ``(normalised_seed, rotated_password)`` tuple on success -
        ``rotated_password`` is the new master password the auth-as-user
        flow rotated as a side effect, which the caller must persist to the
        stash record.
        """
        if not bool(getattr(row, "enrol_totp", True)):
            return None

        auth_result = self._authenticate_for_totp_enrolment(
            mc_params=mc_params,
            row=row,
            stashed_record_uid=stashed_record_uid,
        )
        if auth_result is None:
            return None
        authenticated_params, rotated_password = auth_result

        try:
            seed_request = self._request_totp_seed(
                authenticated_params=authenticated_params,
                email=str(row.email),
            )
            if seed_request is None:
                return None

            api, apirq_pb2, channel_uid, normalised_seed = seed_request
            if self._validate_totp_seed(
                api=api,
                apirq_pb2=apirq_pb2,
                authenticated_params=authenticated_params,
                channel_uid=channel_uid,
                normalised_seed=normalised_seed,
                email=str(row.email),
            ):
                return normalised_seed, rotated_password
            return None
        except CapabilityError as exc:
            LOGGER.warning(
                "TOTP server-side enrol surfaced CapabilityError for %s: %s - "
                "falling back to seed-stash",
                str(row.email),
                exc,
            )
            return None

    def _authenticate_for_totp_enrolment(
        self,
        *,
        mc_params: Any,
        row: Any,
        stashed_record_uid: str,
    ) -> tuple[Any, str | None] | None:
        """Read the stash OTP and authenticate as the bootstrapped user.

        Returns a ``(authenticated_params, new_password)`` tuple. The
        auth-as-user flow rotates the target account's master password as a
        side effect of authenticating with the one-time password; the
        rotated password is returned so callers can persist it back to the
        stash record rather than silently discarding it.
        """
        otp = self._read_one_time_password_from_stash(
            mc_params=mc_params,
            stashed_record_uid=stashed_record_uid,
        )
        if not otp:
            LOGGER.warning(
                "auth-as-user TOTP enrol skipped for %s: stash record carries "
                "no OTP (cannot authenticate as user) - falling back to seed-stash",
                getattr(row, "email", "<unknown>"),
            )
            return None

        try:
            authenticate_fn = self._import_authenticate_as_bootstrapped_user()
            authenticated_params, new_password = authenticate_fn(
                self._get_keeper_params(),
                email=str(row.email),
                one_time_password=otp,
                target_mc=getattr(row, "_target_mc", None)
                or mc_params.enterprise.get("name")
                or "",
                target_mc_params=mc_params,
            )
            return authenticated_params, new_password
        except CapabilityError as exc:
            LOGGER.warning(
                "auth-as-user failed for %s: %s - falling back to seed-stash",
                getattr(row, "email", "<unknown>"),
                exc,
            )
            return None
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning(
                "auth-as-user raised unexpected error for %s: %s - falling back to seed-stash",
                getattr(row, "email", "<unknown>"),
                type(exc).__name__,
            )
            return None

    def _request_totp_seed(
        self,
        *,
        authenticated_params: Any,
        email: str,
    ) -> tuple[Any, Any, bytes, str] | None:
        """Request a server-generated TOTP seed for an authenticated user."""
        api = self._import_commander_api()
        apirq_pb2 = _import_two_factor_pb2()

        channel_uid = _generate_channel_uid()
        add_rq = apirq_pb2.TwoFactorAddRequest(
            channelType=apirq_pb2.TWO_FA_CT_TOTP,
            channel_uid=channel_uid,
            channelName="Keeper Manifest Bootstrap",
        )
        try:
            add_rs = api.communicate_rest(
                authenticated_params,
                add_rq,
                "authentication/2fa_add",
                rs_type=apirq_pb2.TwoFactorAddResponse,
            )
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning(
                "2fa_add POST failed for %s: %s - falling back to seed-stash",
                email,
                type(exc).__name__,
            )
            return None

        server_seed = str(getattr(add_rs, "challenge", "") or "")
        if not server_seed:
            LOGGER.warning(
                "2fa_add returned empty challenge for %s - falling back to seed-stash",
                email,
            )
            return None

        normalised_seed = server_seed.upper()
        if not _BASE32_SEED_RE.match(normalised_seed):
            LOGGER.warning(
                "2fa_add returned non-base32 seed for %s (length=%d) - "
                "refusing to compute TOTP code; falling back to seed-stash",
                email,
                len(server_seed),
            )
            return None
        return api, apirq_pb2, channel_uid, normalised_seed

    def _validate_totp_seed(
        self,
        *,
        api: Any,
        apirq_pb2: Any,
        authenticated_params: Any,
        channel_uid: bytes,
        normalised_seed: str,
        email: str,
    ) -> bool:
        """Validate a server TOTP seed, retrying once on code mismatch."""
        pyotp = self._import_pyotp()
        totp_obj = pyotp.TOTP(normalised_seed)

        attempts = 0
        max_attempts = 2
        while attempts < max_attempts:
            attempts += 1
            code = str(totp_obj.now())
            validate_rq = apirq_pb2.TwoFactorValidateRequest(
                valueType=apirq_pb2.TWO_FA_CODE_TOTP,
                value=code,
                channel_uid=channel_uid,
                expireIn=apirq_pb2.TWO_FA_EXP_IMMEDIATELY,
            )
            try:
                api.communicate_rest(
                    authenticated_params,
                    validate_rq,
                    "authentication/2fa_add_validate",
                    rs_type=apirq_pb2.TwoFactorValidateResponse,
                )
            except Exception as exc:  # noqa: BLE001
                if attempts < max_attempts:
                    LOGGER.info(
                        "2fa_add_validate attempt %d failed for %s: %s - recomputing code and retrying",
                        attempts,
                        email,
                        type(exc).__name__,
                    )
                    continue
                LOGGER.warning(
                    "2fa_add_validate failed after %d attempts for %s: %s - "
                    "falling back to seed-stash",
                    attempts,
                    email,
                    type(exc).__name__,
                )
                return False
            return True
        return False

    def _read_one_time_password_from_stash(
        self,
        *,
        mc_params: Any,
        stashed_record_uid: str,
    ) -> str | None:
        """Read the OTP from the freshly-created stash record."""
        try:
            vault = self._import_commander_vault()
        except CapabilityError:
            return None
        if not stashed_record_uid:
            return None
        try:
            record = vault.KeeperRecord.load(mc_params, stashed_record_uid)
        except (PermissionError, OwnershipError):
            raise
        except (AttributeError, TypeError, ValueError, OSError):
            return None
        if record is None:
            return None
        for field in getattr(record, "fields", []) or []:
            if str(getattr(field, "type", "") or "").lower() == "password":
                value = getattr(field, "value", None)
                if isinstance(value, list) and value:
                    return str(value[0])
                if isinstance(value, str) and value:
                    return value
        return None

    def _try_enrol_totp_admin_on_behalf(
        self,
        *,
        mc_params: Any,
        email: str,
        secret_base32: str,
    ) -> bool:
        """Probe each known Commander admin-on-behalf TOTP enrolment path.

        As of 2026-05-15 keepercommander exposes NO admin-on-behalf TOTP
        enrolment API. This method exists so that the day Commander ships an
        admin-on-behalf endpoint, we have exactly one place to wire it in.
        Today the body always returns False.
        """
        probes: list[tuple[str, Any]] = []

        for probe_name, _probe in probes:
            try:
                if _probe(mc_params, email, secret_base32):
                    LOGGER.info(
                        "TOTP admin-on-behalf enrolment succeeded for %s via %s",
                        email,
                        probe_name,
                    )
                    return True
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning(
                    "TOTP admin-on-behalf probe %r raised %s for %s; trying next",
                    probe_name,
                    type(exc).__name__,
                    email,
                )

        LOGGER.warning(
            "TOTP admin-on-behalf enrolment unsupported by current Commander "
            "(checked: none) - falling back to seed-stash. User %s must enrol "
            "the seed at first login or receive it via One-Time Share.",
            email,
        )
        return False

    def _write_totp_to_stash_record(
        self,
        *,
        mc_params: Any,
        stashed_record_uid: str,
        otpauth_uri: str,
        new_password: str | None = None,
    ) -> None:
        """Append a ``oneTimeCode`` typed field carrying the OTP URI.

        When ``new_password`` is supplied (the auth-as-user TOTP flow
        rotates the account's master password as a side effect of
        authenticating), the stash record's ``password`` typed field is
        replaced with it so the rotated credential is not orphaned.
        """
        vault = self._import_commander_vault()
        self._import_commander_record_management()
        api = self._import_commander_api()

        record_cache = getattr(mc_params, "record_cache", None)
        if not record_cache:
            raise _TotpWriteSkipped(
                f"mc_params.record_cache empty; stash record "
                f"{stashed_record_uid} not yet hydrated for TOTP write"
            )

        cached = record_cache.get(stashed_record_uid)
        if cached is None:
            raise _TotpWriteSkipped(
                f"stash record {stashed_record_uid} not in mc_params.record_cache "
                f"after CreateEnterpriseUserCommand returned its uid"
            )

        import json  # noqa: PLC0415

        record = vault.KeeperRecord.load(mc_params, stashed_record_uid)
        if record is None:
            raise _TotpWriteSkipped(
                f"vault.KeeperRecord.load returned None for {stashed_record_uid}"
            )

        raw_mc = (
            getattr(mc_params, "mc_enterprise_id", None)
            or getattr(mc_params, "managed_company_id", None)
            or getattr(mc_params, "mc_context_id", None)
        )
        target_mc = str(raw_mc).strip() if raw_mc is not None and str(raw_mc).strip() else None
        if target_mc and target_mc.casefold() == "root":
            target_mc = None

        scope = startup_scope_from_params(mc_params)
        raw_rev = cached.get("revision") if isinstance(cached, Mapping) else None
        observed_rev = (
            str(raw_rev).strip()
            if raw_rev is not None and not isinstance(raw_rev, bool) and str(raw_rev).strip()
            else "verified-owner-preflight"
        )
        owner_ok = require_verified_owner_flag(
            getattr(mc_params, "record_owner_cache", None), stashed_record_uid
        )
        _verified, write_lease = acquire_write_lease(
            [{"uid": stashed_record_uid, "title": stashed_record_uid}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="update",
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="record",
            observed_revision=observed_rev,
            owner_proof=owner_ok,
            target_id=stashed_record_uid,
            entity_label="stash record",
        )
        replace_types: list[str] = ["oneTimeCode"]
        expected_fields: list[dict[str, Any]] = [
            {"type": "oneTimeCode", "value": [otpauth_uri]},
        ]
        if new_password:
            replace_types.append("password")
            expected_fields.append({"type": "password", "value": [new_password]})

        update_intent = VaultRecordUpdateIntent(
            target_uid=stashed_record_uid,
            target_mc=target_mc,
            update_mode="record_object",
            expected_fields_json=json.dumps(expected_fields, sort_keys=True, separators=(",", ":")),
            replace_field_types=tuple(replace_types),
        )
        update_authority = IntentAuthorityIssuer.issue_direct_cli(
            update_intent,
            canonical_bytes=json.dumps(
                {
                    "action": "totp-stash-update",
                    "target_uid": stashed_record_uid,
                    "replace_field_types": replace_types,
                    "target_mc": target_mc,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
            params=mc_params,
            scope=scope,
            lease=write_lease,
            observed_revision=observed_rev,
        )

        def _readback_stash(
            target_uid: str,
            _write_out: Any,
            *,
            bypass_cache: bool = True,  # noqa: ARG001
        ) -> Any:
            api.sync_down(mc_params)
            rb_record = vault.KeeperRecord.load(mc_params, target_uid)
            return VaultRecordUpdateReadbackSnapshot(params=mc_params, record=rb_record)

        execute_sealed_operation(
            update_authority,
            scope=scope,
            params=mc_params,
            lease=write_lease,
            readback=_readback_stash,
            mc_scope=target_mc,
            observed_revision=observed_rev,
            uid_ref=stashed_record_uid,
            resource_type=RESOURCE_TYPE,
        )

    # ── ENTERPRISE ROLE ATTACH ─────────────────────────────────────────

    def _maybe_attach_admin_role(
        self,
        *,
        mc_params: Any,
        row: Any,
    ) -> dict[str, Any]:
        """Attach the Keeper Administrator role to a freshly-created user."""
        admin_flag = bool(getattr(row, "admin", True))
        if not admin_flag:
            return {"role_attached": []}

        role_target = self._resolve_admin_role_id(mc_params)
        if role_target is None:
            LOGGER.warning(
                "msp-target-admin-bootstrap: 'Keeper Administrator' role not "
                "uniquely resolved in MC enterprise['roles'] - skipping role attach for "
                "%s. Operator must attach a role manually if they want admin "
                "privileges on this account.",
                getattr(row, "email", "<unknown>"),
            )
            return {
                "role_attached": [],
                "role_attach_skipped_no_admin_role": True,
            }

        try:
            command_cls = self._import_enterprise_user_command()
            command_cls().execute(
                mc_params,
                email=[str(row.email)],
                add_role=[role_target],
                force=True,
            )
            api = self._import_commander_api()
            if callable(getattr(api, "query_enterprise", None)):
                api.query_enterprise(mc_params)
            ent_after = getattr(mc_params, "enterprise", None)
            if not isinstance(ent_after, Mapping) or not isinstance(
                ent_after.get("role_users"), list
            ):
                raise CapabilityError(
                    reason=(
                        f"post-apply role_users readback is unavailable after attaching "
                        f"admin role_id {role_target!r} for {row.email!r}"
                    ),
                )
            user_email_cf = str(row.email).strip().casefold()
            target_user_id = ""
            for u in ent_after.get("users") or []:
                if (
                    isinstance(u, Mapping)
                    and str(u.get("username") or "").strip().casefold() == user_email_cf
                ):
                    target_user_id = str(u.get("enterprise_user_id") or "").strip()
                    break
            if not target_user_id or not any(
                isinstance(ru, Mapping)
                and str(ru.get("enterprise_user_id") or "").strip() == target_user_id
                and str(ru.get("role_id") or "").strip() == role_target
                for ru in ent_after["role_users"]
            ):
                raise CapabilityError(
                    reason=(
                        f"post-apply role_users readback missing admin role_id "
                        f"{role_target!r} for {row.email!r}"
                    ),
                )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            LOGGER.error(
                "role attach failed for %s (role=%s): %s - user CREATE "
                "succeeded; operator must run `enterprise-user --add-role` manually",
                getattr(row, "email", "<unknown>"),
                role_target,
                type(exc).__name__,
            )
            return {
                "role_attached": [],
                "role_attach_failed": True,
                "role_attach_next_action": (
                    f"manually run `enterprise-user --add-role '{role_target}' "
                    f"{row.email}` against the MC after fixing the underlying "
                    f"role API issue ({type(exc).__name__}: {exc})"
                ),
            }
        return {"role_attached": [role_target]}

    @staticmethod
    def _resolve_admin_role_id(mc_params: Any) -> str | None:
        """Return the unique native ``role_id`` for "Keeper Administrator" if unambiguous."""
        enterprise = getattr(mc_params, "enterprise", None) or {}
        roles = enterprise.get("roles") if isinstance(enterprise, Mapping) else None
        if not isinstance(roles, list):
            return None
        canonical_lower = "keeper administrator"
        matches: list[dict[str, Any]] = []
        for role in roles:
            if not isinstance(role, Mapping):
                raise CapabilityError(
                    reason="enterprise role readback entry is malformed during admin role resolution"
                )
            raw_data = role.get("data")
            if raw_data is not None and not isinstance(raw_data, Mapping):
                raise CapabilityError(
                    reason="enterprise role data readback is malformed during admin role resolution"
                )
            data = raw_data if isinstance(raw_data, Mapping) else {}
            displayname = str(data.get("displayname") or "").strip()
            if displayname.casefold() == canonical_lower:
                matches.append(dict(role))
        if len(matches) != 1:
            return None
        role_id = str(matches[0].get("role_id") or "").strip()
        if not role_id:
            return None
        for r in roles:
            if not isinstance(r, Mapping):
                continue
            r_data = r.get("data")
            if r_data is not None and not isinstance(r_data, Mapping):
                raise CapabilityError(
                    reason="enterprise role data readback is malformed during admin role resolution"
                )
            if str(r.get("role_id") or "").strip() == role_id:
                continue
            r_disp = (
                str(r_data.get("displayname") or "").strip() if isinstance(r_data, Mapping) else ""
            )
            if r_disp.casefold() == role_id.casefold():
                raise CapabilityError(
                    reason=(
                        f"Keeper Administrator role_id {role_id!r} collides with "
                        "another role displayname"
                    )
                )
        return role_id

    @staticmethod
    def _resolve_admin_role_name(mc_params: Any) -> str | None:
        """Backward-compat helper returning canonical role_id if uniquely resolved."""
        return MspTargetAdminBootstrapHandler._resolve_admin_role_id(mc_params)


__all__ = [
    "LOGGER",
    "MspTargetAdminBootstrapHandler",
    "_TotpWriteSkipped",
    "_build_otpauth_uri",
    "_find_user_keeper_uid_by_email",
    "_import_enterprise_user_command",
    "_read_msp_device_identity",
]
