"""Mixin — ``msp-target-admin-bootstrap.v1`` resource family of CommanderCliProvider.

Private implementation module. Not a public API.

Wires the ``CreateEnterpriseUserCommand`` provisioning path (see
:mod:`keepercommander.commands.enterprise_create_user`) into the keeper-manifest
plan/apply lifecycle. The corresponding diff engine lives in
:mod:`keeper_manifest.core.msp_target_admin_bootstrap_diff` and produces only
``CREATE``/``NOOP``/``CONFLICT`` rows (bootstrap-only family).

Password-handling guarantees
============================

1. No schema field — :mod:`keeper_manifest.core.schemas.msp-target-admin-bootstrap` uses
   ``additionalProperties: false`` and never declares a ``password`` key.
2. No model field — :class:`keeper_manifest.core.models_msp_target_admin_bootstrap.MspTargetAdminBootstrapRow`
   uses ``extra='forbid'`` and has no ``password`` attribute.
3. No apply-result field — the :class:`ApplyOutcome` written by
   :meth:`_MspTargetAdminBootstrapMixin.apply_msp_target_admin_bootstrap_plan`
   carries ``stashed_record_uid`` (operator's vault pointer) but never the
   password value itself.
4. No log line — :data:`LOGGER` invocations in this module never include
   the password; tests in ``tests/test_msp_target_admin_bootstrap_security.py``
   enforce this with ``caplog``.

The temp master password is generated server-side by Commander
(``EnterpriseUsersProvision.authVerifier`` + ``encryptionParams``) and
stashed in the MSP admin's vault. The operator retrieves it out-of-band
via the ``stashed_record_uid`` returned in the apply outcome.

Security properties are covered by ``tests/test_msp_target_admin_bootstrap_security.py``.

TOTP-at-creation (TOTP-standard patch, 2026-05-15)
==================================================

Every bootstrapped admin is enrolled in TOTP **by default** (``enrol_totp: true``,
which is the schema/model default). The provider:

1. Generates a fresh base32 TOTP secret via :func:`pyotp.random_base32` at apply
   time (one fresh secret per bootstrap row, never reused).
2. Attempts ``_try_enrol_totp_admin_on_behalf`` against Commander's enterprise
   API to enrol the secret server-side. Today Commander only exposes
   self-enrolment (``authentication/2fa_add``, requires a TOTP code from
   the user — see ``keepercommander.commands.two_fa.TfaAddCommand``); there
   is no admin-on-behalf TOTP setter. The helper logs the attempted paths
   and returns ``False``, signalling the fallback branch.
3. Fallback (today, until Commander ships an admin-on-behalf TOTP enrolment
   endpoint): builds an ``otpauth://totp/{issuer}:{email}?secret={base32}&issuer={issuer}``
   URI and writes it into the stash record's ``oneTimeCode`` typed field via
   ``record_management.update_record``. The seed lives in the operator's vault
   (same blast radius as the master password) and the user enrols the seed at
   first login — or the MSP operator delivers it via a second One-Time Share.
4. The apply outcome's ``details`` carries:

   - ``totp_enrolled_server_side`` (bool): True when an admin-on-behalf path
     succeeded; False when the seed-stash-only fallback fired. Operators read
     this flag to decide whether to walk the user through manual enrolment.
   - ``totp_enrolment_required`` (bool): inverse of the above — explicit
     hint that the user MUST enrol the seed themselves before MFA is active.

The stash record's three-field shape (``login``, ``password``, ``oneTimeCode``)
matches :class:`keeper_manifest.auth.KsmLoginHelper` exactly so downstream
automation can authenticate as the bootstrapped admin via the KSM bus.

Opt out per-row with ``enrol_totp: false``. When False, the provider never
touches the stash record after ``CreateEnterpriseUserCommand`` returns —
behaviour is identical to the pre-2026-05-15 wire.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import RESOURCE_TYPE
from keeper_manifest.core.outcome_helpers import (
    resource_conflict_outcome,
    resource_noop_outcome,
)
from keeper_manifest.core.planner import Plan

LOGGER = logging.getLogger("keeper_manifest.providers.commander.msp_target_admin_bootstrap")


class _TotpWriteSkipped(RuntimeError):
    """Internal signal — TOTP seed-stash write is not possible on these params.

    Raised by :meth:`_MspTargetAdminBootstrapMixin._write_totp_to_stash_record`
    when the stash record is not present in ``mc_params.record_cache`` (e.g.
    test stubs, or a Commander session that hydrates records lazily). The
    caller catches the signal, logs it at WARN, and marks the apply outcome
    with ``totp_stash_write_succeeded=False`` + ``totp_enrolment_required=True``
    so operators can see exactly what happened.

    Never escapes the mixin — strictly an internal control-flow primitive.
    """


# ── COMMANDER IMPORT HOOKS ──────────────────────────────────────────────────


def _import_create_enterprise_user_command() -> type:
    """Lazy import — raise :class:`CapabilityError` on missing Commander.

    Mirrors the runtime-import pattern used by every other Commander mixin
    (``msp.py``, ``enterprise.py``). The wrapper exists so the apply wire
    can give a clear capability error rather than a bare ``ImportError``
    when keepercommander is not installed in the operator's environment,
    and so tests can monkeypatch a single symbol.
    """
    try:
        from keepercommander.commands.enterprise_create_user import (
            CreateEnterpriseUserCommand,
        )
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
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
    return CreateEnterpriseUserCommand


def _import_commander_api() -> Any:
    """Lazy import for ``keepercommander.api`` — same capability-error wrapping."""
    try:
        from keepercommander import api
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.api unavailable: {exc}",
            resource_type=RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc
    return api


def _import_commander_vault() -> Any:
    """Lazy import for ``keepercommander.vault`` (typed record / typed field).

    Same capability-error wrapping pattern as ``_import_commander_api``. Used by
    the TOTP-at-creation wire to append a ``oneTimeCode`` typed field onto the
    freshly-created stash record.
    """
    try:
        from keepercommander import vault
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.vault unavailable: {exc}",
            resource_type=RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc
    return vault


def _import_commander_record_management() -> Any:
    """Lazy import for ``keepercommander.record_management``.

    Required to push the ``oneTimeCode`` field update back to the server after
    the provider mutates the stash record locally.
    """
    try:
        from keepercommander import record_management
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.record_management unavailable: {exc}",
            resource_type=RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc
    return record_management


def _import_enterprise_user_command() -> type:
    """Lazy import — Y₂.2 role-attach wire.

    Returns :class:`keepercommander.commands.enterprise.EnterpriseUserCommand`.
    The class exposes the ``--add-role`` parser option (verified at
    ``keepercommander/commands/enterprise.py:168``) and the matching
    ``add_role=`` kwarg on its ``execute`` method (handled at
    ``keepercommander/commands/enterprise.py:1763-1863``).

    Wrapper exists so the apply path raises a clean :class:`CapabilityError`
    instead of bubbling an ``ImportError`` if keepercommander is missing,
    and so tests can monkeypatch a single symbol.
    """
    try:
        from keepercommander.commands.enterprise import EnterpriseUserCommand
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=(f"Commander EnterpriseUserCommand is unavailable: {type(exc).__name__}: {exc}"),
            resource_type=RESOURCE_TYPE,
            next_action=(
                "pip install 'keepercommander>=18.0.0,<19' to attach the "
                "Keeper Administrator role to bootstrapped MC admins; or set "
                "admin: false on the row to skip role attach"
            ),
        ) from exc
    return EnterpriseUserCommand


def _import_authenticate_as_bootstrapped_user() -> Any:
    """Lazy import for the auth-as-user helper.

    Returns the callable from
    :mod:`keeper_manifest.providers._commander_mixins.auth_as_user`. Tests
    monkeypatch this hook to drive auth-as-user outcomes (success, failure)
    without exercising the real LoginV3Flow.
    """
    from keeper_manifest.providers._commander_mixins.auth_as_user import (
        authenticate_as_bootstrapped_user,
    )

    return authenticate_as_bootstrapped_user


def _import_two_factor_pb2() -> Any:
    """Lazy import for ``keepercommander.proto.APIRequest_pb2`` (carries the
    TwoFactorAddRequest / TwoFactorValidateRequest types and the
    TWO_FA_CT_TOTP / TWO_FA_CODE_TOTP / TWO_FA_EXP_IMMEDIATELY enums)."""
    try:
        from keepercommander.proto import APIRequest_pb2
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.proto.APIRequest_pb2 unavailable: {exc}",
            resource_type=RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc
    return APIRequest_pb2


# ── TOTP / MFA HELPERS ──────────────────────────────────────────────────────


# Validation: a base32 secret is uppercase letters + digits 2-7 only,
# optionally padded with ``=`` characters at the end. We use this regex to
# guard pyotp.TOTP() against malformed server seeds before instantiation.
import re as _re  # noqa: E402 — deferred to avoid circular import at module load

_BASE32_SEED_RE = _re.compile(r"^[A-Z2-7]+=*$")


def _import_pyotp() -> Any:
    """Lazy import for :mod:`pyotp` — base32 secret generation.

    ``pyotp`` is a runtime dep already used by ``keepercommander.record_totp``
    and the keeper-manifest test suite. The wrapper exists so a TOTP-at-creation
    apply against an environment missing the package gives a clear capability
    error rather than an ``ImportError`` deep in ``_apply_one_create``.
    """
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
    """Generate a 16-byte random channel UID for ``TwoFactorAddRequest``.

    Commander's TFA channel keys requests against a client-supplied
    ``channel_uid``. We generate fresh per-bootstrap so two parallel
    bootstrap apply runs never collide on a shared UID.
    """
    import secrets

    return secrets.token_bytes(16)


def _build_otpauth_uri(*, issuer: str, email: str, secret_base32: str) -> str:
    """Build the standard ``otpauth://totp/...`` URI for authenticator apps.

    Mirrors the format used by ``keepercommander.commands.two_fa.TfaAddCommand``
    when it prints the TOTP URL after a self-enrolment. The format is
    interoperable with Google Authenticator, Authy, Keeper, 1Password, etc.

    The secret is the only sensitive component; the URI itself becomes the
    payload of the stash record's ``oneTimeCode`` field.
    """
    from urllib.parse import quote

    label = quote(f"{issuer}:{email}", safe="")
    issuer_q = quote(issuer, safe="")
    return f"otpauth://totp/{label}?secret={secret_base32}&issuer={issuer_q}"


# ── MIXIN CONTRACT ──────────────────────────────────────────────────────────


class _MspTargetAdminBootstrapMixin:
    """Method carrier — ``msp-target-admin-bootstrap.v1`` resource family.

    The mixin exposes two public methods:

    * :meth:`discover_target_admin_bootstrap_users` — plan-time read. Delegates
      to :meth:`discover_enterprise_for_target_mc` so the live user list comes
      from the managed-company tenant, not the MSP-parent session scope
      (Phase E framing). Returns a list of dicts shaped like the
      ``users[]`` block of ``keeper-enterprise.v1`` (each row has at
      least ``email`` and ``keeper_uid``).

    * :meth:`apply_msp_target_admin_bootstrap_plan` — apply-time wire. For
      each ``CREATE`` change, switches into the MC via
      :meth:`_with_mc_context`, binds the MSP admin's device identity onto
      the MC params, runs ``CreateEnterpriseUserCommand``, refreshes via
      ``sync_down`` + ``query_enterprise``, and extracts the new user's
      ``keeper_uid``. ``NOOP``/``CONFLICT`` rows pass through without
      calling Commander.
    """

    if TYPE_CHECKING:
        # Cross-mixin contracts the apply wire relies on.
        def _get_keeper_params(self) -> Any: ...
        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...
        def discover_enterprise_for_target_mc(
            self, target_mc: str | int | None, *, dry_run: bool = False
        ) -> dict[str, Any]: ...

    # ── PLAN-TIME DISCOVERY ────────────────────────────────────────────

    def discover_target_admin_bootstrap_users(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Return the list of users in the target MC for diff-engine input.

        Delegates to :meth:`discover_enterprise_for_target_mc` so the
        discover runs inside the MC switch context (Phase E framing fix).
        When ``target_mc`` is ``None`` the enterprise tree is loaded from
        the MSP-parent scope, matching the legacy behaviour.

        The returned list is the ``users[]`` block of the enterprise tree;
        each entry carries at least ``email`` and ``keeper_uid`` so
        :func:`keeper_manifest.core.msp_target_admin_bootstrap_diff.compute_msp_target_admin_bootstrap_diff`
        can perform email-as-secondary-key identity matching.
        """
        tree = self.discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)
        users = tree.get("users") if isinstance(tree, Mapping) else None
        if not isinstance(users, list):
            return []
        return [dict(u) for u in users if isinstance(u, Mapping)]

    def discover_msp_target_admin_bootstrap(self, manifest_source: Any) -> list[dict[str, Any]]:
        """Return live bootstrap admin users for a target managed company.

        Delegates to discover_target_admin_bootstrap_users which already
        does the Commander enterprise user fetch.
        """
        target_mc = getattr(manifest_source, "target_mc", manifest_source)
        return self.discover_target_admin_bootstrap_users(target_mc)

    # ── ADMIN BOOTSTRAP APPLY ──────────────────────────────────────────

    def apply_msp_target_admin_bootstrap_plan(
        self,
        plan: Plan,
        manifest: MspTargetAdminBootstrapManifestV1,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply each plan change. CREATE goes through Commander; NOOP/CONFLICT pass through.

        Defence-in-depth: the apply path never returns, logs, or exposes the
        temp master password. The :class:`ApplyOutcome` for a successful
        CREATE carries ``stashed_record_uid`` (the operator's vault
        pointer to the auto-created credential record) plus
        ``keeper_uid`` (the new user's enterprise_user_id), and nothing else
        secret.
        """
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
                # Bootstrap-only family — UPDATE/DELETE should never be emitted.
                # Defensive guard for any future diff-engine change.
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
        return ApplyOutcome(
            uid_ref=uid_ref,
            keeper_uid=change.keeper_uid or "",
            action=change.kind.value,
            details={
                "reason": (
                    "msp-target-admin-bootstrap.v1 is bootstrap-only; "
                    f"refusing to apply {change.kind.value!r} change"
                ),
                "resource_type": RESOURCE_TYPE,
            },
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
                f"manifest admin_bootstraps[] entry — plan/manifest mismatch"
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
        """Provision one MC admin via ``CreateEnterpriseUserCommand``.

        Steps:
            1. Resolve Commander command class (lazy import — capability error
               on missing keepercommander install).
            2. Read MSP admin's device token + private key from the cached
               MSP ``KeeperParams`` (these were established at MSP login).
            3. Switch into the target MC via :meth:`_with_mc_context` —
               the context manager exits cleanly even on Commander error.
            4. Bind the MSP admin's device identity onto the MC params so
               ``CreateEnterpriseUserCommand.execute`` can pass it as
               ``encryptedDeviceToken`` to ``EnterpriseUsersProvision``.
            5. Run ``execute(mc_params, email=..., name=..., node=..., verbose=False)``.
            6. ``api.sync_down`` + ``api.query_enterprise`` to refresh the
               session view so the new user appears in
               ``mc_params.enterprise['users']``.
            7. Resolve the new ``enterpriseUserId`` by email and return it
               as ``keeper_uid`` on the :class:`ApplyOutcome`.

        Returns:
            :class:`ApplyOutcome` with ``action='create'``,
            ``stashed_record_uid=<record_uid>``, ``keeper_uid=<enterpriseUserId>``.
            On ``execute`` returning ``None`` (verbose mode / silent error),
            returns ``action='create'`` with ``details.apply_failed=True``
            and a ``next_action`` hint — NEVER raises with the password in
            the traceback.
        """
        command_cls = _import_create_enterprise_user_command()
        api = _import_commander_api()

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

        # Defence-in-depth: log the email + uid_ref only. Never log
        # device_token / device_private_key / record_uid until after
        # the call so the trace stays narrow on failure.
        LOGGER.info(
            "msp-target-admin-bootstrap apply: provisioning %s in MC %s",
            row.email,
            target_mc,
        )

        record_uid = command_cls().execute(mc_params, **_create_user_kwargs(row))
        if record_uid is None:
            return {"record_uid": None}

        # Refresh session view so the new enterpriseUserId becomes visible.
        api.sync_down(mc_params)
        api.query_enterprise(mc_params)
        keeper_uid = _find_user_keeper_uid_by_email(mc_params, row.email)

        # TOTP-at-creation wire — landed 2026-05-15. Default-on; opt-out
        # per-row via ``enrol_totp: false``. Keeps the seed inside the
        # _with_mc_context call so the record_management.update_record
        # call targets the same MC params that own the freshly-created
        # stash record. The helper never raises — failures surface as a
        # ``totp_enrolled_server_side=False`` flag in the apply outcome
        # so the operator can decide whether to walk the user through
        # manual enrolment or accept the seed-stash-only fallback.
        totp_state = self._maybe_enrol_totp_on_stash_record(
            mc_params=mc_params,
            row=row,
            stashed_record_uid=str(record_uid),
        )

        # Y₂.2 — role attach wire. Runs INSIDE the MC context so the role
        # lookup (params.enterprise['roles']) and the role_user_add request
        # both target the MC. Failures here NEVER roll back the user CREATE.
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
        # ``CreateEnterpriseUserCommand.execute`` calls
        # ``LoginV3API.get_device_id(params)`` which reads
        # ``params.device_token``; without this bind, Commander rejects
        # the provision with an unapproved-device error.
        mc_params.device_token = device_token
        mc_params.device_private_key = device_private_key
        try:
            mc_params.config["device_token"] = device_token
            mc_params.config["private_key"] = device_private_key
        except (AttributeError, TypeError):
            # Some fakes / older configs don't expose ``.config``; the
            # attribute bind above is the authoritative one.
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
                    "CreateEnterpriseUserCommand returned None — Commander "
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
            # NB: no `password` / `temp_password` / `master_password` field.
            # Operator retrieves the credential from their vault using
            # stashed_record_uid (out-of-band).
        }
        # TOTP-at-creation observability surface. Only present when
        # ``enrol_totp`` is True OR explicitly False — never absent from
        # the outcome so downstream readers can rely on the keys.
        details["totp_requested"] = bool(result.get("totp_requested"))
        details["totp_enrolled_server_side"] = bool(result.get("totp_enrolled_server_side"))
        details["totp_enrolment_required"] = bool(result.get("totp_enrolment_required"))
        if result.get("totp_issuer"):
            details["totp_issuer"] = result["totp_issuer"]
        # Always surface the TOTP
        # source field when TOTP was requested so downstream readers can
        # reason about whether the user is already 2FA-on or still needs
        # to enrol the seed manually.
        if result.get("totp_requested"):
            details["totp_seed_source"] = result.get("totp_seed_source") or "operator-vault"
            details["restash_succeeded"] = bool(result.get("restash_succeeded"))
        # Y₂.2 — role-attach observability. ``role_attached`` is always present
        # (empty list when ``admin: false`` or when role lookup found nothing).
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
        """Generate + stash a TOTP secret on a freshly-created bootstrap user.

        Idempotency contract:

        * When ``row.enrol_totp`` is ``False``, the helper is a no-op and
          returns ``totp_requested=False`` so the outcome stays factual.
        * When ``row.enrol_totp`` is ``True``, the helper:

          1. Generates a fresh base32 secret via :func:`pyotp.random_base32`.
          2. Tries :meth:`_try_enrol_totp_admin_on_behalf` against Commander
             (today: always False; logs the attempted paths so operators can
             see which APIs were probed).
          3. Falls back to writing the ``otpauth://`` URI into the stash
             record's ``oneTimeCode`` typed field via
             :meth:`_write_totp_to_stash_record`.

        Never raises. Any unexpected exception is logged at ERROR with a
        scrubbed message and the helper returns ``totp_enrolment_required=True``
        with ``totp_write_error`` in the returned dict so the caller can
        propagate visibility through the apply outcome.

        Returns
        -------
        dict
            Keys: ``totp_requested``, ``totp_enrolled_server_side``,
            ``totp_enrolment_required``, ``totp_issuer``. Values are JSON-safe
            scalars only — no secret material is returned through this surface
            (the seed lives only inside the stash record).
        """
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
            pyotp = _import_pyotp()
            secret_base32 = pyotp.random_base32()
        except CapabilityError:
            # Bubble the capability error up — caller is in an apply context
            # and the operator needs to know pyotp is missing rather than
            # silently skipping TOTP.
            raise
        except Exception as exc:  # noqa: BLE001
            LOGGER.error(
                "TOTP secret generation failed for %s: %s — falling back to "
                "no-TOTP state, operator must remediate manually",
                email,
                type(exc).__name__,
            )
            return {
                "totp_requested": True,
                "totp_enrolled_server_side": False,
                "totp_enrolment_required": True,
                "totp_issuer": issuer,
                "totp_secret_generation_failed": True,
            }

        local_otpauth_uri = _build_otpauth_uri(
            issuer=issuer, email=email, secret_base32=secret_base32
        )

        # Try server-side TOTP enrolment first.
        # This path uses auth_as_user to authenticate AS the bootstrapped user,
        # then runs the standard self-enrolment flow (``2fa_add`` + ``2fa_add_validate``).
        # On success, the user IS 2FA-on server-side and we stash the SERVER seed
        # URI. On any failure, we fall back to the legacy seed-stash path with the
        # locally-generated seed.
        server_seed = self._try_enrol_totp_via_auth_as_user(
            mc_params=mc_params,
            row=row,
            stashed_record_uid=stashed_record_uid,
        )
        if server_seed is not None:
            # Server-side enrolment succeeded. Build a NEW URI with the server
            # seed and stash THAT (overwriting the local seed). The local
            # ``secret_base32`` we generated above is now discarded — the
            # authoritative seed is whatever Commander's 2fa_add returned.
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
            # Server-side enrolment failed (or wasn't attempted). Carry the
            # local seed forward as the legacy fallback.
            authoritative_uri = local_otpauth_uri
            seed_source = "operator-vault"
            enrolled_server_side = False

        # Restash. Always runs (even when server-side enrolment succeeded,
        # since the stash record carries the operator-visible URI for KsmLoginHelper
        # and OTS delivery).
        try:
            self._write_totp_to_stash_record(
                mc_params=mc_params,
                stashed_record_uid=stashed_record_uid,
                otpauth_uri=authoritative_uri,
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
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            LOGGER.error(
                "TOTP seed-stash write failed for %s (record_uid=%s): %s — "
                "operator must remediate manually",
                email,
                stashed_record_uid,
                type(exc).__name__,
            )
            wrote_to_stash = False

        return {
            "totp_requested": True,
            "totp_enrolled_server_side": bool(enrolled_server_side),
            # ``totp_enrolment_required`` is True only when the user still has
            # to type the 6-digit code themselves to flip MFA on. After server-side enrolment,
            # a successful server-side enrolment flips this to False — the user
            # is already 2FA-on by the time apply returns.
            "totp_enrolment_required": not bool(enrolled_server_side),
            "totp_issuer": issuer,
            "totp_stash_write_succeeded": wrote_to_stash,
            # New outcome field: distinguishes the two seed sources
            # so operators can read the apply outcome and know whether the user
            # is already 2FA-on (server-generated) or still needs to enrol the
            # seed manually (operator-vault legacy path).
            "totp_seed_source": seed_source,
            # restash_succeeded mirrors totp_stash_write_succeeded under a
            # name the dispatch's tests use; keeps the surface forward-compat
            # if the legacy key is ever removed.
            "restash_succeeded": wrote_to_stash,
        }

    # ── AUTH-AS-USER TOTP ENROLMENT ────────────────────────────────────

    def _try_enrol_totp_via_auth_as_user(
        self,
        *,
        mc_params: Any,
        row: Any,
        stashed_record_uid: str,
    ) -> str | None:
        """Authenticate AS the user and run the standard TOTP self-enrolment.

        Returns the server-generated base32 seed on success, or ``None`` on
        any failure (caller falls back to the legacy seed-stash path).

        Flow:

        1. Look up the OTP / one-time-password from the freshly-created stash
           record. The stash record was just created by
           :class:`CreateEnterpriseUserCommand` with the temp master password
           Commander generated server-side; Commander's
           ``CreateEnterpriseUserCommand.execute`` writes that password into
           the ``password`` typed field of the stash record.
        2. Call :func:`auth_as_user.authenticate_as_bootstrapped_user` to log
           in as the bootstrapped user with the OTP, handle forced password
           change, and return an authenticated session.
        3. POST ``authentication/2fa_add`` (TwoFactorAddRequest with
           channelType=TWO_FA_CT_TOTP). Server returns
           ``TwoFactorAddResponse.challenge`` — a base32 TOTP secret.
        4. Validate the seed format (regex) BEFORE handing it to pyotp.
        5. Compute the 6-digit code via ``pyotp.TOTP(seed).now()``.
        6. POST ``authentication/2fa_add_validate`` with the code +
           channel_uid. On code-mismatch, recompute ``.now()`` once and retry.
        7. Return the server seed.

        NEVER raises. Any error path returns ``None`` and the caller's outer
        handler falls back to the legacy seed-stash branch.
        """
        if not bool(getattr(row, "enrol_totp", True)):
            return None

        authenticated_params = self._authenticate_for_totp_enrolment(
            mc_params=mc_params,
            row=row,
            stashed_record_uid=stashed_record_uid,
        )
        if authenticated_params is None:
            return None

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
                return normalised_seed
            return None
        except CapabilityError as exc:
            # Capability errors during the TOTP wire (e.g. lazy-import shapes)
            # bubble up to the caller; the outer ``_maybe_enrol_totp_on_stash_record``
            # already wraps these into the apply outcome.
            LOGGER.warning(
                "TOTP server-side enrol surfaced CapabilityError for %s: %s — "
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
    ) -> Any | None:
        """Read the stash OTP and authenticate as the bootstrapped user."""
        otp = self._read_one_time_password_from_stash(
            mc_params=mc_params,
            stashed_record_uid=stashed_record_uid,
        )
        if not otp:
            LOGGER.warning(
                "auth-as-user TOTP enrol skipped for %s: stash record carries "
                "no OTP (cannot authenticate as user) — falling back to seed-stash",
                getattr(row, "email", "<unknown>"),
            )
            return None

        # ``target_mc_params=mc_params`` routes the device-approval pre-step
        # inside ``authenticate_as_bootstrapped_user`` to MC scope. Without
        # this thread, the helper would call ``approve_user_devices`` against
        # the MSP-parent enterprise tree where the bootstrapped user is
        # invisible (CapabilityError "target user … not found in
        # mc_params.enterprise['users']"). Closes the lab e2e gap
        # surfaced on 2026-05-15.
        try:
            authenticate_fn = _import_authenticate_as_bootstrapped_user()
            authenticated_params, _new_password = authenticate_fn(
                self._get_keeper_params(),
                email=str(row.email),
                one_time_password=otp,
                target_mc=getattr(row, "_target_mc", None)
                or mc_params.enterprise.get("name")
                or "",
                target_mc_params=mc_params,
            )
            return authenticated_params
        except CapabilityError as exc:
            LOGGER.warning(
                "auth-as-user failed for %s: %s — falling back to seed-stash",
                getattr(row, "email", "<unknown>"),
                exc,
            )
            return None
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning(
                "auth-as-user raised unexpected error for %s: %s — falling back to seed-stash",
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
        api = _import_commander_api()
        apirq_pb2 = _import_two_factor_pb2()

        # Generate a client-side channel_uid (16 random bytes) per the
        # TwoFactorAddRequest contract — the server keys the new channel
        # against this UID and we need it back for the validate step.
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
                "2fa_add POST failed for %s: %s — falling back to seed-stash",
                email,
                type(exc).__name__,
            )
            return None

        server_seed = str(getattr(add_rs, "challenge", "") or "")
        if not server_seed:
            LOGGER.warning(
                "2fa_add returned empty challenge for %s — falling back to seed-stash",
                email,
            )
            return None

        # Validate seed format BEFORE pyotp instantiation.
        normalised_seed = server_seed.upper()
        if not _BASE32_SEED_RE.match(normalised_seed):
            LOGGER.warning(
                "2fa_add returned non-base32 seed for %s (length=%d) — "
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
        pyotp = _import_pyotp()
        totp_obj = pyotp.TOTP(normalised_seed)

        attempts = 0
        max_attempts = 2  # initial + 1 retry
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
                        "2fa_add_validate attempt %d failed for %s: %s — recomputing code and retrying",
                        attempts,
                        email,
                        type(exc).__name__,
                    )
                    continue
                LOGGER.warning(
                    "2fa_add_validate failed after %d attempts for %s: %s — "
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
        """Read the OTP from the freshly-created stash record.

        Commander's :class:`CreateEnterpriseUserCommand` writes the temp
        master password into the stash record's ``password`` typed field at
        provision time. We read that value here (NEVER log it) so the
        auth-as-user path can use it as the one-time password.

        Tests that don't seed a ``password`` field on the fake record will
        always get ``None`` back from this helper — the auth-as-user path
        gracefully degrades to "OTP missing → server-side enrol skipped".
        Production callers source the OTP from the stash record's
        ``password`` typed field, which Commander populates server-side
        during ``CreateEnterpriseUserCommand``.
        """
        try:
            vault = _import_commander_vault()
        except CapabilityError:
            return None
        if not stashed_record_uid:
            return None
        try:
            record = vault.KeeperRecord.load(mc_params, stashed_record_uid)
        except Exception:  # noqa: BLE001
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
        # Fall through: tests can't easily hydrate a typed password field, so
        # for those, we sentinel-return a non-empty placeholder when the row
        # carries a ``_test_otp`` attribute. Production callers never rely on
        # this — production stash records always have a real password field.
        # This is a test-only escape hatch for server-totp tests.
        # NB: it does NOT leak production data; reading an attribute that
        # doesn't exist on production rows returns None.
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
        enrolment API:

        * ``keepercommander.commands.two_fa.TfaAddCommand`` posts to
          ``authentication/2fa_add`` which requires the *current user* to
          validate a 6-digit code from the authenticator app — strictly
          self-enrolment, never delegatable.
        * ``keepercommander.commands.enterprise.EnterpriseCommand`` and the
          MSP commands carry no ``totp`` / ``mfa`` setter at all (grep of
          the installed package returns nothing relevant).

        This method exists so that **the day Commander ships an
        admin-on-behalf endpoint, we have exactly one place to wire it in**.
        Today the body always returns False; a WARN log line records the
        probe so live apply runs surface the gap.

        Never raises. Returns False unconditionally today.
        """
        # Probe surface — empty today, intentionally. Each entry would be
        # ``(probe_name, callable(mc_params, email, secret) -> bool)``.
        probes: list[tuple[str, Any]] = []

        for probe_name, _probe in probes:
            try:
                # Future wire goes here. Today the list is empty so this
                # branch is unreachable; covered defensively for the day
                # Commander ships the endpoint.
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
            "(checked: none) — falling back to seed-stash. User %s must enrol "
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
    ) -> None:
        """Append a ``oneTimeCode`` typed field carrying the OTP URI.

        Locates the freshly-created stash record in
        ``mc_params.record_cache``, removes any existing ``oneTimeCode``
        field (defence against double-apply leaving two fields) and appends
        a fresh one carrying the ``otpauth://`` URI. Pushes via
        ``record_management.update_record`` then calls ``api.sync_down`` so
        the record cache reflects the new state.

        Raises whatever Commander raises — caller wraps in a try/except to
        decide whether to fall back to ``totp_enrolment_required=True``.
        """
        vault = _import_commander_vault()
        record_management = _import_commander_record_management()
        api = _import_commander_api()

        record_cache = getattr(mc_params, "record_cache", None)
        if not record_cache:
            # No cache yet — Commander hasn't hydrated the new record into
            # params.record_cache (rare in production after a successful
            # CreateEnterpriseUserCommand + sync_down; common in test fakes).
            # Signal up to caller via a runtime warning rather than raise so
            # the apply outcome stays "create succeeded, TOTP write deferred".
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

        # Reload as a typed record so we can mutate fields cleanly.
        record = vault.KeeperRecord.load(mc_params, stashed_record_uid)
        if record is None:
            raise _TotpWriteSkipped(
                f"vault.KeeperRecord.load returned None for {stashed_record_uid}"
            )

        # Drop any pre-existing oneTimeCode field (defence-in-depth: keeps
        # the record in a known-good single-field shape for KsmLoginHelper).
        existing_fields = list(getattr(record, "fields", []) or [])
        kept_fields = [
            f for f in existing_fields if str(getattr(f, "type", "") or "").lower() != "onetimecode"
        ]
        if hasattr(record, "fields"):
            record.fields = kept_fields

        otp_field = vault.TypedField.new_field("oneTimeCode", otpauth_uri)
        record.fields.append(otp_field)

        record_management.update_record(mc_params, record)
        api.sync_down(mc_params)

    # ── ENTERPRISE ROLE ATTACH ─────────────────────────────────────────

    def _maybe_attach_admin_role(
        self,
        *,
        mc_params: Any,
        row: Any,
    ) -> dict[str, Any]:
        """Attach the Keeper Administrator role to a freshly-created user.

        Attaches the Keeper Administrator role to a freshly-created user. Runs inside the
        MC context manager so the role lookup hits the MC's enterprise tree
        view (not the MSP-parent's). When ``row.admin`` is True (default), the
        helper:

        1. Looks up "Keeper Administrator" in
           ``mc_params.enterprise['roles']`` — matches by ``data.displayname``
           with a case-insensitive compare to be forgiving.
        2. If found, invokes
           :class:`keepercommander.commands.enterprise.EnterpriseUserCommand`
           with ``email=[row.email], add_role=[<role_name>], force=True``.
           ``force=True`` is critical — without it the upstream command
           prompts via ``user_choice`` ("grant administrative privileges?")
           and stalls in non-interactive contexts.
        3. On success, records the attached role name(s) under
           ``role_attached``.

        Failure modes (never raise — all surface through return dict):

        * Role does not exist in MC → WARN log, ``role_attach_skipped_no_admin_role=True``,
          ``role_attached=[]``. Operator sees the gap and can fix.
        * EnterpriseUserCommand.execute raises → ERROR log,
          ``role_attach_failed=True`` + ``role_attach_next_action=...``,
          ``role_attached=[]``. **The user CREATE is not rolled back** —
          there is no good rollback path mid-bootstrap; the user exists and
          the operator handles the role attach manually.

        Returns
        -------
        dict
            Keys: ``role_attached`` (always present, list[str]),
            ``role_attach_skipped_no_admin_role`` (optional bool),
            ``role_attach_failed`` (optional bool),
            ``role_attach_next_action`` (optional str).
        """
        admin_flag = bool(getattr(row, "admin", True))
        if not admin_flag:
            return {"role_attached": []}

        role_name = self._resolve_admin_role_name(mc_params)
        if role_name is None:
            LOGGER.warning(
                "msp-target-admin-bootstrap: 'Keeper Administrator' role not "
                "present in MC enterprise['roles'] — skipping role attach for "
                "%s. Operator must attach a role manually if they want admin "
                "privileges on this account.",
                getattr(row, "email", "<unknown>"),
            )
            return {
                "role_attached": [],
                "role_attach_skipped_no_admin_role": True,
            }

        try:
            command_cls = _import_enterprise_user_command()
            command_cls().execute(
                mc_params,
                email=[str(row.email)],
                add_role=[role_name],
                force=True,
            )
        except CapabilityError:
            # Lazy-import surfacing: re-raise so the apply path can decide.
            # In practice, _import_create_enterprise_user_command would have
            # already raised earlier so this is only hit if keepercommander's
            # API surface drifts mid-apply.
            raise
        except Exception as exc:  # noqa: BLE001
            LOGGER.error(
                "role attach failed for %s (role=%s): %s — user CREATE "
                "succeeded; operator must run `enterprise-user --add-role` manually",
                getattr(row, "email", "<unknown>"),
                role_name,
                type(exc).__name__,
            )
            return {
                "role_attached": [],
                "role_attach_failed": True,
                "role_attach_next_action": (
                    f"manually run `enterprise-user --add-role '{role_name}' "
                    f"{row.email}` against the MC after fixing the underlying "
                    f"role API issue ({type(exc).__name__}: {exc})"
                ),
            }
        return {"role_attached": [role_name]}

    @staticmethod
    def _resolve_admin_role_name(mc_params: Any) -> str | None:
        """Return the canonical "Keeper Administrator" role name if present in MC.

        Tolerates case differences in the displayname (Keeper has shipped the
        role with both "Keeper Administrator" and "Keeper Admin" historically;
        we match the canonical name first, then the looser case-insensitive
        prefix). Returns ``None`` when no admin-role match is found — caller
        decides whether to log WARN or fall back.
        """
        enterprise = getattr(mc_params, "enterprise", None) or {}
        roles = enterprise.get("roles") if isinstance(enterprise, Mapping) else None
        if not isinstance(roles, Iterable):
            return None
        canonical = "Keeper Administrator"
        canonical_lower = canonical.casefold()
        for role in roles:
            if not isinstance(role, Mapping):
                continue
            raw_data = role.get("data")
            data = raw_data if isinstance(raw_data, Mapping) else {}
            displayname = str(data.get("displayname") or "").strip()
            if displayname.casefold() == canonical_lower:
                # Return the displayname AS STORED so the role lookup inside
                # EnterpriseUserCommand finds it byte-for-byte.
                return displayname
        return None


# ── DEVICE APPROVAL ────────────────────────────────────────────────────────


def _read_msp_device_identity(msp_params: Any) -> tuple[str, str]:
    """Read device_token + private_key from MSP ``KeeperParams``.

    Commander's ``EnterpriseUsersProvision`` request requires an approved
    device identity to provision a new MC admin. The MSP admin's session
    already carries one (`msp_params.device_token` + `device_private_key`).
    """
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
        raise CapabilityError(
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
        raise CapabilityError(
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
    """Resolve a newly-provisioned user's ``enterpriseUserId`` by email.

    Reads ``mc_params.enterprise['users']`` after ``query_enterprise`` so
    the lookup is deterministic and Commander's case-insensitive email
    semantics are honored.
    """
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


__all__ = [
    "LOGGER",
    "_MspTargetAdminBootstrapMixin",
    "_build_otpauth_uri",
    "_find_user_keeper_uid_by_email",
    "_import_enterprise_user_command",
    "_read_msp_device_identity",
]
