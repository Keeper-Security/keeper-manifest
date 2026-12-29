"""Authenticate AS a freshly-bootstrapped MC admin.

Used by the Phase A.3 server-side TOTP enrolment wire (and any future
remediation that needs an "authenticated as the user" Commander session,
since Commander's TOTP self-enrolment endpoints have no admin-on-behalf
analogue - see ``msp_target_admin_bootstrap.py`` module docstring).

Flow (sequential, atomic on failure):

1. **Pre-approve the exact provisioned device** for ``email`` via
   :func:`keeper_manifest.providers._commander_mixins.device_approval.approve_user_devices`
   using the exact device token carried into the first-login params. Fails
   closed when that token is absent, ambiguous, or unmatched; never approves
   all pending devices.
2. **Build a fresh** :class:`KeeperParams` instance carrying ``user=email``
   + ``password=one_time_password``. The MSP admin's device token / private
   key are bound onto the new params so the in-process LoginV3Flow can
   prove device identity.
3. **Run the login flow** with ``new_password_if_reset_required`` set to a
   provider-generated permanent password. LoginV3Flow's
   ``post_login_processing`` calls
   ``LoginV3API.change_master_password(params, new_password_if_reset_required)``
   automatically when the server returns ``ACCOUNT_RECOVERY`` session-token
   type - no extra calls required from us.
4. **Retry once on device-not-approved**: re-run pre-approval and try the
   login again. Hard-fail after the second attempt.
5. **Retry on password-complexity rejection**: regenerate the permanent
   password with stronger entropy and try again. Bounded retry budget.
6. **Run** ``api.sync_down(params)`` to confirm the session is live and
   the typed views are populated. Failure here surfaces as
   :class:`CapabilityError` - the caller relies on the populated session.
7. **Return** ``(authenticated_params, new_permanent_password)`` so the
   caller can carry the password back to the stash record (step 6 of the
   Phase C live remediation flow).

Error mapping (all of these become :class:`CapabilityError`):

* Device-not-approved twice → "operator must run
  ``enterprise device-approve <email>`` in Admin Console".
* Invalid password (one-time-password already consumed) → "operator must
  reset user via ``enterprise-user --enable --force-set-password``, then
  re-run apply".
* Existing 2FA challenge → "user has 2FA enrolled already; this
  remediation path is not idempotent" (operator decides how to proceed).
* Sync_down failure → "session established but sync_down failed; rerun
  apply or troubleshoot transport".

Hookable seams (monkeypatch surface for tests):

* ``_pre_approve_devices_for_user`` - wraps the device-approval helper.
* ``_create_user_keeper_params`` - fresh KeeperParams.
* ``_run_login_flow`` - wraps ``LoginV3Flow().login(...)``.
* ``_run_sync_down`` - wraps ``api.sync_down(params)``.
* ``_generate_permanent_password`` - secrets.token_urlsafe shape.
* ``_LOGIN_*`` exception tuples - let the helper recognise the upstream
  error types without importing the heavy login machinery at module top.
"""

from __future__ import annotations

import base64
import inspect
import logging
import secrets
import string
from collections.abc import Iterable, Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError

LOGGER = logging.getLogger("keeper_manifest.providers.commander.auth_as_user")

_RESOURCE_TYPE = "msp-target-admin-bootstrap.v1"

# Retry budgets - bounded and deterministic.
_DEVICE_APPROVAL_MAX_ATTEMPTS = 2
_PASSWORD_COMPLEXITY_MAX_REGENERATIONS = 3

# Default password complexity. The Keeper enterprise default policy is
# "32 length, ≥5 uppercase, ≥5 lowercase, ≥5 digits, ≥5 special". We seed
# the first attempt with a 32-char strong mix; if rejected, the regenerator
# escalates to 48-char and re-applies the per-class minima.
_DEFAULT_PWD_LENGTH = 32
_PWD_RETRY_LENGTHS = (32, 48, 64)


# ---------------------------------------------------------------------------
# Exception-type registries (populated lazily so the heavy keepercommander
# import doesn't fire when this module is imported in test/offline contexts).
# Tests override these with simpler exception classes.
# ---------------------------------------------------------------------------


# Module-level tuples - empty by default; tests fill them in via
# monkeypatch.setattr(...,raising=False). Production callers may also set
# these to typed Commander exceptions when those are introduced upstream.
_LOGIN_DEVICE_NOT_APPROVED_EXCEPTIONS: tuple[type[BaseException], ...] = ()
_LOGIN_INVALID_PASSWORD_EXCEPTIONS: tuple[type[BaseException], ...] = ()
_LOGIN_TWOFA_EXCEPTIONS: tuple[type[BaseException], ...] = ()
_LOGIN_COMPLEXITY_REJECTED_EXCEPTIONS: tuple[type[BaseException], ...] = ()


# Substring-based fallback classification (used in production where the
# upstream exception classes are not typed).
_DEVICE_NOT_APPROVED_MARKERS = ("device_needs_approval", "device approval", "device needs approval")
_INVALID_PASSWORD_MARKERS = ("invalid auth hash", "invalid password", "auth hash mismatch")
_TWOFA_MARKERS = ("requires_2fa", "two-factor", "2fa code required")
_COMPLEXITY_MARKERS = (
    "password complexity",
    "password does not meet",
    "password rules",
    "complexity not met",
)


# ---------------------------------------------------------------------------
# Public surface
# ---------------------------------------------------------------------------


def authenticate_as_bootstrapped_user(
    msp_params: Any,
    *,
    email: str,
    one_time_password: str,
    target_mc: str | int,
    target_mc_params: Any | None = None,
) -> tuple[Any, str]:
    """Authenticate as ``email`` and return ``(authenticated_params, new_permanent_password)``.

    See module docstring for the full flow. Raises :class:`CapabilityError`
    on every terminal failure mode; never raises a bare ``RuntimeError``.

    ``target_mc_params`` (added 2026-05-15 for the lab e2e closure)
    routes the device-approval pre-step to MC-scoped Commander params.
    Without it, the device-approval helper looks up the user in
    ``msp_params.enterprise['users']`` - but the bootstrapped user lives
    inside the managed company and is invisible at the MSP-parent scope, so
    every live invocation surfaces ``CapabilityError("target user … not
    found in mc_params.enterprise['users']")``. Callers in MC context
    should pass their ``mc_params`` here. When ``None`` (the legacy
    callers' default), the helper falls back to ``msp_params`` for
    backwards compatibility; the test suite carries explicit regression
    coverage for both code paths.
    """
    LOGGER.info(
        "auth_as_user: starting remediation login as %s (target_mc=%s, mc_params=%s)",
        email,
        target_mc,
        "<provided>" if target_mc_params is not None else "<none - falling back to msp_params>",
    )

    pre_approval_params = target_mc_params if target_mc_params is not None else msp_params

    # Step 1 - build first-login params so pre-approval is strictly bound to
    # the exact provisioned device token carried into first-login params.
    new_password = _generate_permanent_password(msp_params)
    user_params = _create_user_keeper_params(
        msp_params=msp_params,
        email=email,
        one_time_password=one_time_password,
        target_mc=target_mc,
    )
    expected_device_token = _resolve_provisioned_device_token(
        user_params=user_params,
        msp_params=msp_params,
        email=email,
    )

    try:
        _call_pre_approve(
            pre_approval_params,
            email,
            expected_device_token,
            allow_empty_pending=True,
        )
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError(
            reason=(
                f"pre-approval before auth-as-user for {email} failed: {type(exc).__name__}: {exc}"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                f"operator must verify the exact provisioning device token and run "
                f"`enterprise device-approve {email}` for that specific device against "
                f"the Admin Console manually, then retry the apply"
            ),
        ) from exc

    # Step 2-5 - login with retry budgets.
    device_attempts = 0
    pwd_attempts = 0
    _login_flow_accepts_admin = False
    try:
        inspect.signature(_run_login_flow).bind(
            user_params,
            new_password_if_reset_required=new_password,
            admin_params=pre_approval_params,
            target_email=email,
        )
        _login_flow_accepts_admin = True
    except TypeError:
        _login_flow_accepts_admin = False

    while True:
        try:
            if _login_flow_accepts_admin:
                _run_login_flow(
                    user_params,
                    new_password_if_reset_required=new_password,
                    admin_params=pre_approval_params,
                    target_email=email,
                )
            else:
                _run_login_flow(user_params, new_password_if_reset_required=new_password)
            break
        except CapabilityError:
            raise
        except BaseException as exc:
            category = _classify_login_failure(exc)
            LOGGER.info(
                "auth_as_user: login attempt for %s classified as %s "
                "(device_attempts=%d, pwd_attempts=%d)",
                email,
                category,
                device_attempts,
                pwd_attempts,
            )

            if category == "device_not_approved":
                device_attempts += 1
                if device_attempts >= _DEVICE_APPROVAL_MAX_ATTEMPTS:
                    raise CapabilityError(
                        reason=(
                            f"device approval did not stick for {email} after "
                            f"{device_attempts} attempts: {type(exc).__name__}: {exc}"
                        ),
                        resource_type=_RESOURCE_TYPE,
                        next_action=(
                            f"operator must run `enterprise device-approve {email}` "
                            f"in an interactive Admin Console session and then re-run apply"
                        ),
                    ) from exc
                # Re-run exact single-device approval and retry login. Use the
                # same scope and provisioned device token as the initial attempt.
                try:
                    _call_pre_approve(pre_approval_params, email, expected_device_token)
                except CapabilityError:
                    raise
                except Exception as inner_exc:  # noqa: BLE001
                    raise CapabilityError(
                        reason=(
                            f"retry pre-approval failed for {email}: "
                            f"{type(inner_exc).__name__}: {inner_exc}"
                        ),
                        resource_type=_RESOURCE_TYPE,
                        next_action=(
                            f"operator must run `enterprise device-approve {email}` "
                            f"for the specific provisioning device in an interactive "
                            f"Admin Console session"
                        ),
                    ) from inner_exc
                continue

            if category == "complexity_rejected":
                pwd_attempts += 1
                if pwd_attempts >= _PASSWORD_COMPLEXITY_MAX_REGENERATIONS:
                    raise CapabilityError(
                        reason=(
                            f"password complexity rejected for {email} after "
                            f"{pwd_attempts} regeneration attempts; cannot satisfy policy"
                        ),
                        resource_type=_RESOURCE_TYPE,
                        next_action=(
                            "review the enterprise's password complexity policy and "
                            "raise the helper's password length/class minima accordingly"
                        ),
                    ) from exc
                # Regenerate with stronger complexity and retry. pwd_attempts
                # was just incremented above, so the first rejection (1)
                # escalates to _PWD_RETRY_LENGTHS[1] (48), etc.
                new_password = _generate_permanent_password(msp_params, attempt=pwd_attempts)
                continue

            if category == "invalid_password":
                raise CapabilityError(
                    reason=(
                        f"one-time password rejected for {email}; the OTP may have "
                        f"already been consumed by a prior login or a manual reset"
                    ),
                    resource_type=_RESOURCE_TYPE,
                    next_action=(
                        f"operator must reset the user via "
                        f"`enterprise-user --enable --force-set-password {email}` "
                        f"in Commander, then re-run apply with the freshly-set OTP"
                    ),
                ) from exc

            if category == "twofa_required":
                raise CapabilityError(
                    reason=(
                        f"login as {email} surfaced a 2FA challenge; the user has 2FA "
                        f"enrolled already so this auth-as-user remediation path is "
                        f"no longer idempotent"
                    ),
                    resource_type=_RESOURCE_TYPE,
                    next_action=(
                        "this user is already past the bootstrap remediation window; "
                        "the operator must use a 2FA-aware path (interactive Commander "
                        "with the user's authenticator) or rotate the user's TOTP seed "
                        "via Admin Console and retry"
                    ),
                ) from exc

            # Unknown failure - surface cleanly with the original exception.
            raise CapabilityError(
                reason=(f"unexpected login failure for {email}: {type(exc).__name__}: {exc}"),
                resource_type=_RESOURCE_TYPE,
                next_action=(
                    f"check Commander upstream logs for {email} and rerun apply once "
                    f"the underlying issue is resolved"
                ),
            ) from exc

    # Step 6 - sync_down (with one post-password-reset session refresh retry, PY-07).
    def _is_session_refresh_error(err: BaseException) -> bool:
        msg = f"{type(err).__name__}: {err}".casefold()
        return (
            "session_token" in msg
            or "session needs to be refreshed" in msg
            or "session_token_expired" in msg
            or "session expired" in msg
        )

    try:
        _run_sync_down(user_params)
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        if _is_session_refresh_error(exc):
            LOGGER.info(
                "auth_as_user: sync_down hit stale post-reset session for %s; "
                "re-authenticating with rotated permanent password",
                email,
            )
            try:
                refreshed_params = _create_user_keeper_params(
                    msp_params=msp_params,
                    email=email,
                    one_time_password=new_password,
                    target_mc=target_mc,
                )
                if _login_flow_accepts_admin:
                    _run_login_flow(
                        refreshed_params,
                        new_password_if_reset_required=new_password,
                        admin_params=pre_approval_params,
                        target_email=email,
                    )
                else:
                    _run_login_flow(refreshed_params, new_password_if_reset_required=new_password)
                _run_sync_down(refreshed_params)
                user_params = refreshed_params
            except CapabilityError:
                raise
            except Exception as retry_exc:  # noqa: BLE001
                raise CapabilityError(
                    reason=(
                        f"login as {email} succeeded but sync_down failed even after "
                        f"session refresh: {type(retry_exc).__name__}: {retry_exc}"
                    ),
                    resource_type=_RESOURCE_TYPE,
                    next_action=(
                        "rerun apply, or troubleshoot the Commander transport (network, "
                        "tenant region, session-token freshness)"
                    ),
                ) from retry_exc
        else:
            raise CapabilityError(
                reason=(
                    f"login as {email} succeeded but sync_down failed: {type(exc).__name__}: {exc}"
                ),
                resource_type=_RESOURCE_TYPE,
                next_action=(
                    "rerun apply, or troubleshoot the Commander transport (network, "
                    "tenant region, session-token freshness)"
                ),
            ) from exc

    LOGGER.info("auth_as_user: %s authenticated and synced; password rotated", email)
    return user_params, new_password


# ---------------------------------------------------------------------------
# Hookable seams
# ---------------------------------------------------------------------------


def _normalise_token_value(raw: Any) -> bytes | str | None:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        if len(raw) == 0:
            return None
        try:
            if not raw.decode("ascii").strip():
                return None
        except UnicodeDecodeError:
            pass
        return raw
    if isinstance(raw, str):
        stripped = raw.strip()
        return stripped if stripped else None
    return None


def _tokens_equal(left: bytes | str, right: bytes | str) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    if isinstance(left, bytes) and isinstance(right, bytes):
        return left == right
    if isinstance(left, str) and isinstance(right, bytes):
        text, raw = left, right
    elif isinstance(left, bytes) and isinstance(right, str):
        text, raw = right, left
    else:
        return False
    try:
        if text == raw.decode("ascii").strip():
            return True
    except UnicodeDecodeError:
        pass
    raw_b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    return text.rstrip("=") == raw_b64


def _extract_device_token(params: Any) -> bytes | str | None:
    if params is None:
        return None
    token = _normalise_token_value(getattr(params, "device_token", None))
    if token is not None:
        return token
    config = getattr(params, "config", None)
    if isinstance(config, dict):
        return _normalise_token_value(config.get("device_token"))
    return None


def _resolve_provisioned_device_token(
    *,
    user_params: Any,
    msp_params: Any,
    email: str,
) -> bytes | str | None:
    """Resolve the exact provisioned device token carried into first-login params.

    Fails closed if both ``user_params`` and ``msp_params`` specify device
    tokens that do not match exactly.
    """
    user_token = _extract_device_token(user_params)
    msp_token = _extract_device_token(msp_params)
    if (
        user_token is not None
        and msp_token is not None
        and not _tokens_equal(user_token, msp_token)
    ):
        raise CapabilityError(
            reason=(
                f"first-login device_token for {email} does not match the provisioning "
                "MSP session device_token; refusing device approval"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                f"verify the KeeperParams device identity matches the provisioning session "
                f"or approve only the intended device manually via `enterprise device-approve {email}`"
            ),
        )
    return user_token if user_token is not None else msp_token


def _has_zero_pending_devices_for_known_user(params: Any, target_email: str) -> bool:
    """Return True iff ``params.enterprise`` resolves ``target_email`` with 0 pending rows."""
    enterprise = getattr(params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        return False
    users = enterprise.get("users")
    if not isinstance(users, Iterable):
        return False
    target = target_email.strip().casefold()
    enterprise_user_id: int | None = None
    for user in users:
        if not isinstance(user, Mapping):
            continue
        live = str(user.get("username") or user.get("email") or "").strip().casefold()
        if live == target:
            uid = user.get("enterprise_user_id") or user.get("enterpriseUserId")
            if uid is None:
                continue
            try:
                enterprise_user_id = int(uid)
                break
            except (TypeError, ValueError):
                continue
    if enterprise_user_id is None:
        return False
    raw = enterprise.get("devices_request_for_admin_approval")
    if raw is None:
        return True
    if not isinstance(raw, Iterable) or isinstance(raw, (str, bytes)):
        return False
    for row in raw:
        if not isinstance(row, Mapping):
            continue
        try:
            row_uid = int(row.get("enterprise_user_id") or 0)
        except (TypeError, ValueError):
            return False
        if row_uid == enterprise_user_id:
            return False
    return True


def _call_pre_approve(
    pre_approval_params: Any,
    target_email: str,
    device_id: bytes | str | None,
    *,
    allow_empty_pending: bool = False,
) -> Any:
    """Invoke ``_pre_approve_devices_for_user`` bound to ``device_id``.

    Always passes ``device_id`` and fails closed with ``CapabilityError`` when
    the approval callable does not accept a single-device selector parameter.
    """
    sig = inspect.signature(_pre_approve_devices_for_user)
    accepts_allow_empty = False
    try:
        sig.bind(
            pre_approval_params,
            target_email,
            device_id=device_id,
            allow_empty_pending=allow_empty_pending,
        )
        accepts_allow_empty = True
    except TypeError:
        try:
            sig.bind(
                pre_approval_params,
                target_email,
                device_id=device_id,
            )
        except TypeError as exc:
            raise CapabilityError(
                reason="unsupported capability: device approval requires single-device selector",
                resource_type=_RESOURCE_TYPE,
                next_action=(
                    "upgrade the device-approval helper or Commander integration to accept "
                    f"`device_id`, then retry approval for {target_email}"
                ),
            ) from exc
    if accepts_allow_empty:
        return _pre_approve_devices_for_user(
            pre_approval_params,
            target_email,
            device_id=device_id,
            allow_empty_pending=allow_empty_pending,
        )
    return _pre_approve_devices_for_user(
        pre_approval_params,
        target_email,
        device_id=device_id,
    )


def _pre_approve_devices_for_user(
    msp_params: Any,
    target_email: str,
    *,
    device_id: bytes | str | None = None,
    allow_empty_pending: bool = False,
) -> Any:
    """Delegate exact single-device approval to ``device_approval``. Hookable for tests."""
    from keeper_manifest.providers._commander_mixins import device_approval

    resolved = _normalise_token_value(device_id)
    if resolved is None:
        raise CapabilityError(
            reason=(
                f"refusing to pre-approve devices for {target_email} without an exact "
                "provisioned device_token"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                f"provide the exact approved device_token from the provisioning session "
                f"or inspect pending devices via `enterprise-info --device` and approve "
                f"only the intended device with `enterprise device-approve {target_email}`, "
                "then retry apply"
            ),
        )
    if allow_empty_pending and _has_zero_pending_devices_for_known_user(msp_params, target_email):
        LOGGER.info(
            "auth_as_user: no pending device requests for %s before first login; "
            "proceeding with carried provisioned device_token",
            target_email,
        )
        return None
    return device_approval.approve_user_devices(
        msp_params,
        target_email,
        device_id=resolved,
    )


def _create_user_keeper_params(
    *,
    msp_params: Any,
    email: str,
    one_time_password: str,
    target_mc: str | int,
) -> Any:
    """Build a fresh ``KeeperParams`` for the bootstrapped user.

    Carries the MSP admin's ``device_token`` + ``device_private_key`` so the
    login flow proves device identity. The bootstrapped user has not seen a
    device-add ceremony of their own; the MSP admin's session-bound device
    is what the upstream :class:`CreateEnterpriseUserCommand` provisioned
    against, so we reuse it for the auth-as-user path.

    Hookable: tests replace this with a tiny stand-in that returns a fake
    params object.
    """
    try:
        from keeper_manifest.providers._commander_facade import import_commander_attr

        KeeperParams = import_commander_attr("keepercommander.params", "KeeperParams")
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.params unavailable: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc

    params = KeeperParams()
    params.user = email
    params.password = one_time_password
    # Carry the MSP admin's device identity so the login proves device approval.
    msp_device_token = getattr(msp_params, "device_token", None) or (
        msp_params.config.get("device_token") if hasattr(msp_params, "config") else None
    )
    msp_device_key = getattr(msp_params, "device_private_key", None) or (
        msp_params.config.get("private_key") if hasattr(msp_params, "config") else None
    )
    params.device_token = msp_device_token
    params.device_private_key = msp_device_key
    if hasattr(params, "config"):
        try:
            params.config["device_token"] = msp_device_token
            params.config["private_key"] = msp_device_key
        except (AttributeError, TypeError):
            pass
    # Match the MSP admin's tenant region so login resolves correctly.
    if hasattr(msp_params, "server"):
        params.server = msp_params.server
    return params


def _run_login_flow(
    params: Any,
    *,
    new_password_if_reset_required: str,
    admin_params: Any = None,
    target_email: str | None = None,
) -> None:
    """Run :class:`keepercommander.loginv3.LoginV3Flow.login` non-interactively.

    Provides a NON-INTERACTIVE :class:`LoginUi`. When Keeper challenges for
    device approval and an ``admin_params`` MSP/MC admin session is available,
    requests admin approval via ``step.send_push(...)``, refreshes enterprise
    state and approves pending devices via ``enterprise/approve_user_devices``,
    then calls ``step.resume()``. Raises ``RuntimeError("device_needs_approval")``
    if approval is unavailable or still fails so the outer retry loop handles it.

    Hookable: tests replace this with a callable that simulates the
    login-flow outcome they want (success, device-not-approved exception,
    invalid-password exception, etc.).
    """
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        loginv3 = import_commander_module("keepercommander.loginv3")
        login_steps = import_commander_module("keepercommander.auth.login_steps")
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.loginv3 unavailable: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc

    resolved_email = target_email or getattr(params, "user", None)

    class _NonInteractiveLoginUi(login_steps.LoginUi):  # type: ignore[name-defined,misc]
        def __init__(self) -> None:
            self._approval_attempted = False

        def on_device_approval(self, step: Any) -> None:  # noqa: D401
            if self._approval_attempted or admin_params is None or not resolved_email:
                raise RuntimeError("device_needs_approval")
            self._approval_attempted = True
            channel_enum = getattr(login_steps, "DeviceApprovalChannel", None)
            push_channel = (
                getattr(channel_enum, "KeeperPush", None)
                or getattr(channel_enum, "TwoFactorPush", None)
                or 0
            )
            send_push = getattr(step, "send_push", None)
            if callable(send_push):
                try:
                    send_push(push_channel)
                except Exception as push_exc:  # noqa: BLE001
                    LOGGER.debug("auth_as_user: step.send_push failed (continuing): %s", push_exc)
            try:
                from keeper_manifest.providers._commander_facade import keeper_api_module

                _kc_api = keeper_api_module()

                query_ent = getattr(_kc_api, "query_enterprise", None)
                if callable(query_ent):
                    try:
                        query_ent(admin_params, force=True)
                    except TypeError:
                        query_ent(admin_params)
            except Exception as q_exc:  # noqa: BLE001
                LOGGER.debug(
                    "auth_as_user: admin query_enterprise before approval failed: %s", q_exc
                )
            try:
                expected_device_token = _resolve_provisioned_device_token(
                    user_params=params,
                    msp_params=admin_params,
                    email=str(resolved_email),
                )
                _call_pre_approve(
                    admin_params,
                    str(resolved_email),
                    expected_device_token,
                )
                resume = getattr(step, "resume", None)
                if callable(resume):
                    resume()
                    return
            except CapabilityError:
                raise
            except Exception as approve_exc:  # noqa: BLE001
                raise RuntimeError(f"device_needs_approval: {approve_exc}") from approve_exc
            raise RuntimeError("device_needs_approval")

        def on_two_factor(self, step: Any) -> None:
            raise RuntimeError("REQUIRES_2FA")

        def on_password(self, step: Any) -> None:
            # If the upstream flow hits the password prompt it means our
            # ``params.password`` was None/cleared. Surface a clear error
            # rather than block on stdin.
            raise RuntimeError("invalid auth hash")

        def on_sso_redirect(self, step: Any) -> None:
            raise RuntimeError("SSO redirect not supported in auth-as-user")

        def on_sso_data_key(self, step: Any) -> None:
            raise RuntimeError("SSO data-key flow not supported in auth-as-user")

    flow = loginv3.LoginV3Flow(login_ui=_NonInteractiveLoginUi())
    flow.login(params, new_password_if_reset_required=new_password_if_reset_required)


def _run_sync_down(params: Any) -> None:
    """Wrap ``api.sync_down`` for testability."""
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        api = import_commander_module("keepercommander.api")
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.api unavailable: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc
    api.sync_down(params)


def _generate_permanent_password(params: Any, attempt: int = 0) -> str:
    """Generate a strong permanent master password for the bootstrapped user.

    Default: 32-char URL-safe, with at least 1 each of upper / lower /
    digit / special-symbol guaranteed (loop until satisfied - typical
    iteration count is 1-2 for 32-char strings).

    Reads ``params.enforcements.password_complexity`` if available so the
    rotation respects tenant policy on the FIRST attempt; the retry loop
    in the caller handles any complexity rejections by escalating length.

    ``attempt`` is the 0-indexed complexity-rejection retry count (0 on the
    first call). Each retry escalates the length per ``_PWD_RETRY_LENGTHS``
    (32, 48, 64), taking the max against any policy-derived minimum length
    so escalation never regresses below the tenant's configured minimum.

    Hookable: tests replace this with a deterministic generator.
    """
    length = _DEFAULT_PWD_LENGTH
    enforcements = getattr(params, "enforcements", None)
    if isinstance(enforcements, dict):
        complexity = enforcements.get("password_complexity")
        if isinstance(complexity, str) and "," in complexity:
            try:
                length = max(length, int(complexity.split(",")[0]))
            except (TypeError, ValueError):
                pass
    retry_index = min(max(attempt, 0), len(_PWD_RETRY_LENGTHS) - 1)
    length = max(length, _PWD_RETRY_LENGTHS[retry_index])
    return _build_strong_password(length=length)


def _build_strong_password(*, length: int) -> str:
    """Return a length-N password with ≥1 each of upper/lower/digit/special."""
    if length < 12:
        length = 12  # never weaker than 12 chars
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    specials = "!@#$%^&*-_=+"
    alphabet = upper + lower + digits + specials
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c in upper for c in pwd)
            and any(c in lower for c in pwd)
            and any(c in digits for c in pwd)
            and any(c in specials for c in pwd)
        ):
            return pwd


# ---------------------------------------------------------------------------
# Failure classification
# ---------------------------------------------------------------------------


def _classify_login_failure(exc: BaseException) -> str:
    """Return one of the categories the retry loop knows about.

    Ordering is important: typed-class match wins over message-substring
    match, so tests injecting custom exception classes are deterministic.
    """
    if _LOGIN_DEVICE_NOT_APPROVED_EXCEPTIONS and isinstance(
        exc, _LOGIN_DEVICE_NOT_APPROVED_EXCEPTIONS
    ):
        return "device_not_approved"
    if _LOGIN_INVALID_PASSWORD_EXCEPTIONS and isinstance(exc, _LOGIN_INVALID_PASSWORD_EXCEPTIONS):
        return "invalid_password"
    if _LOGIN_TWOFA_EXCEPTIONS and isinstance(exc, _LOGIN_TWOFA_EXCEPTIONS):
        return "twofa_required"
    if _LOGIN_COMPLEXITY_REJECTED_EXCEPTIONS and isinstance(
        exc, _LOGIN_COMPLEXITY_REJECTED_EXCEPTIONS
    ):
        return "complexity_rejected"

    msg = str(exc).lower()
    if any(m in msg for m in _DEVICE_NOT_APPROVED_MARKERS):
        return "device_not_approved"
    if any(m in msg for m in _COMPLEXITY_MARKERS):
        return "complexity_rejected"
    if any(m in msg for m in _TWOFA_MARKERS):
        return "twofa_required"
    if any(m in msg for m in _INVALID_PASSWORD_MARKERS):
        return "invalid_password"
    return "unknown"


__all__ = [
    "LOGGER",
    "authenticate_as_bootstrapped_user",
]
