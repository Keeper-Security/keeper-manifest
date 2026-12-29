"""Reference login helper + Protocol for custom ones.

See :mod:`keeper_manifest.auth` for the module-level rationale.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import logging
import os
import stat
import time
from collections.abc import Callable, MutableMapping
from pathlib import Path
from typing import Any, Protocol, TypeVar, runtime_checkable

from keeper_manifest.auth._config_probe import (
    discover_commander_config,
    format_missing_commander_config_hint,
    has_saved_login,
    resolve_missing_commander_config_path,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.resource_limits import positive_int_env, read_json_file_limited
from keeper_manifest.secrets import KSM_CONFIG_ENV, load_keeper_login_from_ksm

logger = logging.getLogger(__name__)

_auto_login_ui_class_cache: dict[type, type] = {}

KSM_CREDS_RECORD_UID_ENV = "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"
KSM_LOGIN_FIELD_ENV = "KEEPER_MANIFEST_KSM_LOGIN_FIELD"
KSM_PASSWORD_FIELD_ENV = "KEEPER_MANIFEST_KSM_PASSWORD_FIELD"  # nosec B105
KSM_TOTP_FIELD_ENV = "KEEPER_MANIFEST_KSM_TOTP_FIELD"
_TOTP_SAFETY_MARGIN_SECONDS = 5
_TOTP_ROTATION_PERIOD_SECONDS = 30
_TOTP_RETRY_GUARD_SECONDS = 2
_TOTP_ROTATION_ERROR_SIGNALS: tuple[str, ...] = (
    "two_factor_code_invalid",
    "Two-Factor code",
)
_DEFAULT_MAX_COMMANDER_CONFIG_BYTES = 1 * 1024 * 1024
_DEFAULT_MAX_COMMANDER_CONFIG_DEPTH = 64


def _is_totp_rotation_error(exc: BaseException) -> bool:
    """Return True if ``exc`` (or its ``__cause__``) signals a TOTP rotation race.

    Detection is intentionally string-based and walks the cause chain because:

    1. ``KeeperApiError`` lives in the optional ``keepercommander`` package; we
       must not import it at module load time. Matching by class name avoids the
       hard dependency.
    2. The wire-level form has been observed in two shapes in live evidence
       (JOURNAL entries 2026-05-14 12:29 / 13:15 UTC+1):
       - ``result_code='two_factor_code_invalid'``
       - ``message='The Two-Factor code provided is invalid'``
       Both must trigger the retry.
    3. ``_perform_commander_login`` wraps the raw exception as ``CapabilityError``
       with ``raise ... from exc``. We therefore check the ``__cause__`` chain so
       callers that propagate the wrapper still get the retry.

    Any non-matching exception returns False; the caller must propagate it.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if type(current).__name__ == "KeeperApiError":
            haystack_parts: list[str] = []
            for attr in ("message", "result_code"):
                value = getattr(current, attr, None)
                if isinstance(value, str):
                    haystack_parts.append(value)
            haystack_parts.append(str(current))
            haystack = "\n".join(haystack_parts)
            if any(signal in haystack for signal in _TOTP_ROTATION_ERROR_SIGNALS):
                return True
        current = getattr(current, "__cause__", None) or getattr(current, "__context__", None)
    return False


def _totp_rotation_sleep_seconds() -> int:
    """Return the seconds to sleep so the retry lands in the next TOTP window.

    Formula per L063 §codify item 2: ``(30 - now() % 30) + 2``. The 2-second
    guard ensures we land comfortably inside the next window, not on the edge.
    """
    return (
        _TOTP_ROTATION_PERIOD_SECONDS - (int(time.time()) % _TOTP_ROTATION_PERIOD_SECONDS)
    ) + _TOTP_RETRY_GUARD_SECONDS


R = TypeVar("R")


def _keeper_login_with_totp_retry(
    do_login: Callable[..., R],
    *args: Any,
    log_label: str = "login",
    **kwargs: Any,
) -> R:
    """Wrap a Commander login callable with the L063 TOTP rotation auto-retry envelope.

    Used by both :meth:`KsmLoginHelper.keeper_login` and
    :meth:`EnvLoginHelper.keeper_login`. Catches any exception, walks the
    ``__cause__`` chain through ``CapabilityError`` wraps via
    :func:`_is_totp_rotation_error`, and if the underlying cause matches the
    TOTP rotation race signature, waits via :func:`_totp_rotation_sleep_seconds`
    and retries ``do_login`` exactly once. Otherwise re-raises verbatim.

    The single-retry budget mirrors the L063 codification: the rotation race
    can fire at most once per 30s window; a second retry would not help and a
    second failure indicates a real credential problem, not a race. Both call
    sites previously carried byte-identical wrappers (commits ``379cade`` and
    ``f94c373``); factoring the envelope here makes future maintenance one
    place not two and removes a divergence-by-vigilance risk.

    The retry path re-enters ``do_login`` (typically the helper's
    ``_do_login``), which causes the inner ``_AutoLoginUi`` to regenerate a
    fresh six-digit code from the base32 seed (the TOTP code is never cached
    across attempts).

    ``log_label`` is decoration for the WARNING log line; the literal log
    message ``"Retrying login after TOTP rotation race (waited Ns)"`` is the
    operator-visible contract exercised by the
    ``test_retry_logs_warning_message_without_leaking_totp`` tests on both
    helpers - never log the TOTP secret or any credential material.

    The retry log was previously emitted at INFO (commit ``379cade``) but
    Python's root logger defaults to WARNING, and
    :func:`keeper_manifest._obs.configure_json_logging` is a no-op unless
    ``KEEPER_MANIFEST_JSON_LOGS=1`` is set in the environment. The retry
    therefore went silently uncaptured when invoked from subprocess contexts
    that did not opt into JSON logging (e.g., parallel managed-company apply
    scripts). Upgrading to WARNING makes the
    recovery event observable by default. The TOTP secret is still never
    logged.
    """
    try:
        return do_login(*args, **kwargs)
    except Exception as exc:
        if not _is_totp_rotation_error(exc):
            raise
        wait_seconds = _totp_rotation_sleep_seconds()
        logger.warning(
            "Retrying %s after TOTP rotation race (waited %ds)",
            log_label,
            wait_seconds,
        )
        time.sleep(wait_seconds)
        return do_login(*args, **kwargs)


def _load_keeper_login_default(name: str) -> str:
    defaults = getattr(load_keeper_login_from_ksm, "__kwdefaults__", {}) or {}
    value = defaults.get(name)
    return str(value) if value is not None else ""


_KSM_LOGIN_FIELD_DEFAULT = _load_keeper_login_default("login_field")
_KSM_PASSWORD_FIELD_DEFAULT = _load_keeper_login_default("password_field")
_KSM_TOTP_FIELD_DEFAULT = _load_keeper_login_default("totp_field")


def _sleep_past_totp_edge(
    totp_secret: str,
    pyotp_module: Any,
    *,
    safety_margin_seconds: int = _TOTP_SAFETY_MARGIN_SECONDS,
) -> None:
    """Sleep past the risky edge of a TOTP window, then warm the generator."""
    totp = pyotp_module.TOTP(totp_secret)
    seconds_into_window = int(time.time()) % 30
    remaining = 30 - seconds_into_window
    if remaining <= safety_margin_seconds:
        time.sleep(remaining + 1)
    _ = totp.now()


def _cached_config_user(params: Any) -> str | None:
    config = getattr(params, "config", None)
    if isinstance(config, MutableMapping):
        value = config.get("user") or config.get("email") or config.get("username")
        if value:
            return str(value)
    value = getattr(params, "user", None)
    return str(value) if value else None


def _clear_cached_session_for_user_mismatch(
    params: Any,
    *,
    requested_user: str,
    cached_user: str | None,
) -> None:
    if not cached_user or cached_user.lower() == requested_user.lower():
        return
    logger.info(
        "Clearing cached session: config user %r differs from cached %r",
        requested_user,
        cached_user,
    )
    for attr in ("device_token", "device_private_key", "clone_code", "session_token"):
        if hasattr(params, attr):
            setattr(params, attr, None)
    config = getattr(params, "config", None)
    if isinstance(config, MutableMapping):
        for key in ("device_token", "private_key", "clone_code", "session_token"):
            config.pop(key, None)
        config["user"] = requested_user


def _perform_commander_login(
    email: str,
    password: str,
    totp_secret: str,
    *,
    config_path: str,
    server: str | None,
) -> Any:
    """Perform the shared headless Commander login flow for built-in helpers.

    ``config_path`` points at an optional Commander JSON config to warm
    before login. ``server`` overrides any server loaded from that config.
    Secrets are passed only to Commander and never logged.
    """
    try:
        import pyotp

        from keeper_manifest.providers._commander_facade import (
            import_commander_attr,
            keeper_api_module,
            keeper_params_class,
        )

        api = keeper_api_module()
        DeviceApprovalChannel = import_commander_attr(
            "keepercommander.auth.login_steps", "DeviceApprovalChannel"
        )
        LoginUi = import_commander_attr("keepercommander.auth.login_steps", "LoginUi")
        TwoFactorDuration = import_commander_attr(
            "keepercommander.auth.login_steps", "TwoFactorDuration"
        )
        load_config_properties = import_commander_attr(
            "keepercommander.config_storage.loader", "load_config_properties"
        )
        KeeperParams = keeper_params_class()
    except ImportError as exc:
        raise CapabilityError(
            reason=f"Commander login helper requires keepercommander + pyotp: {exc}",
            next_action=(
                "pip install 'keeper-manifest[commander]' or pip install keepercommander pyotp"
            ),
        ) from exc

    if totp_secret:
        _sleep_past_totp_edge(totp_secret, pyotp)

    config_dict: dict[str, Any] = {}
    if config_path:
        config_file = Path(config_path)
        try:
            if config_file.exists():
                max_bytes = positive_int_env(
                    "KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_BYTES",
                    _DEFAULT_MAX_COMMANDER_CONFIG_BYTES,
                )
                parsed_config = read_json_file_limited(
                    config_file,
                    max_bytes=max_bytes,
                    max_depth=positive_int_env(
                        "KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_DEPTH",
                        _DEFAULT_MAX_COMMANDER_CONFIG_DEPTH,
                    ),
                    label="Commander login helper config",
                    byte_limit_name="KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_DEPTH",
                )
                config_dict = parsed_config if isinstance(parsed_config, dict) else {}
        except Exception as exc:
            raise CapabilityError(
                reason=f"Commander login helper: cannot parse KEEPER_CONFIG at {config_path}: {exc}",
                next_action=(
                    "ensure KEEPER_CONFIG points at a valid Commander JSON config "
                    "(or unset it to register a fresh device)"
                ),
            ) from exc

    params = KeeperParams(config_filename=config_path, config=config_dict)
    if config_path:
        load_config_properties(params)
    config_server = getattr(params, "server", None) or config_dict.get("server") or ""
    cached_user = _cached_config_user(params)
    _clear_cached_session_for_user_mismatch(
        params,
        requested_user=email,
        cached_user=cached_user,
    )
    if getattr(params, "device_token", None) and not getattr(params, "device_private_key", None):
        if not password:
            raise CapabilityError(
                reason=(
                    "Commander config has a cached device_token without a matching "
                    "private_key / device_private_key; cannot complete persistent login "
                    "without a Master Password"
                ),
                next_action=(
                    "sign in once with `keeper shell`, then run `this-device register` and "
                    "`this-device persistent-login on`, or supply KEEPER_PASSWORD + "
                    "KEEPER_TOTP_SECRET"
                ),
            )
        logger.warning(
            "Commander config has a cached device_token without private_key / "
            "device_private_key; clearing clone_code in memory and disabling config "
            "persistence for this login so Master Password / TOTP can proceed without "
            "mutating disk or keychain state."
        )
        # Keep device_token so get_device_id() does not register a fresh device;
        # clear clone_code so loginv3 does not request BY_DEVICE_PUBLIC_KEY; and
        # force config_filename="" + config_storage="file" so store_config_properties()
        # mutates neither disk nor OS keychain.
        params.clone_code = None
        params.config_filename = ""
        if isinstance(getattr(params, "config", None), dict):
            params.config.pop("clone_code", None)
            params.config["config_storage"] = "file"
    params.user = email
    params.password = password
    params.server = server or config_server or "keepersecurity.com"

    biometric_mod: Any = None
    orig_check_biometric: Any = None
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        _bio_mod = import_commander_module("keepercommander.biometric")
        if hasattr(_bio_mod, "check_biometric_previously_used"):
            biometric_mod = _bio_mod
            orig_check_biometric = getattr(_bio_mod, "check_biometric_previously_used")
            setattr(_bio_mod, "check_biometric_previously_used", lambda *_args, **_kwargs: False)
    except Exception:
        biometric_mod = None

    try:
        ui = _AutoLoginUi(
            password=password,
            totp_secret=totp_secret,
            login_ui_base=LoginUi,
            device_approval_channel=DeviceApprovalChannel.TwoFactor,
            two_factor_duration=TwoFactorDuration.Forever,
        )
        api.login(params, login_ui=ui)
    except CapabilityError:
        raise
    except Exception as exc:
        missing_cfg = resolve_missing_commander_config_path(config_path)
        next_action = (
            "verify the Keeper admin login, password, and TOTP secret, then re-run. "
            "If the tenant requires device approval, switch to a custom helper that "
            "consents to the approval queue."
        )
        if missing_cfg is not None:
            next_action = f"{format_missing_commander_config_hint(missing_cfg)} | {next_action}"
        raise CapabilityError(
            reason=f"Commander login failed: {type(exc).__name__}: {exc}",
            next_action=next_action,
        ) from exc
    finally:
        if biometric_mod is not None and orig_check_biometric is not None:
            setattr(biometric_mod, "check_biometric_previously_used", orig_check_biometric)

    if not getattr(params, "session_token", None):
        missing_cfg = resolve_missing_commander_config_path(config_path)
        next_action = "retry; if persistent, inspect ~/.keeper/ config state and purge stale tokens"
        if missing_cfg is not None:
            next_action = f"{format_missing_commander_config_hint(missing_cfg)} | {next_action}"
        raise CapabilityError(
            reason="Commander login returned no session token",
            next_action=next_action,
        )
    return params


@runtime_checkable
class LoginHelper(Protocol):
    """Contract a custom helper must honour.

    The two functions are separated because most deployments fetch
    credentials from a secret store (``load_keeper_creds``) at a
    different cadence than they call the Commander login
    (``keeper_login``). Splitting them lets operators cache the former
    aggressively while re-running the latter on every session.
    """

    def load_keeper_creds(self) -> dict[str, str]:
        """Return a dict with ``email``, ``password``, and ``totp_secret`` keys.

        Implementations may add extra keys (``config_path``,
        ``device_token``, …) - ``keeper_login`` is expected to know
        which ones it needs. ``totp_secret`` is the base32 secret
        (``?secret=...`` portion of the ``otpauth://`` URI), NOT a
        six-digit code.
        """
        ...

    def keeper_login(self, email: str, password: str, totp_secret: str, **kwargs: Any) -> Any:
        """Return a logged-in ``keepercommander.params.KeeperParams`` instance.

        Raise ``CapabilityError`` with a clear ``next_action`` if any
        step fails (MFA, device approval, expired TOTP, …). Never
        silently fall through - the caller can't distinguish "login
        failed" from "login succeeded but session is stale" without a
        loud signal.
        """
        ...


class EnvLoginHelper:
    """Reads Commander credentials from environment variables.

    Required env vars:

    | Env var | Meaning |
    |---------|---------|
    | ``KEEPER_EMAIL`` | Commander admin email. |
    | ``KEEPER_PASSWORD`` | Commander admin password. |
    | ``KEEPER_TOTP_SECRET`` | Base32 TOTP secret, not a six-digit code. |

    Optional env vars:

    | Env var | Default | Meaning |
    |---------|---------|---------|
    | ``KEEPER_SERVER`` | ``keepersecurity.com`` | Commander server hostname. |
    | ``KEEPER_CONFIG`` | empty | Commander config JSON to warm before login. |

    Hardening notes:

    - Values are read once and never logged by the helper.
    - The Commander and ``pyotp`` imports are lazy, so non-Commander
      code paths still import without those packages.
    - The login path sleeps past the edge of a TOTP window before
      sending the code, then uses the shared headless ``_AutoLoginUi``.

    This helper honours the :class:`LoginHelper` Protocol, so custom
    helpers can re-export ``EnvLoginHelper().load_keeper_creds`` and
    ``.keeper_login`` for a zero-code shim.
    """

    TOTP_SAFETY_MARGIN_SECONDS = _TOTP_SAFETY_MARGIN_SECONDS
    """If we're inside the last N seconds of a TOTP window, sleep to the
    next one before logging in - Commander sometimes sends a code that
    expires mid-flight and the login silently fails.
    """

    def load_keeper_creds(self) -> dict[str, str]:
        config_path, config_dict = discover_commander_config()

        has_pre_auth = has_saved_login(config_dict)

        if config_dict.get("password") and config_dict.get("config_storage", "file") == "file":
            logger.warning(
                "Commander config %s contains a plaintext password; prefer KEEPER_PASSWORD or a KSM record",
                config_path,
            )

        if has_pre_auth:
            requested_email = os.environ.get("KEEPER_EMAIL", "").strip()
            cached_email = str(config_dict["user"])
            if requested_email and requested_email.casefold() != cached_email.casefold():
                raise CapabilityError(
                    reason=(
                        f"KEEPER_EMAIL requests {requested_email!r}, but the Commander "
                        f"config is authorized for {cached_email!r}"
                    ),
                    next_action=(
                        "select a Commander config for the requested account with KEEPER_CONFIG, "
                        "or unset KEEPER_EMAIL only when the cached account is intended"
                    ),
                )
            config_password = str(config_dict.get("password") or "")
            env_password = os.environ.get("KEEPER_PASSWORD") or ""
            if config_password and env_password and config_password != env_password:
                raise CapabilityError(
                    reason=(
                        "KEEPER_PASSWORD conflicts with the password stored in the Commander config"
                    ),
                    next_action=(
                        "unset KEEPER_PASSWORD or remove the plaintext password from the "
                        "Commander config so only one password source is active"
                    ),
                )
            creds = {
                "email": config_dict["user"],
                "password": config_password or env_password,
                "totp_secret": config_dict.get("totp_secret")
                or os.environ.get("KEEPER_TOTP_SECRET")
                or "",
                "config_path": str(config_path),
            }
            if os.environ.get("KEEPER_SERVER"):
                creds["server"] = os.environ["KEEPER_SERVER"]
            elif config_dict.get("server"):
                creds["server"] = config_dict["server"]
            return creds

        missing = [
            var
            for var in ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET")
            if not os.environ.get(var)
        ]
        if missing:
            missing_cfg = resolve_missing_commander_config_path()
            if missing_cfg is not None:
                hint = format_missing_commander_config_hint(missing_cfg)
                raise CapabilityError(
                    reason=(
                        f"EnvLoginHelper missing env vars ({', '.join(missing)}) and "
                        f"configured KEEPER_CONFIG path does not exist: {missing_cfg}"
                    ),
                    next_action=(
                        f"{hint} | "
                        "Or unset KEEPER_CONFIG and sign in once with `keeper shell` -> "
                        "`this-device register` -> `this-device persistent-login on`, "
                        "or export KEEPER_EMAIL / KEEPER_PASSWORD / KEEPER_TOTP_SECRET"
                    ),
                )
            raise CapabilityError(
                reason=f"EnvLoginHelper missing env vars: {', '.join(missing)}",
                next_action=(
                    "sign in once with `keeper shell`, then run `this-device register` and "
                    "`this-device persistent-login on`; or "
                    "export KEEPER_EMAIL / KEEPER_PASSWORD / KEEPER_TOTP_SECRET "
                    "(base32 secret, not a 6-digit code), or point "
                    "KEEPER_MANIFEST_LOGIN_HELPER at a custom helper"
                ),
            )
        creds = {
            "email": os.environ["KEEPER_EMAIL"],
            "password": os.environ["KEEPER_PASSWORD"],
            "totp_secret": os.environ["KEEPER_TOTP_SECRET"],
            "config_path": config_path or "",
        }
        if os.environ.get("KEEPER_SERVER"):
            creds["server"] = os.environ["KEEPER_SERVER"]
        return creds

    def keeper_login(self, email: str, password: str, totp_secret: str, **kwargs: Any) -> Any:
        """Perform a Commander login. Imports ``keepercommander`` lazily
        so the SDK can be imported and used against ``MockProvider``
        without Commander installed.

        When ``config_path`` is supplied (``KEEPER_CONFIG`` env), the
        on-disk Commander config is loaded via ``load_config_properties``
        so persistent-login state (``device_token``, ``clone_code``) is
        reused. Without this load, every invocation triggers a fresh
        device registration that blocks on the tenant's device-approval
        queue.

        L063 single-retry mitigation is delegated to the shared module-level
        :func:`_keeper_login_with_totp_retry` envelope, which is also used by
        :meth:`KsmLoginHelper.keeper_login`. See that function's docstring
        for the contract: TOTP rotation race signals trigger one retry into
        the next rotation window; everything else propagates verbatim.
        """
        return _keeper_login_with_totp_retry(self._do_login, email, password, totp_secret, **kwargs)

    def _do_login(self, email: str, password: str, totp_secret: str, **kwargs: Any) -> Any:
        """Single, un-retried Commander login. Extracted so the retry wrapper
        in :meth:`keeper_login` can mock or invoke it twice without re-entering
        the retry envelope.
        """
        return _perform_commander_login(
            email,
            password,
            totp_secret,
            config_path=kwargs.get("config_path") or "",
            server=kwargs.get("server") or None,
        )

    @classmethod
    def _sleep_past_totp_edge(cls, totp_secret: str, pyotp_module: Any) -> None:
        _sleep_past_totp_edge(
            totp_secret,
            pyotp_module,
            safety_margin_seconds=cls.TOTP_SAFETY_MARGIN_SECONDS,
        )


class KsmLoginHelper:
    """Reads Commander credentials from a Keeper Secrets Manager record.

    Required env vars:

    | Env var | Meaning |
    |---------|---------|
    | ``KEEPER_MANIFEST_KSM_CREDS_RECORD_UID`` | UID of the KSM record holding login, password, and oneTimeCode fields. |

    Optional env vars:

    | Env var | Default | Meaning |
    |---------|---------|---------|
    | ``KEEPER_MANIFEST_KSM_CONFIG`` | KSM auto-discovery | KSM application device config path. |
    | ``KEEPER_MANIFEST_KSM_LOGIN_FIELD`` | ``login`` | Record field holding the Commander email. |
    | ``KEEPER_MANIFEST_KSM_PASSWORD_FIELD`` | ``password`` | Record field holding the Commander password. |
    | ``KEEPER_MANIFEST_KSM_TOTP_FIELD`` | ``oneTimeCode`` | Record field holding the TOTP URI or base32 secret. |
    | ``KEEPER_SERVER`` | ``keepersecurity.com`` | Commander server hostname. |
    | ``KEEPER_CONFIG`` | empty | Commander config JSON to warm before login. |

    Hardening notes:

    - The KSM SDK is imported lazily by ``KsmSecretStore``, so non-KSM
      code paths still import without ``keeper_secrets_manager_core``.
    - Values are returned only to the Commander login flow and never
      logged by the helper.
    - The login path sleeps past the edge of a TOTP window before
      sending the code, then uses the shared headless ``_AutoLoginUi``.
    """

    def __init__(
        self,
        *,
        record_uid: str | None = None,
        config_path: str | os.PathLike[str] | None = None,
    ) -> None:
        resolved_record_uid = (
            record_uid if record_uid is not None else os.environ.get(KSM_CREDS_RECORD_UID_ENV)
        )
        if not resolved_record_uid:
            raise CapabilityError(
                reason=f"KsmLoginHelper missing {KSM_CREDS_RECORD_UID_ENV}",
                next_action=(
                    "set KEEPER_MANIFEST_KSM_CREDS_RECORD_UID to the UID of the KSM record "
                    "holding login/password/oneTimeCode, or pass record_uid=... to "
                    "KsmLoginHelper"
                ),
            )
        self.record_uid = resolved_record_uid
        self.config_path = (
            config_path if config_path is not None else os.environ.get(KSM_CONFIG_ENV)
        )

    def load_keeper_creds(self) -> dict[str, str]:
        """Load Commander login credentials from the configured KSM record."""
        conflicting_env = [
            var
            for var in ("KEEPER_PASSWORD", "KEEPER_TOTP_SECRET")
            if os.environ.get(var, "").strip()
        ]
        if conflicting_env:
            raise CapabilityError(
                reason=(
                    f"KsmLoginHelper conflicts with explicit environment credential(s): "
                    f"{', '.join(conflicting_env)}"
                ),
                next_action=(
                    "unset KEEPER_PASSWORD / KEEPER_TOTP_SECRET when authenticating via "
                    "KsmLoginHelper, or unset KEEPER_MANIFEST_LOGIN_HELPER"
                ),
            )
        from keeper_manifest.auth._config_probe import (  # noqa: PLC0415
            normalize_commander_config_path,
        )

        keeper_config = normalize_commander_config_path(os.environ.get("KEEPER_CONFIG")) or ""
        commander_config = (
            normalize_commander_config_path(os.environ.get("KEEPER_COMMANDER_CONFIG")) or ""
        )
        if (
            keeper_config
            and commander_config
            and (
                Path(keeper_config).expanduser().resolve()
                != Path(commander_config).expanduser().resolve()
            )
        ):
            raise CapabilityError(
                reason="KEEPER_CONFIG conflicts with KEEPER_COMMANDER_CONFIG",
                next_action="set only one Commander config path or make both match",
            )
        creds = load_keeper_login_from_ksm(
            self.record_uid,
            config_path=self.config_path,
            login_field=os.environ.get(KSM_LOGIN_FIELD_ENV, _KSM_LOGIN_FIELD_DEFAULT),
            password_field=os.environ.get(KSM_PASSWORD_FIELD_ENV, _KSM_PASSWORD_FIELD_DEFAULT),
            totp_field=os.environ.get(KSM_TOTP_FIELD_ENV, _KSM_TOTP_FIELD_DEFAULT),
            config_path_for_login=commander_config or keeper_config,
            server=os.environ.get("KEEPER_SERVER") or None,
        )
        requested_email = os.environ.get("KEEPER_EMAIL", "").strip()
        if requested_email and requested_email.casefold() != creds.email.casefold():
            raise CapabilityError(
                reason=(
                    f"KEEPER_EMAIL requests {requested_email!r}, but KSM login record "
                    f"{self.record_uid!r} returned {creds.email!r}"
                ),
                next_action=(
                    "unset KEEPER_EMAIL when using KsmLoginHelper or select the matching "
                    "KSM login record"
                ),
            )
        return creds.as_helper_dict()

    def keeper_login(self, email: str, password: str, totp_secret: str, **kwargs: Any) -> Any:
        """Perform the shared Commander login flow with KSM-sourced values.

        L063 single-retry mitigation is delegated to the shared module-level
        :func:`_keeper_login_with_totp_retry` envelope, which is also used by
        :meth:`EnvLoginHelper.keeper_login`. See that function's docstring
        for the contract: TOTP rotation race signals trigger one retry into
        the next rotation window; everything else propagates verbatim.
        """
        return _keeper_login_with_totp_retry(self._do_login, email, password, totp_secret, **kwargs)

    def _do_login(self, email: str, password: str, totp_secret: str, **kwargs: Any) -> Any:
        """Single, un-retried Commander login. Extracted so the retry wrapper
        in :meth:`keeper_login` can mock or invoke it twice without re-entering
        the retry envelope.
        """
        return _perform_commander_login(
            email,
            password,
            totp_secret,
            config_path=kwargs.get("config_path") or "",
            server=kwargs.get("server") or None,
        )


def _saved_login_ended(needed: str) -> CapabilityError:
    return CapabilityError(
        reason=f"Commander asks for {needed}, so the saved login cannot be used on its own",
        next_action=(
            "sign in again with `keeper shell` and run `this-device persistent-login on`, "
            "or set KEEPER_PASSWORD and KEEPER_TOTP_SECRET"
        ),
    )


class _AutoLoginUi:
    """Answers Commander's full ``LoginUi`` protocol headlessly.

    Commander's ``api.login`` invokes step-based callbacks
    (``on_password``, ``on_two_factor``, ``on_device_approval``,
    ``on_sso_redirect``, ``on_sso_data_key``). Earlier versions of this
    helper only stubbed two of them and returned strings/bools, which
    matched no real protocol method and caused ``api.login`` to hang
    waiting for a step that never completed. The current implementation
    mirrors a battle-tested auto-login UI helper.

    The class is constructed dynamically so the SDK doesn't import
    ``keepercommander.auth.login_steps`` at module load time
    (Commander is an optional extra).
    """

    def __init__(
        self,
        *,
        password: str,
        totp_secret: str,
        login_ui_base: type,
        device_approval_channel: Any,
        two_factor_duration: Any,
    ) -> None:
        self._password = password
        self._totp_secret = totp_secret
        self._device_approval_channel = device_approval_channel
        self._two_factor_duration = two_factor_duration
        self._last_totp_step: int | None = None
        # Re-parent at construction so isinstance(self, LoginUi) holds
        # for Commander's runtime checks.
        bound = _auto_login_ui_class_cache.setdefault(
            login_ui_base,
            type("_AutoLoginUiBound", (_AutoLoginUi, login_ui_base), {}),
        )
        self.__class__ = bound

    def _fresh_totp(self) -> str:
        if not self._totp_secret:
            raise _saved_login_ended("a two-factor code")
        import pyotp

        now = time.time()
        step = int(now) // 30
        if self._last_totp_step is not None and step == self._last_totp_step:
            time.sleep(30 - (int(now) % 30) + 1)
            now = time.time()
            step = int(now) // 30
            if step == self._last_totp_step:
                step = self._last_totp_step + 1
        else:
            remaining = 30 - int(now) % 30
            if remaining < 8:
                time.sleep(remaining + 1)
                now = time.time()
                step = int(now) // 30
        self._last_totp_step = step
        return pyotp.TOTP(self._totp_secret).now()

    def on_password(self, step: Any) -> None:
        # An empty password would count as a failed sign-in attempt on the account.
        if not self._password:
            raise _saved_login_ended("the master password")
        step.verify_password(self._password)

    def on_two_factor(self, step: Any) -> None:
        channels = step.get_channels()
        if not channels:
            return
        selected = next(
            (
                ch
                for ch in channels
                if any(
                    tok
                    in " ".join(
                        str(getattr(ch, attr, "") or "").casefold()
                        for attr in ("channel_type", "type", "name", "channel_uid")
                    )
                    for tok in ("totp", "authenticator")
                )
            ),
            channels[0],
        )
        step.duration = self._two_factor_duration
        step.send_code(selected.channel_uid, self._fresh_totp())

    def on_device_approval(self, step: Any) -> None:
        step.send_code(self._device_approval_channel, self._fresh_totp())

    def on_sso_redirect(self, step: Any) -> None:
        step.login_with_password()

    def on_sso_data_key(self, step: Any) -> None:
        step.cancel()


def load_helper_from_path(path: str | Path) -> LoginHelper:
    """Import a user-supplied Python file and return its helper.

    The file must expose ``load_keeper_creds`` and ``keeper_login``
    either as module-level functions or on an instance named ``helper``.
    """
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise CapabilityError(
            reason="login helper path must be absolute",
            next_action="set KEEPER_MANIFEST_LOGIN_HELPER to a trusted absolute file path",
        )
    if not hasattr(os, "getuid") or not hasattr(os, "O_NOFOLLOW"):
        raise CapabilityError(
            reason="login helper file trust checks are unsupported on this platform",
            next_action="use the built-in login helper instead",
        )
    if not candidate.is_file():
        raise CapabilityError(
            reason=f"login helper path not found: {candidate}",
            next_action="correct KEEPER_MANIFEST_LOGIN_HELPER or drop it to use EnvLoginHelper",
        )
    allowed_owners = {0, os.getuid()}
    if candidate.is_symlink() and candidate.lstat().st_uid not in allowed_owners:
        raise CapabilityError(reason="login helper symlink has an untrusted owner")
    resolved = candidate.resolve(strict=True)
    current_dir = Path.cwd().resolve()
    worktree_root = next(
        (parent for parent in (current_dir, *current_dir.parents) if (parent / ".git").exists()),
        None,
    )
    if worktree_root is not None and resolved.is_relative_to(worktree_root):
        raise CapabilityError(
            reason="login helper must be outside the current Git worktree",
            next_action="move the trusted helper outside the checkout and use its absolute path",
        )
    if worktree_root is None and resolved.is_relative_to(current_dir):
        raise CapabilityError(
            reason="login helper must be outside the current working directory",
            next_action="move the trusted helper outside the working directory and use its absolute path",
        )
    try:
        from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

        parent_info = os.stat(resolved.parent)
        if (parent_info.st_mode & 0o022) and not (parent_info.st_mode & stat.S_ISVTX):
            raise CapabilityError(
                reason=f"login helper parent directory {resolved.parent} is group/world-writable without sticky bit",
                next_action="move the helper to a private directory or chmod go-w on its parent directory",
            )
        with km_fs.WorkspaceRoot(resolved.parent, label="login helper") as helper_root:
            source_bytes, info = km_fs.read_bytes_with_stat(
                helper_root,
                resolved.name,
                max_bytes=1_048_576,
                nonblock=True,
                label="login helper",
                limit_name="LOGIN_HELPER_MAX_BYTES",
            )
        if info.st_uid not in allowed_owners:
            raise CapabilityError(reason="login helper is not owned by the current user or root")
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise CapabilityError(
                reason=f"login helper {candidate} is group/world-writable or not a regular file; refusing to execute",
                next_action="chmod go-w the helper file",
            )
    except km_fs.ResourceLimitError as exc:
        raise CapabilityError(reason="login helper exceeds the 1 MiB limit") from exc
    except (OSError, ValueError) as exc:
        raise CapabilityError(reason="login helper could not be read safely") from exc

    class CheckedHelperLoader(importlib.machinery.SourceFileLoader):
        def get_code(self, fullname: str) -> Any:
            # Never reopen the path or a bytecode cache after descriptor checks.
            return self.source_to_code(source_bytes, str(resolved))

    loader = CheckedHelperLoader("_keeper_manifest_user_helper", str(resolved))
    spec = importlib.util.spec_from_file_location(
        "_keeper_manifest_user_helper", resolved, loader=loader
    )
    if spec is None or spec.loader is None:
        raise CapabilityError(
            reason=f"cannot load login helper from {candidate}",
            next_action="ensure the file is a valid importable Python module",
        )
    module = importlib.util.module_from_spec(spec)
    # Standard import machinery executes only the descriptor-validated source.
    loader.exec_module(module)

    helper = getattr(module, "helper", module)
    if not (hasattr(helper, "load_keeper_creds") and hasattr(helper, "keeper_login")):
        raise CapabilityError(
            reason=(
                f"login helper at {candidate} does not expose load_keeper_creds + keeper_login"
            ),
            next_action="see docs/start/LOGIN.md for the minimal contract (~30 lines)",
        )
    return helper
