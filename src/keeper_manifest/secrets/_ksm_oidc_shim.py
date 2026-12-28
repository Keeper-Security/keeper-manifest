"""Temporary OIDC federated-client shim for ``keeper_secrets_manager_core``.

Mirrors the contract of upstream ``Keeper-Security/secrets-manager`` federated
Python client support (``"authType": "oauth"`` with ``Authorization:
EncryptedBearer <aes-gcm(jwt)>``). Automatically delegates to the native SDK
when ``SecretsManager.__init__`` accepts ``oidc_token``.

Remove this module once ``keeper-secrets-manager-core`` with native OIDC
support is released and pinned in ``pyproject.toml``.
"""

from __future__ import annotations

import base64
import errno
import inspect
import json
import logging
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.resource_limits import ResourceLimitError, read_text_limited

LOGGER = logging.getLogger(__name__)

_KSM_CONFIG_MAX_BYTES = 1 * 1024 * 1024

AUTH_TYPE_OAUTH = "oauth"
OIDC_TOKEN_FILE_ENV = "KSM_OIDC_TOKEN_FILE"  # nosec B105
OIDC_TOKEN_ENV = "KSM_OIDC_TOKEN"  # nosec B105
FEDERATED_TOKEN_FILE_ENV = "KSM_FEDERATED_TOKEN_FILE"  # nosec B105
FEDERATED_TOKEN_ENV = "KSM_FEDERATED_TOKEN"  # nosec B105

OIDC_TOKEN_MAX_LENGTH = 16384
OIDC_TOKEN_RULE = f"three base64url parts, at most {OIDC_TOKEN_MAX_LENGTH} characters"
_OIDC_TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_DEFAULT_POST_TIMEOUT_SECONDS = 30


def _env_first(*names: str) -> tuple[str | None, str | None]:
    """Return the first set non-empty environment variable as ``(name, value)``."""
    for name in names:
        value = os.environ.get(name)
        if value:
            return name, value
    return None, None


def ksm_sdk_supports_native_oidc(ksm_core: Any) -> bool:
    """Return True when the installed KSM SDK accepts ``oidc_token`` natively."""
    try:
        secrets_mgr = ksm_core.SecretsManager
        sig = inspect.signature(secrets_mgr.__init__)
    except (AttributeError, TypeError, ValueError):
        return False
    return "oidc_token" in sig.parameters


def is_federated_ksm_config(config_path: Path) -> bool:
    """Return True when ``config_path`` holds a federated (``authType: oauth``) config."""
    try:
        raw = read_text_limited(
            config_path,
            max_bytes=_KSM_CONFIG_MAX_BYTES,
            label="KSM config",
            limit_name="KSM_CONFIG_MAX_BYTES",
        ).strip()
    except (OSError, ResourceLimitError, UnicodeDecodeError):
        return False
    if not raw:
        return False
    try:
        text = raw if raw.startswith("{") else base64.b64decode(raw).decode("utf-8")
        parsed = json.loads(text)
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(parsed, dict) and parsed.get("authType") == AUTH_TYPE_OAUTH


def ksm_oidc_env_secrets() -> set[str]:
    """Return inline OIDC token env values so error redaction can scrub them."""
    return {
        value.strip()
        for name in (OIDC_TOKEN_ENV, FEDERATED_TOKEN_ENV)
        if (value := os.environ.get(name)) and value.strip()
    }


def _read_oidc_token_file(path: str, env_name: str) -> str:
    """Read a regular UTF-8 OIDC token file safely without leaking path or content."""
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    def _error(problem: str) -> CapabilityError:
        return CapabilityError(
            reason=f"The OIDC token file named by {env_name} {problem}",
            next_action=f"point {env_name} at a regular UTF-8 file containing a signed JWT",
        )

    try:
        raw = km_fs.read_projected_token_file(
            path,
            max_bytes=OIDC_TOKEN_MAX_LENGTH,
            label="oidc-token",
        )
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _error("is not UTF-8 text") from None
    except km_fs.ResourceLimitError:
        raise _error(f"is larger than {OIDC_TOKEN_MAX_LENGTH} bytes") from None
    except ValueError as exc:
        msg = str(exc).lower()
        if "regular file" in msg:
            raise _error("is not a regular file") from None
        raise _error("could not be read") from None
    except OSError as exc:
        code = errno.errorcode.get(exc.errno) if exc.errno else None
        suffix = f" ({code})" if code else ""
        raise _error(f"could not be read{suffix}") from None


def resolve_oidc_token(
    oidc_token: str | Callable[[], str] | None = None,
) -> str:
    """Resolve and validate the current OIDC JWT without ever quoting it in errors."""
    source = "oidc_token"
    file_env, token_file = _env_first(OIDC_TOKEN_FILE_ENV, FEDERATED_TOKEN_FILE_ENV)
    if callable(oidc_token):
        token: Any = oidc_token()
    elif oidc_token is not None:
        token = oidc_token
    elif token_file and file_env:
        source = file_env
        token = _read_oidc_token_file(token_file, file_env)
    else:
        env_name, env_val = _env_first(OIDC_TOKEN_ENV, FEDERATED_TOKEN_ENV)
        source = env_name or OIDC_TOKEN_ENV
        token = env_val
    if token is not None and not isinstance(token, str):
        raise CapabilityError(
            reason=f"The federated token from {source} is not a string",
            next_action=f"provide a compact signed JWT string via {source}",
        )
    cleaned = (token or "").strip()
    if not cleaned:
        raise CapabilityError(
            reason=f"The federated token from {source} is empty",
            next_action=(
                f"pass oidc_token, or set {OIDC_TOKEN_FILE_ENV} or {OIDC_TOKEN_ENV} "
                "with a compact signed JWT"
            ),
        )
    if len(cleaned) > OIDC_TOKEN_MAX_LENGTH or _OIDC_TOKEN_SHAPE.match(cleaned) is None:
        raise CapabilityError(
            reason=f"The federated token from {source} is not a signed JWT ({OIDC_TOKEN_RULE})",
            next_action=f"provide a valid compact signed JWT via {source}",
        )
    return cleaned


def _build_federated_subclass(base_cls: type[Any]) -> type[Any]:
    """Build a temporary ``SecretsManager`` subclass implementing EncryptedBearer auth."""
    from keeper_secrets_manager_core import utils
    from keeper_secrets_manager_core.configkeys import ConfigKeys
    from keeper_secrets_manager_core.crypto import CryptoUtils
    from keeper_secrets_manager_core.dto.payload import (
        CompleteTransactionPayload,
        CreateFolderPayload,
        CreatePayload,
        DeleteFolderPayload,
        DeletePayload,
        EncryptedPayload,
        FileUploadPayload,
        GetPayload,
        KSMHttpResponse,
        UpdateFolderPayload,
        UpdatePayload,
    )
    from keeper_secrets_manager_core.utils import bytes_to_base64, dict_to_json

    payload_types = (
        GetPayload,
        CreatePayload,
        UpdatePayload,
        CompleteTransactionPayload,
        FileUploadPayload,
        DeletePayload,
        CreateFolderPayload,
        UpdateFolderPayload,
        DeleteFolderPayload,
    )

    class _OidcFederatedSecretsManager(base_cls):  # type: ignore[valid-type,misc]
        def __init__(
            self,
            *args: Any,
            km_oidc_token: str | Callable[[], str] | None = None,
            **kwargs: Any,
        ) -> None:
            self._km_oidc_token = km_oidc_token
            super().__init__(*args, **kwargs)

        def is_federated(self) -> bool:
            return True

        def get_federated_token(self) -> str:
            return resolve_oidc_token(self._km_oidc_token)

        def _init(self) -> None:
            if self.token:
                raise CapabilityError(
                    reason="A federated (OAuth) config can't be used with a One Time Token",
                    next_action="remove the one-time token when using a federated KSM config",
                )
            for key in (ConfigKeys.KEY_CLIENT_ID, ConfigKeys.KEY_APP_KEY):
                if not self.config.get(key):
                    raise CapabilityError(
                        reason=f'Federated (OAuth) config is missing "{key.value}"',
                        next_action="regenerate the federated KSM client configuration",
                    )
            has_token_source = (
                self._km_oidc_token is not None
                or _env_first(OIDC_TOKEN_FILE_ENV, FEDERATED_TOKEN_FILE_ENV)[0] is not None
                or _env_first(OIDC_TOKEN_ENV, FEDERATED_TOKEN_ENV)[0] is not None
            )
            if not has_token_source:
                raise CapabilityError(
                    reason=(
                        "Federated (OAuth) config needs a federated token: "
                        f"pass oidc_token, or set {OIDC_TOKEN_FILE_ENV} or {OIDC_TOKEN_ENV}"
                    ),
                    next_action=(
                        f"set {OIDC_TOKEN_FILE_ENV} (preferred) or {OIDC_TOKEN_ENV}, "
                        "or pass oidc_token"
                    ),
                )
            if not self.config.get(ConfigKeys.KEY_OWNER_PUBLIC_KEY):
                LOGGER.warning(
                    "Federated config has no appOwnerPublicKey: records can be read, "
                    "but classic shared-folder creates and file uploads will fail"
                )

        def encrypt_and_sign_payload(
            self,
            storage: Any,
            transmission_key: Any,
            payload: Any,
            federated_token: str | None = None,
        ) -> Any:
            del storage
            if not isinstance(payload, payload_types):
                raise ValueError(f'Unknown payload type "{payload.__class__.__name__}"')
            payload_json = dict_to_json(payload.__dict__)
            payload_bytes = utils.string_to_bytes(payload_json)
            encrypted_payload = CryptoUtils.encrypt_aes(payload_bytes, transmission_key.key)
            token = federated_token if federated_token is not None else self.get_federated_token()
            encrypted_token = CryptoUtils.encrypt_aes(
                utils.string_to_bytes(token), transmission_key.key
            )
            envelope = EncryptedPayload(encrypted_payload, None)
            envelope.authorization = f"EncryptedBearer {bytes_to_base64(encrypted_token)}"
            return envelope

        @staticmethod
        def post_function(
            url: str,
            transmission_key: Any,
            encrypted_payload_and_signature: Any,
            verify_ssl_certs: bool = True,
            proxy_url: str | None = None,
        ) -> Any:
            authorization = (
                getattr(encrypted_payload_and_signature, "authorization", None)
                or f"Signature {bytes_to_base64(encrypted_payload_and_signature.signature)}"
            )
            headers = {
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(encrypted_payload_and_signature.encrypted_payload)),
                "PublicKeyId": str(transmission_key.publicKeyId),
                "TransmissionKey": bytes_to_base64(transmission_key.encryptedKey),
                "Authorization": authorization,
            }
            from keeper_manifest.core.boundaries.net import require_safe_url  # noqa: PLC0415

            safe_url = require_safe_url(
                url,
                context="KSM OIDC endpoint",
                allow_http=False,
                allow_localhost=True,
                allow_private_targets=True,
            )
            if not verify_ssl_certs:
                raise ValueError("KSM OIDC endpoint requires TLS certificate verification")
            if proxy_url:
                raise ValueError(
                    "KSM OIDC endpoint does not allow explicit proxy URLs under SSRF pinning"
                )
            req = urllib_request.Request(
                safe_url,
                data=encrypted_payload_and_signature.encrypted_payload,
                headers=headers,
                method="POST",
            )
            try:
                resp = km_untrusted.safe_urlopen(
                    req,
                    timeout=_DEFAULT_POST_TIMEOUT_SECONDS,
                    allow_http=False,
                    allow_localhost=True,
                    allow_private_targets=True,
                )
                status = getattr(resp, "status", None)
                if status is None:
                    status = resp.getcode()
                body = resp.read()
                if hasattr(resp, "close"):
                    resp.close()
                return KSMHttpResponse(int(status), body, resp)
            except urllib_error.HTTPError as exc:
                return KSMHttpResponse(int(exc.code), exc.read(), exc)

    return _OidcFederatedSecretsManager


def build_ksm_client(
    ksm_core: Any,
    storage_cls: Any,
    config_path: Path,
    *,
    oidc_token: str | Callable[[], str] | None = None,
) -> Any:
    """Construct a KSM ``SecretsManager``, enabling the OIDC shim only when needed."""
    storage = storage_cls(str(config_path))
    if not is_federated_ksm_config(config_path):
        return ksm_core.SecretsManager(config=storage)
    if ksm_sdk_supports_native_oidc(ksm_core):
        return ksm_core.SecretsManager(config=storage, oidc_token=oidc_token)
    shim_cls = _build_federated_subclass(ksm_core.SecretsManager)
    return shim_cls(config=storage, km_oidc_token=oidc_token)
