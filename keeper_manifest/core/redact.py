"""Secret redaction for plan/diff rendering and logs."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from typing import Any, TypeAlias

# Field substrings that must never be rendered.
# Rule: any dict key whose .lower() contains one of these substrings is secret.
# Keep sorted for readability.
_SECRET_TOKENS = (
    # Auth & passwords
    "password",
    "passphrase",
    "pass_phrase",
    # Secrets & tokens
    "secret",
    "token",
    "api key",
    "api_key",
    "api_token",
    "access_key",
    "access_token",
    "auth_key",
    "auth_token",
    "bearer",
    "client_key",
    "client_id",
    "clone_code",
    "signing_key",
    "encryption_key",
    "credential",
    "client_secret",
    "device_token",
    "refresh_token",
    "session_token",
    "aws_secret",
    "service_account_key",
    "admin_private_key",
    # Private keys & certs
    "private_key",
    "private_pem_key",
    "pem_key",
    "ssh_key",
    # OTP / 2FA
    "otp",
    "onetimecode",
    "one_time_code",
    "onetime",
    "totp_seed",
    "totp_secret",
    "mfa_code",
    "mfa_seed",
    "backup_code",
    "recovery_code",
    "recovery_phrase",
    "recovery_key",
    # Financial / PII
    "account_number",
    "routing_number",
    "card_number",
    "cvv",
    "cvc",
    # Licensing
    "license_key",
    "activation_code",
    "product_key",
    "serial_number",
)

_SECRET_FIELD_TYPES = {
    # Credentials
    "password",
    "pincode",
    "secret",
    # Security questions
    "securityquestion",
    "secretquestion",
    # Keys & certs
    "keypair",
    "sshkey",
    "sshkeys",
    # Financial
    "bankaccount",
    "paymentcard",
    "creditcard",
    # Identity / PII
    "ssncard",
    "address",
    "healthinsurance",
    "identity",
    # Licensing
    "softwarelicense",
    # Free-form (may contain anything the user typed)
    "encryptednotes",
    "note",
    "multiline",
    # File references
    "fileref",
    "file",
}

# Explicit allow-list for keys that *match the substring sweep* but carry
# non-secret material (intent flags, user-visible labels, opaque references
# to a secret rather than the secret itself). Without this, e.g. `enrol_totp`
# matches via "otp" and `secret_ref` matches via "secret", and both get
# clobbered. Membership is checked with `key.lower() in _NON_SECRET_KEYS`.
_NON_SECRET_KEYS = frozenset(
    {
        "enrol_totp",
        "enable_totp",
        "totp_issuer",
        "totp_label",
        "password_policy_id",
        "secret_path",
        "secret_ref",
        "credential_ref",
        "client_name",
        "content_type",
        "resource_type",
        "token_id",
        "ttl_seconds",
        # Tier-2 credential refs — these hold reference notations (e.g. "AbCdEf:password"),
        # not the actual credential values, so they must never be masked.
        "password_ksm_ref",
        "password_env_ref",
        "otp_ksm_ref",
        "otp_env_ref",
        "value_ksm_ref",
        "value_env_ref",
    }
)

REDACTED = "***redacted***"
_INLINE_REDACTED = "***"
MIN_SECRET_LENGTH = 16

_Replacement: TypeAlias = str | Callable[[re.Match[str]], str]


def _mask_token(token: str) -> str:
    if token.startswith("eyJ") and "." in token:
        return f"{token.split('.', 1)[0]}{_INLINE_REDACTED}"
    return f"{token[:4]}{_INLINE_REDACTED}"


def _mask_base32(secret: str) -> str:
    if len(secret) <= 4:
        return _INLINE_REDACTED
    return f"{secret[:2]}{_INLINE_REDACTED}{secret[-2:]}"


def _redact_auth(match: re.Match[str]) -> str:
    return f"{match.group(1)}{_mask_token(match.group(2))}"


def _redact_jwt(match: re.Match[str]) -> str:
    return f"{match.group(1)[:6]}{_INLINE_REDACTED}"


def _redact_ksm_url(match: re.Match[str]) -> str:
    suffix = match.group("suffix")
    if not suffix:
        return match.group(0)
    return f"{match.group('host')}/{_INLINE_REDACTED}"


def _redact_otpauth_secret(match: re.Match[str]) -> str:
    return f"{match.group(1)}{_mask_base32(match.group(2))}"


def _redact_env_assignment(match: re.Match[str]) -> str:
    return f"{match.group(1)}{_INLINE_REDACTED}"


def _redact_secret_assignment(match: re.Match[str]) -> str:
    if len(match.group(2)) < MIN_SECRET_LENGTH:
        return match.group(0)
    return f"{match.group(1)}{_INLINE_REDACTED}{match.group(3)}"


def _redact_base32(match: re.Match[str]) -> str:
    return _mask_base32(match.group(0))


_PATTERNS: tuple[tuple[re.Pattern[str], _Replacement], ...] = (
    (
        re.compile(r"(?i)\b(otpauth://[^\s;]*?[?&]secret=)([A-Z2-7]+)(?=(&|[\s;]|$))"),
        _redact_otpauth_secret,
    ),
    (
        re.compile(r"(?i)\b(?P<host>ksm://[^/\s?#;]+)(?P<suffix>(?:/[^\s?;]*)?(?:\?[^\s;]*)?)"),
        _redact_ksm_url,
    ),
    (
        re.compile(r"(?i)\b(?P<host>keeper://[^/\s?#;]+)(?P<suffix>(?:/[^\s?;]*)?(?:\?[^\s;]*)?)"),
        _redact_ksm_url,
    ),
    (
        re.compile(r"\b(KEEPER_(?:PASSWORD|TOTP_SECRET|EMAIL)=)([^\s;]+)"),
        _redact_env_assignment,
    ),
    (
        re.compile(
            r"(?i)\b((?:access[_-]?token|api[_-]?key|api[_-]?token|auth[_-]?token|bearer|"
            r"client[_-]?id|client[_-]?key|clone[_-]?code|device[_-]?token|password|"
            r"private[_-]?key|refresh[_-]?token|secret[_-]key|session[_-]?token)"
            r"[\"']?\s*[:=]\s*[\"']?)([^,\"'\s)}\];&]+)([\"']?)"
        ),
        lambda m: f"{m.group(1)}{_INLINE_REDACTED}{m.group(3)}",
    ),
    (
        re.compile(
            r"(?i)\b((?:access[_-]?token|api[_-]?key|api[_-]?token|auth[_-]?token|bearer|"
            r"client[_-]?id|client[_-]?key|clone[_-]?code|device[_-]?token|password|"
            r"private[_-]?key|refresh[_-]?token|secret(?:[_-]?key)?|session[_-]?token|token)"
            r"[\"']?\s*[:=]\s*[\"']?)([^,\"'\s)}\];&]+)([\"']?)"
        ),
        _redact_secret_assignment,
    ),
    (
        re.compile(r"(?i)\b((?:Authorization:\s*)?(?:Bearer|Token)\s+)([A-Za-z0-9._~+/=-]{3,})"),
        _redact_auth,
    ),
    (
        re.compile(r"\b(eyJ[A-Za-z0-9_-]*)(?:\.[A-Za-z0-9_-]+){2}\b"),
        _redact_jwt,
    ),
    (
        re.compile(r"\b(?:US|EU|AU|JP|CA|GOV):[A-Za-z0-9_-]{20,}\b"),
        REDACTED,
    ),
    (
        re.compile(r"\b[A-Z2-7]{16,}\b"),
        _redact_base32,
    ),
)


def _is_secret(key: str) -> bool:
    lower = key.lower()
    if lower in _NON_SECRET_KEYS:
        return False
    return any(token in lower for token in _SECRET_TOKENS)


def _field_type_key(value: Any) -> str:
    return str(value or "").replace("_", "").casefold()


def _is_secret_typed_field(value: dict[Any, Any]) -> bool:
    field_type = _field_type_key(value.get("type"))
    if field_type in _SECRET_FIELD_TYPES:
        return True
    for label_key in ("label", "name", "key"):
        label = value.get(label_key)
        if isinstance(label, str) and _is_secret(label):
            return True
    return False


def _redact_field_value(value: Any) -> Any:
    if value in (None, ""):
        return value
    if isinstance(value, list):
        return [REDACTED if item not in (None, "") else item for item in value]
    return REDACTED


def _redact_string(value: str) -> str:
    for pattern, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def _redact_secret_value(value: Any) -> Any:
    if value in (None, "", "<redacted>", REDACTED):
        return value
    # Bool/int/float values under a secret-keyed field are intent flags or
    # counters, not secret material — redacting them obscures legitimate
    # operator-facing information without protecting anything. `bool` is a
    # subclass of `int` in Python; the explicit `isinstance(..., bool)` is
    # kept for reader-clarity even though the `(int, float)` branch would
    # also catch it.
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    return REDACTED


def redact(value: Any) -> Any:
    """Deep-copy with any secret-flavored field replaced by the sentinel."""
    if isinstance(value, dict):
        if _is_secret_typed_field(value) and "value" in value:
            return {
                k: (_redact_field_value(v) if k == "value" else redact(v)) for k, v in value.items()
            }
        return {
            k: (_redact_secret_value(v) if _is_secret(k) else redact(v)) for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact(item) for item in value)
    if isinstance(value, str):
        return _redact_string(value)
    return value


def redact_lines(lines: Iterable[str]) -> Iterator[str]:
    """Yield redacted text lines without materializing the full input."""
    for line in lines:
        yield _redact_string(line)
