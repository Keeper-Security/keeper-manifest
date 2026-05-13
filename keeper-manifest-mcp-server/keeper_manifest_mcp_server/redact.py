"""Redact secrets before data leaves the MCP tool boundary.

Design principles:
- Every field in a Keeper record is potentially sensitive — the user chose to
  store it in a secrets manager, so treat it accordingly.
- Pattern-based redaction (not all-or-nothing): mask the sensitive portion of a
  string in place so diagnostics remain useful while the secret value is hidden.
- Defence-in-depth: key-name matching AND value-pattern matching run independently.
  Both must fail before a value passes through unmasked.
"""

from __future__ import annotations

import re
from typing import Any

REDACTION = "[REDACTED]"

# ── Key-name based detection ────────────────────────────────────────────────
# Matches any dict key whose name suggests the value is a secret.
# Intentionally broad: when in doubt, redact.
SENSITIVE_KEY_RE = re.compile(
    r"("
    # Auth & credentials
    r"password|passwd|passphrase|pass_phrase"
    r"|secret(?:_key|_value|_token)?"
    r"|token|api[_-]?key|access[_-]?key|auth[_-]?key"
    r"|credential[_-]?value|client[_-]?secret"
    r"|refresh[_-]?token|access[_-]?token|bearer"
    # Keys & certs
    r"|private[_-]?key|private[_-]?pem[_-]?key|pem[_-]?key|ssh[_-]?key"
    r"|keypair|key[_-]?pair|signing[_-]?key|encryption[_-]?key"
    # OTP / 2FA
    r"|totp|otp|one[_-]?time[_-]?code|onetimecode|mfa[_-]?code|mfa[_-]?seed"
    r"|authenticator[_-]?seed|backup[_-]?code|recovery[_-]?code|recovery[_-]?phrase"
    r"|recovery[_-]?key"
    # Financial / PII
    r"|bank[_-]?account|account[_-]?number|routing[_-]?number"
    r"|card[_-]?number|cvv|cvc|expiry|expiration|pin[_-]?code|pin\b"
    r"|ssn|social[_-]?security|tax[_-]?id|national[_-]?id"
    # Licensing
    r"|license[_-]?key|activation[_-]?code|product[_-]?key|serial[_-]?number"
    # KSM / Keeper internals
    r"|ksm[_-]?record[_-]?uid|raw[_-]?report|totp[_-]?seed|totp[_-]?secret"
    r")",
    re.IGNORECASE,
)

# Keys that match the above regex but are NOT secrets — intent flags, refs, labels.
_NON_SECRET_KEYS = frozenset({
    "enrol_totp",
    "enable_totp",
    "totp_issuer",
    "totp_label",
    "password_policy_id",
    "password_policy",
    "secret_path",
    "secret_ref",
    "credential_ref",
    "account_type",
    "account_id",
    "account_name",
    "pin_required",
    "recovery_email",
    # Tier-2 credential refs — hold reference notations, never actual values.
    "password_ksm_ref",
    "password_env_ref",
    "otp_ksm_ref",
    "otp_env_ref",
    "value_ksm_ref",
    "value_env_ref",
})

# ── Value-pattern based detection ────────────────────────────────────────────
# Named groups so each pattern can produce a targeted replacement that keeps
# surrounding text readable for diagnostics.
_VALUE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM / OpenSSH private keys (entire line → REDACTED)
    (re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE|ENCRYPTED) KEY-----.*", re.IGNORECASE | re.DOTALL), REDACTION),
    # Keeper URLs with embedded secrets
    (re.compile(r"(keeper://[^\s/?#;]+)(?:[/?#][^\s;]*)?", re.IGNORECASE), r"\1/[REDACTED]"),
    # AWS access keys
    (re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,})\b"), REDACTION),
    # JWT tokens — keep header prefix only
    (re.compile(r"\b(eyJ[A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), r"\1.[REDACTED]"),
    # Generic high-entropy assignment (api_key=value, password: value, secret=value)
    # Minimum 4 chars; negative lookahead excludes obvious non-secret config values.
    (
        re.compile(
            r"(?i)\b((?:password|secret|token|api[_-]?key|private[_-]?key|passphrase)"
            r"[\"']?\s*[:=]\s*[\"']?)"
            r"(?!(?:true|false|null|none|off|on|yes|no|enabled|disabled|0|1)\b)"
            r"([^\s,\"')}\];]{4,})([\"']?)"
        ),
        r"\1[REDACTED]\3",
    ),
    # Bearer / Authorization header values
    (re.compile(r"(?i)((?:Authorization:\s*)?(?:Bearer|Token)\s+)([A-Za-z0-9._~+/=-]{8,})"), r"\1[REDACTED]"),
    # otpauth secret params
    (re.compile(r"(?i)(otpauth://[^\s]*?[?&]secret=)([A-Z2-7]{8,})"), r"\1[REDACTED]"),
    # Base32 blobs often used as TOTP seeds
    (re.compile(r"\b[A-Z2-7]{20,}\b"), REDACTION),
]


def _is_sensitive_key(key: str) -> bool:
    """Return True if this key name suggests the value is a secret."""
    key_lower = key.lower()
    if key_lower in _NON_SECRET_KEYS:
        return False
    return bool(SENSITIVE_KEY_RE.search(key_lower))


def _is_keeper_record_field(obj: dict[str, Any]) -> bool:
    """Return True if this dict is a Keeper vault record field (has 'type' + 'value')."""
    return "type" in obj and "value" in obj


# Keeper vault record field types whose `value` must always be redacted.
# Includes ALL Keeper built-in types that can carry credential or PII content.
_SENSITIVE_FIELD_TYPES = frozenset({
    # Credentials
    "password", "secret", "pincode", "pin",
    # Security / 2FA
    "securityquestion", "secretquestion", "totp",
    # Keys
    "keypair", "sshkey", "sshkeys",
    # Financial
    "bankaccount", "paymentcard", "creditcard",
    # Identity / PII
    "ssncard", "address", "healthinsurance", "identity",
    # Licensing
    "softwarelicense",
    # Free-form (could contain anything)
    "encryptednotes", "note", "multiline",
    # File refs (may embed or reference sensitive content)
    "fileref", "file",
    # Catch-all custom types by substring
})

_SAFE_FIELD_TYPES = frozenset({
    "login", "url", "name", "text", "email", "phone",
    "host", "port", "date", "label",
})


def _should_redact_field_type(field_type: str) -> bool:
    """Return True if a Keeper record field of this type should have its value redacted."""
    ft = field_type.lower().replace("_", "").replace("-", "")
    if ft in _SAFE_FIELD_TYPES:
        return False
    return ft in _SENSITIVE_FIELD_TYPES or any(
        token in ft for token in ("password", "secret", "key", "token", "pin", "ssn", "card", "bank", "license")
    )


def redact(value: Any, *, _path: str = "") -> Any:
    """Return a deep copy of *value* with every secret-like field replaced by REDACTION.

    Rules (applied in order):
    1. If the value is a dict that looks like a Keeper record field
       (has both ``type`` and ``value`` keys) and the field type is sensitive,
       redact the ``value`` key.
    2. If the dict key name matches ``SENSITIVE_KEY_RE``, redact the value.
    3. Recurse into dicts and lists.
    4. Run ``redact_text()`` over every string value regardless of key name.
    """
    if isinstance(value, dict):
        if _is_keeper_record_field(value) and _should_redact_field_type(str(value.get("type") or "")):
            return {k: (REDACTION if k == "value" else redact(v, _path=f"{_path}.{k}")) for k, v in value.items()}
        result: dict[Any, Any] = {}
        for k, v in value.items():
            if _is_sensitive_key(str(k)):
                result[k] = REDACTION
            else:
                result[k] = redact(v, _path=f"{_path}.{k}")
        return result

    if isinstance(value, list):
        return [redact(item, _path=f"{_path}[{i}]") for i, item in enumerate(value)]

    if isinstance(value, tuple):
        return tuple(redact(item, _path=f"{_path}[{i}]") for i, item in enumerate(value))

    if isinstance(value, str):
        return redact_text(value)

    return value


def redact_text(text: str) -> str:
    """Redact secret-looking patterns in a string, preserving surrounding context.

    Uses targeted pattern replacement rather than blanket all-or-nothing redaction,
    so error messages and diagnostic output remain readable.
    """
    for pattern, replacement in _VALUE_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redacted_json(value: Any) -> str:
    """Dump a redacted JSON document."""
    import json
    return json.dumps(redact(value), indent=2, sort_keys=True)


def redacted_yaml(value: Any) -> str:
    """Dump a redacted YAML document."""
    import yaml
    return yaml.safe_dump(redact(value), sort_keys=False)
