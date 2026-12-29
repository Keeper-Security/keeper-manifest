"""Secret redaction for plan/diff rendering and logs."""

from __future__ import annotations

import base64
import json
import re
import shlex
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Any, Generic, NoReturn, TypeAlias, TypeVar

from keeper_manifest.core.field_names import fold_reserved_marker_key

T = TypeVar("T")


class Redacted(Generic[T]):
    """A secure wrapper type that prevents accidental exposure of sensitive values."""

    __slots__ = ("_value",)

    def __init__(self, value: T) -> None:
        self._value = value

    def __str__(self) -> str:
        return "***redacted***"

    def __repr__(self) -> str:
        return "Redacted(***redacted***)"

    def __format__(self, format_spec: str) -> str:
        return "***redacted***"

    def __reduce__(self) -> NoReturn:
        raise TypeError("Redacted cannot be pickled")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("Redacted cannot be pickled")

    def reveal(self) -> T:
        """Explicitly access the underlying raw value."""
        return self._value


# Field substrings that must never be rendered (dict *keys*, substring match).
# Distinct from ``_SECRET_FIELD_TYPES`` (exact Keeper vault ``type`` strings) and
# ``sealed._SENSITIVE_VAULT_FIELD_TYPES`` (parity doc set - see sealed.py).
# Rule: any dict key whose .lower() contains one of these substrings is secret.
# Keep sorted for readability.
_SECRET_TOKENS = (
    # Auth & passwords
    "authorization",
    "cookie",
    "password",
    "passphrase",
    "pass_phrase",
    "pincode",
    "pin_code",
    "set-cookie",
    "set_cookie",
    # Secrets & tokens
    "secret",
    "securityquestion",
    "security_question",
    "token",
    "api key",
    "api_key",
    "app_key",
    "application_key",
    "api_token",
    "access_key",
    "access_token",
    "auth_key",
    "auth_token",
    "bearer",
    "client_key",
    "client_id",
    "clone_code",
    "webhook",
    "webhook_url",
    "signing_key",
    "encryption_key",
    "credential",
    "client_secret",
    "device_token",
    "refresh_token",
    "session_token",
    "ksm_token",
    "aws_secret",
    "config_base64",
    "config_json",
    "service_account_key",
    "admin_private_key",
    "traffic_encryption_seed",
    "trafficencryptionseed",
    "ksm_config",
    "ksm_config_base64",
    # Private keys & certs
    "keyvaluepairs",
    "private_key",
    "private_pem_key",
    "pem_key",
    "property_groups",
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
    "bank_account",
    "routing_number",
    "card_number",
    "cvv",
    "cvc",
    "ssn",
    "social_security",
    "tax_id",
    "national_id",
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
    "keyvaluepairs",
    "apikey",
    "appkey",
    "applicationkey",
    "privatekey",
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
        "max_otp_retries",
        "otp_skew_seconds",
        "totp_skew_seconds",
        "password_policy_id",
        "password_policy",
        "password_complexity",
        "master_password_minimum_length",
        "minimum_master_password_length",
        "master_password_minimum_digits",
        "master_password_minimum_upper",
        "master_password_minimum_lower",
        "master_password_minimum_special",
        "master_password_maximum_days_before_change",
        "master_password_restrict_days_before_reuse",
        "master_password_expired_as_of",
        "allow_alternate_passwords",
        "allow_rotate_credentials",
        "allow_secrets_manager",
        "tokens_created",
        "mask_passwords_while_editing",
        "require_security_key_pin",
        "secret_path",
        "secret_ref",
        "allow_secret_fetch",
        "credential_ref",
        "require_mfa",
        "account_type",
        "account_id",
        "account_name",
        "pin_required",
        "recovery_email",
        "client_name",
        "content_type",
        "max_context_tokens",
        "resource_type",
        "token_id",
        "token_ttl",
        "max_token_lifetime_seconds",
        "ttl_seconds",
        # Tier-2 credential refs - these hold reference notations (e.g. "AbCdEf:password"),
        # not the actual credential values, so they must never be masked.
        "password_ksm_ref",
        "password_env_ref",
        "otp_ksm_ref",
        "otp_env_ref",
        "private_key_ksm_ref",
        "private_key_env_ref",
        "private_pem_key_ksm_ref",
        "private_pem_key_env_ref",
        "value_ksm_ref",
        "value_env_ref",
        "ksm_config_path",
    }
)

_NON_SECRET_KEY_PREFIXES: tuple[str, ...] = (
    "allow_",
    "minimum_",
)

_NON_SECRET_LITERALS: frozenset[str] = frozenset({"true", "false", "yes", "no", "none", "null"})

REDACTED = "***redacted***"
_INLINE_REDACTED = "***"
_ARGV_REDACTED = "<redacted>"
REDACTION_SENTINELS: frozenset[str] = frozenset({REDACTED, _ARGV_REDACTED, _INLINE_REDACTED})
_PROPERTY_GROUP_REDACTION_SENTINELS: frozenset[str] = REDACTION_SENTINELS | frozenset(
    {"<redacted:set>", "<redacted:changed>"}
)
_PROPERTY_GROUPS_JSON_KEY_RE = re.compile(r'"property_?[Gg]roups"\s*:\s*')
_PARTIAL_BASE32_MASK_RE = re.compile(r"^[A-Z2-7]{2}\*\*\*[A-Z2-7]{2}$")


def _is_already_redacted(value: str) -> bool:
    """Return True only when *value* is an exact redaction sentinel or partial mask."""
    if value in REDACTION_SENTINELS:
        return True
    if value.lower() in {REDACTED, _ARGV_REDACTED}:
        return True
    return bool(_PARTIAL_BASE32_MASK_RE.fullmatch(value))


# Minimum value length to trigger redaction for the *generic* token/secret
# key pattern (pattern 2 in _PATTERNS).  Set to 5 (> len("true")==4) and
# paired with explicit boolean/null literal exemption so JSON booleans and
# boolean/null string literals ("true", "false", "yes", "no", "none", "null")
# are never over-redacted as credentials.
MIN_SECRET_LENGTH = 5

_Replacement: TypeAlias = str | Callable[[re.Match[str]], str]

_SENSITIVE_ARG_FLAGS: frozenset[str] = frozenset(
    {
        "--password",
        "--pass",
        "--pwd",
        "--passphrase",
        "--token",
        "--api-token",
        "--api-key",
        "--github-token",
        "--slack-webhook",
        "--servicenow-api-key",
        "--secret",
        "--client-secret",
        "--access-token",
        "--refresh-token",
        "--id-token",
        "--private-key",
        "--ssh-key",
        "--key",
        "--bearer",
        "--auth",
        "--totp",
        "--totp-secret",
        "--otp",
        "--one-time-code",
        "--credential",
        "--credentials",
        "--ksm-config",
        "--ksm-config-base64",
        "--ksm-config-json",
        "--auth-header",
        "--authorization-header",
        "--pin",
        "--client-pin",
        "-p",
        # redis-cli/valkey auth flag. Deliberately redacts the following token
        # even though `-a` means "all" in some tools: over-redacting one audit
        # field is preferable to writing a cache password into the audit sink.
        "-a",
    }
)
# Short options whose value may be *attached* rather than separated, e.g. the
# canonical mysql/mariadb `-phunter2` and redis-cli `-ahunter2`. `_is_sensitive_arg_flag`
# matches whole tokens only, so these need an explicit two-character prefix check.
_SENSITIVE_SHORT_ARG_FLAG_PREFIXES: frozenset[str] = frozenset({"-p", "-a"})
_SENSITIVE_ARG_FLAG_SUFFIXES: frozenset[str] = frozenset(
    {
        "-token",
        "-secret",
        "-webhook",
        "-webhook-url",
        "-api-key",
        "-key",
        "-password",
        "-pass",
        "-pwd",
        "-passcode",
        "-passphrase",
        "-credential",
        "-credentials",
        "-totp",
        "-otp",
        "-bearer",
        "-pin",
        "-ksm-config",
        "-auth-header",
    }
)
_NON_SECRET_ARG_FLAGS: frozenset[str] = frozenset(
    {
        "--public-key",
        "--ssh-public-key",
        "--key-id",
        "--kms-key-id",
        "--sort-key",
    }
)


def _key_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", fold_reserved_marker_key(value))


_SECRET_TOKENS_COMPACT = tuple(_key_token(token) for token in _SECRET_TOKENS)
_NON_SECRET_KEYS_COMPACT = frozenset(_key_token(key) for key in _NON_SECRET_KEYS)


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
    return f"{match.group(1)}{_INLINE_REDACTED}"


def _redact_env_assignment(match: re.Match[str]) -> str:
    return f"{match.group(1)}{_INLINE_REDACTED}"


def _extract_assignment_key(prefix: str) -> str:
    head = re.split(r"(?:=>|[:=\uff1a\uff1d])", prefix, maxsplit=1)[0]
    return head.strip().strip("\"'")


def _fold_unicode_key(key: str) -> str:
    decomposed = unicodedata.normalize("NFKD", key)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).casefold()


def _redact_specific_assignment(match: re.Match[str]) -> str:
    key = _extract_assignment_key(match.group(1))
    value = match.group(2)
    if key and not _is_secret(key):
        return match.group(0)
    if _is_already_redacted(value):
        return match.group(0)
    if value.lower() in _NON_SECRET_LITERALS:
        return match.group(0)
    return f"{match.group(1)}{_INLINE_REDACTED}{match.group(3)}"


def _redact_secret_assignment(match: re.Match[str]) -> str:
    key = _extract_assignment_key(match.group(1))
    value = match.group(2)
    if key and not _is_secret(key):
        return match.group(0)
    # Skip already-redacted values to prevent cascade double-redaction when
    # an earlier specific pattern (e.g. otpauth secret or partial base32 mask)
    # has already masked the value.
    if _is_already_redacted(value):
        return match.group(0)
    if value.lower() in _NON_SECRET_LITERALS:
        return match.group(0)
    if len(value) < MIN_SECRET_LENGTH:
        return match.group(0)
    return f"{match.group(1)}{_INLINE_REDACTED}{match.group(3)}"


def _redact_base32(match: re.Match[str]) -> str:
    return _mask_base32(match.group(0))


# Shared key alternation for both quoted and unquoted secret-assignment patterns.
# Absorbs any identifier prefix (`DB_PASSWORD=`, `adminPassword=`, `GH_TOKEN=`) into group 1.
_SECRET_ASSIGNMENT_KEYS_RE = (  # nosec B105 -- regex key names for redaction, not a secret
    r"(?i)\b([\w.\[\]-]*(?:account[_-]?number|activation[_-]?code|"
    r"admin[_-]?private[_-]?key|app(?:lication)?[_-]?key|"
    r"access[_-]?key(?:[_-]?id)?|access[_-]?token|api[_-]?key|"
    r"api[_-]?token|auth[_-]?key|auth[_-]?token|"
    r"aws[_-]?access[_-]?key(?:[_-]?id)?|"
    r"aws[_-]?secret(?:[_-]?access)?[_-]?key|authorization|bearer|backup[_-]?code|"
    r"card[_-]?number|client[_-]?id|client[_-]?key|client[_-]?secret|"
    r"clone[_-]?code|config[_-]?(?:base64|json)|cookie|credential|device[_-]?token|"
    r"keeper[_-]?credential|ksm[_-]?config(?:[_-]?(?:base64|json))?|"
    r"mfa[_-]?(?:code|seed)|"
    r"cvc|cvv|encryption[_-]?key|"
    r"gcp[_-]?service[_-]?account[_-]?key|license[_-]?key|"
    r"oci[_-]?admin[_-]?private[_-]?key|one[_-]?time[_-]?code|"
    r"onetimecode|otp(?:[_-]?(?:code|seed|secret))?|passphrase|"
    r"pass[_-]?phrase|password|pem[_-]?key|pin(?:[_-]?code)?|"
    r"private(?:[_-]?pem)?[_-]?key|product[_-]?key|"
    r"recovery[_-]?(?:code|key|phrase)|refresh[_-]?token|"
    r"routing[_-]?number|secret(?:[_-]?key)?|serial[_-]?number|"
    r"service[_-]?account[_-]?key|session[_-]?token|ksm[_-]?token|set[_-]?cookie|signing[_-]?key|"
    r"ssh[_-]?key|totp(?:[_-]?(?:code|seed|secret))?|traffic[_-]?encryption[_-]?seed|"
    r"(?:slack[_-]?)?webhook(?:[_-]?url)?)"
)


_PATTERNS: tuple[tuple[re.Pattern[str], _Replacement], ...] = (
    (
        re.compile(
            r"(?i)(--(?:access-secret-key|client-secret|oci-admin-private-key|"
            r"service-account-key|personal-access-token|vault-token)(?:=|\s+))"
            r"""(?:"[^\"]*"|'[^']*'|[^\s]+)"""
        ),
        lambda match: f"{match.group(1)}{_INLINE_REDACTED}",
    ),
    (
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]*(?:PRIVATE|ENCRYPTED) KEY|PGP PRIVATE KEY BLOCK)-----.*",
            re.IGNORECASE | re.DOTALL,
        ),
        REDACTED,
    ),
    (
        re.compile(
            r"https://(hooks\.(?:slack|slack-gov|govslack)\.com/services/)[^\s\"'<>]+",
            re.IGNORECASE,
        ),
        lambda match: f"https://{match.group(1)}{_INLINE_REDACTED}",
    ),
    (
        re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@?#]*:)([^/\s?#]+)(@)"),
        lambda match: f"{match.group(1)}{_INLINE_REDACTED}{match.group(3)}",
    ),
    # The part after "#" in a Keeper share link is the key that opens the record.
    (
        re.compile(r"(?i)(https?://[^/\s#]*keepersecurity\.[^\s#]*#)[A-Za-z0-9_+=%/-]{16,}"),
        lambda match: f"{match.group(1)}{_INLINE_REDACTED}",
    ),
    (
        re.compile(r"(?i)\b(otpauth://[^\s;]*?[?&]secret=)([A-Za-z0-9+/=_%-]+)(?=(&|[\s;]|$))"),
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
        re.compile(
            r"\b((?:KSM_CONFIG_BASE64|KEEPER_CREDENTIAL|KEEPER_(?:PASSWORD|TOTP_SECRET|EMAIL)|"
            r"KSM_CONFIG|KEEPER_MANIFEST_KSM_CONFIG(?:_(?:BASE64|JSON))?)[=\uff1d])"
            r"""(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[^\s;]+(?:;[^\s;]+)*)"""
        ),
        _redact_env_assignment,
    ),
    (
        re.compile(
            _SECRET_ASSIGNMENT_KEYS_RE + r"""(?:\\?["'])?\s*(?:=>|[:=\uff1a\uff1d])\s*)"""
            r"""(?:(\\")((?:\\\\\\"|\\\\\\\\|\\(?!\")|[^\\])+)(\\")"""
            r"""|(\\')((?:\\\\\\'|\\\\\\\\|\\(?!')|[^\\])+)(\\')"""
            r"""|(")((?:\\[\s\S]|[^"\\])+)(")"""
            r"""|(')((?:\\[\s\S]|[^'\\])+)('))"""
        ),
        lambda match: (
            match.group(0)
            if (
                (
                    _extract_assignment_key(match.group(1))
                    and not _is_secret(_extract_assignment_key(match.group(1)))
                )
                or _is_already_redacted(
                    match.group(3) or match.group(6) or match.group(9) or match.group(12)
                )
                or (match.group(3) or match.group(6) or match.group(9) or match.group(12)).lower()
                in _NON_SECRET_LITERALS
            )
            else (
                f"{match.group(1)}"
                f"{match.group(2) or match.group(5) or match.group(8) or match.group(11)}"
                f"{_INLINE_REDACTED}"
                f"{match.group(4) or match.group(7) or match.group(10) or match.group(13)}"
            )
        ),
    ),
    (
        re.compile(
            _SECRET_ASSIGNMENT_KEYS_RE
            + r"(?:\\?[\"'])?\s*(?:=>|[:=\uff1a\uff1d])\s*(?!\s*(?:Bearer|Token|Basic)\s)(?:\\?[\"'])?)"
            r"""((?:(?!\\["'])[^,"'\s)}\];&]| (?!"""
            r"""(?-i:(?:at|in|on|for|from|with|was|is|are|were|by|to|of|not|or|and)\b))"""
            r"""(?=[^,"'\s)}\];&]))+)((?:\\?["'])?)"""
        ),
        _redact_specific_assignment,
    ),
    (
        re.compile(
            r"(?i)\b([\w.\[\]-]*(?:access[_-]?token|api[_-]?key|api[_-]?token|"
            r"auth[_-]?token|bearer|"
            r"client[_-]?id|client[_-]?key|clone[_-]?code|cookie|device[_-]?token|ksm[_-]?config|"
            r"password|private[_-]?key|refresh[_-]?token|secret(?:[_-]?key)?|session[_-]?token|ksm[_-]?token|"
            r"set[_-]?cookie|token|(?:slack[_-]?)?webhook(?:[_-]?url)?)"
            r"(?:\\?[\"'])?\s*(?:=>|[:=\uff1a\uff1d])\s*(?:\\?[\"'])?)"
            r"""((?:(?!\\["'])[^,"'\s)}\];&]| (?!"""
            r"""(?-i:(?:at|in|on|for|from|with|was|is|are|were|by|to|of|not|or|and)\b))"""
            r"""(?=[^,"'\s)}\];&]))+)((?:\\?["'])?)"""
        ),
        _redact_secret_assignment,
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,}\b"),
        REDACTED,
    ),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        REDACTED,
    ),
    (
        re.compile(r"\bxox[bpas]-[A-Za-z0-9-]{10,}\b"),
        REDACTED,
    ),
    (
        re.compile(r"\bsk-(?:ant|proj)-[A-Za-z0-9_-]{20,}\b"),
        REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b((?:Authorization:\s*)?(?:Bearer|Token|Basic)\s+)([A-Za-z0-9._~+/=-]{3,})"
        ),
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
    compact = _key_token(key)
    if lower in _NON_SECRET_KEYS:
        return False
    if compact in _NON_SECRET_KEYS_COMPACT:
        return False
    if any(lower.startswith(prefix) for prefix in _NON_SECRET_KEY_PREFIXES):
        return False
    return any(token in lower for token in _SECRET_TOKENS) or any(
        token in compact for token in _SECRET_TOKENS_COMPACT
    )


def is_secret_key(key: str) -> bool:
    """Return True when a structured field name should be treated as secret-bearing."""
    return _is_secret(key)


_SECRET_FIELD_TYPE_FRAGMENTS = (
    "password",
    "secret",
    "token",
    "pincode",
    "privatekey",
    "privatepemkey",
    "sshkey",
    "keypair",
    "apikey",
    "appkey",
    "applicationkey",
    "ssn",
    "card",
    "bank",
    "license",
)


def _field_type_key(value: Any) -> str:
    return str(value or "").replace("_", "").replace("-", "").casefold()


def is_secret_field_type(field_type: str) -> bool:
    """Return True when a Keeper record field type should have its value redacted."""
    normalized = _field_type_key(field_type)
    return normalized in _SECRET_FIELD_TYPES or any(
        token in normalized for token in _SECRET_FIELD_TYPE_FRAGMENTS
    )


def _is_secret_typed_field(value: Mapping[Any, Any]) -> bool:
    field_type = _field_type_key(value.get("type"))
    if is_secret_field_type(field_type):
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


_UNICODE_ASSIGNMENT_RE = re.compile(
    r"""(?P<prefix>\b[\w.\[\]-]+(?:\\?["'])?\s*(?:=>|[:=\uff1a\uff1d])\s*)"""
    r"""(?P<val>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[^,"'\r\n)}\];&]+)"""
)


def _redact_unicode_assignments(value: str) -> str:
    if value.isascii():
        return value

    def _replace(match: re.Match[str]) -> str:
        raw_key = _extract_assignment_key(match.group("prefix"))
        if not raw_key:
            return match.group(0)
        folded = _fold_unicode_key(raw_key)
        if not _is_secret(folded):
            return match.group(0)
        raw_val = match.group("val")
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in {"'", '"'}:
            inner = raw_val[1:-1]
            if _is_already_redacted(inner) or inner.lower() in _NON_SECRET_LITERALS:
                return match.group(0)
            return f"{match.group('prefix')}{raw_val[0]}{_INLINE_REDACTED}{raw_val[-1]}"
        if _is_already_redacted(raw_val) or raw_val.lower() in _NON_SECRET_LITERALS:
            return match.group(0)
        return f"{match.group('prefix')}{_INLINE_REDACTED}"

    return _UNICODE_ASSIGNMENT_RE.sub(_replace, value)


def _redact_string_patterns_only(value: str) -> str:
    for pattern, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    return _redact_unicode_assignments(value)


def _redact_property_groups_value(value: Any, string_fn: Callable[[str], str]) -> Any:
    """Redact every ``pair['value']`` inside ``property_groups`` while preserving structure."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return _redact_secret_value(value)
    out_groups: list[Any] = []
    for group in value:
        if not isinstance(group, Mapping):
            out_groups.append(_redact_tree(group, string_fn))
            continue
        out_group: dict[Any, Any] = {}
        for gk, gv in group.items():
            if gk == "pairs" and isinstance(gv, Sequence) and not isinstance(gv, (str, bytes)):
                out_pairs: list[Any] = []
                for pair in gv:
                    if not isinstance(pair, Mapping):
                        out_pairs.append(_redact_tree(pair, string_fn))
                        continue
                    out_pair: dict[Any, Any] = {}
                    for pk, pv in pair.items():
                        if pk == "value":
                            if pv is None or pv == "":
                                out_pair[pk] = pv
                            elif isinstance(pv, str) and pv in _PROPERTY_GROUP_REDACTION_SENTINELS:
                                out_pair[pk] = pv
                            else:
                                out_pair[pk] = _redact_field_value(pv)
                        elif isinstance(pk, str) and _is_secret(pk):
                            out_pair[pk] = _redact_secret_value(pv)
                        else:
                            out_pair[pk] = _redact_tree(pv, string_fn)
                    out_pairs.append(out_pair)
                out_group[gk] = out_pairs
            elif isinstance(gk, str) and _is_secret(gk):
                out_group[gk] = _redact_secret_value(gv)
            else:
                out_group[gk] = _redact_tree(gv, string_fn)
        out_groups.append(out_group)
    return out_groups


def _redact_embedded_property_groups_json(value: str) -> str:
    """Redact JSON-encoded ``property_groups`` arrays embedded inside string payloads."""
    if "property" not in value.lower() or not _PROPERTY_GROUPS_JSON_KEY_RE.search(value):
        return value
    decoder = json.JSONDecoder()
    parts: list[str] = []
    cursor = 0
    for match in _PROPERTY_GROUPS_JSON_KEY_RE.finditer(value):
        if match.start() < cursor:
            continue
        val_start = match.end()
        try:
            decoded, end_idx = decoder.raw_decode(value, val_start)
        except ValueError:
            continue
        parts.append(value[cursor:val_start])
        if isinstance(decoded, list):
            redacted = _redact_property_groups_value(decoded, _redact_string_patterns_only)
            parts.append(json.dumps(redacted))
        else:
            parts.append(json.dumps(_redact_secret_value(decoded)))
        cursor = end_idx
    if not parts:
        return value
    parts.append(value[cursor:])
    return "".join(parts)


def _redact_string(value: str) -> str:
    value = _redact_embedded_property_groups_json(value)
    return _redact_string_patterns_only(value)


_JSON_PAYLOAD_ARG_FLAGS: frozenset[str] = frozenset({"--data", "--json"})
_COMMANDER_FIELD_PREFIXES: frozenset[str] = frozenset({"f", "c", "field", "custom"})


def _is_sensitive_arg_flag(flag: str) -> bool:
    normalized = flag.lstrip().lower().replace("_", "-")
    if normalized in _NON_SECRET_ARG_FLAGS:
        return False
    return normalized in _SENSITIVE_ARG_FLAGS or any(
        normalized.endswith(suffix) for suffix in _SENSITIVE_ARG_FLAG_SUFFIXES
    )


def _is_commander_secret_field_lhs(lhs: str) -> bool:
    """Return True when a CLI `<lhs>=<rhs>` token assigns a secret record field."""
    cleaned = lhs.strip()
    if not cleaned or cleaned.startswith("-"):
        return False
    if _is_secret(cleaned):
        return True
    stripped = cleaned.lstrip("$")
    if "." not in stripped and not cleaned.startswith("$"):
        return False
    parts = [part for part in stripped.split(".") if part]
    if not parts:
        return False
    if parts[0].lower() in _COMMANDER_FIELD_PREFIXES:
        parts = parts[1:]
    if not parts:
        return False
    field_type = parts[0]
    if field_type.lower() == "hidden" or is_secret_field_type(field_type):
        return True
    return any(_is_secret(segment) for segment in parts[1:])


def _collect_leaf_strings(value: Any, out: set[str]) -> None:
    if isinstance(value, str):
        if value and value not in {_ARGV_REDACTED, REDACTED, _INLINE_REDACTED}:
            out.add(value)
    elif isinstance(value, Mapping):
        for nested in value.values():
            _collect_leaf_strings(nested, out)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _collect_leaf_strings(item, out)


def _try_extract_json_or_b64_secrets(raw: str, out: set[str]) -> None:
    text = raw.strip()
    if not text:
        return
    if text.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            out.update(extract_structured_secrets(parsed))
            return
    if len(text) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", text):
        padded = text + "=" * (-len(text) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8")
            except Exception:  # noqa: BLE001
                continue
            if decoded.lstrip().startswith(("{", "[")):
                try:
                    parsed_b64 = json.loads(decoded)
                except ValueError:
                    continue
                out.update(extract_structured_secrets(parsed_b64))
                break


def _collect_property_groups_secrets(value: Any, out: set[str]) -> None:
    """Collect plaintext ``pair['value']`` secrets from ``property_groups`` payloads."""
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        for group in value:
            if not isinstance(group, Mapping):
                out.update(extract_structured_secrets(group))
                continue
            for gk, gv in group.items():
                if gk == "pairs" and isinstance(gv, Sequence) and not isinstance(gv, (str, bytes)):
                    for pair in gv:
                        if not isinstance(pair, Mapping):
                            out.update(extract_structured_secrets(pair))
                            continue
                        if "value" in pair:
                            raw_val = pair["value"]
                            if isinstance(raw_val, str):
                                if raw_val and raw_val not in _PROPERTY_GROUP_REDACTION_SENTINELS:
                                    out.add(raw_val)
                                    _try_extract_json_or_b64_secrets(raw_val, out)
                            else:
                                extracted_leaf: set[str] = set()
                                _collect_leaf_strings(raw_val, extracted_leaf)
                                out.update(extracted_leaf - _PROPERTY_GROUP_REDACTION_SENTINELS)
                        for pk, pv in pair.items():
                            if pk not in ("key", "value", "notes"):
                                out.update(extract_structured_secrets({pk: pv}))
                elif gk not in ("id", "name", "pairs"):
                    out.update(extract_structured_secrets({gk: gv}))
        return
    if isinstance(value, str):
        if value and value not in _PROPERTY_GROUP_REDACTION_SENTINELS:
            out.add(value)
            _try_extract_json_or_b64_secrets(value, out)
        return
    extracted_leaf = set()
    _collect_leaf_strings(value, extracted_leaf)
    out.update(extracted_leaf - _PROPERTY_GROUP_REDACTION_SENTINELS)


def extract_structured_secrets(value: Any) -> set[str]:
    """Extract known secret string values structurally from dicts/lists (no entropy guessing)."""
    secrets: set[str] = set()
    if isinstance(value, Mapping):
        as_dict = dict(value)
        if _is_secret_typed_field(as_dict) and "value" in as_dict:
            _collect_leaf_strings(as_dict["value"], secrets)
        for k, v in as_dict.items():
            if isinstance(k, str) and _key_token(k) == "propertygroups":
                _collect_property_groups_secrets(v, secrets)
            elif isinstance(k, str) and _is_secret(k) and not isinstance(v, bool):
                _collect_leaf_strings(v, secrets)
                if isinstance(v, str):
                    _try_extract_json_or_b64_secrets(v, secrets)
            else:
                secrets.update(extract_structured_secrets(v))
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            secrets.update(extract_structured_secrets(item))
    return secrets


def _redact_json_arg(raw: str) -> str:
    try:
        parsed = json.loads(raw)
    except ValueError:
        return _redact_string(raw)
    return json.dumps(redact(parsed))


def _split_command_tokens(command: Sequence[str] | str | None) -> list[str]:
    if command is None:
        return []
    if isinstance(command, str):
        try:
            return shlex.split(command)
        except ValueError:
            return command.split()
    return [str(item) for item in command]


def extract_command_secrets(command: Sequence[str] | str | None) -> set[str]:
    """Extract known secret values structurally from CLI argv or command strings."""
    tokens = _split_command_tokens(command)
    secret_values: set[str] = set()
    redact_next = False
    json_next = False
    for arg in tokens:
        if redact_next:
            if arg:
                secret_values.add(arg)
                _try_extract_json_or_b64_secrets(arg, secret_values)
            redact_next = False
            continue
        if json_next:
            _try_extract_json_or_b64_secrets(arg, secret_values)
            json_next = False
            continue

        flag, separator, value = arg.partition("=")
        if flag in _JSON_PAYLOAD_ARG_FLAGS:
            if separator:
                _try_extract_json_or_b64_secrets(value, secret_values)
            else:
                json_next = True
            continue

        if _is_sensitive_arg_flag(flag):
            if separator and value:
                secret_values.add(value)
                _try_extract_json_or_b64_secrets(value, secret_values)
            elif not separator:
                redact_next = True
            continue

        if (
            len(arg) > 2
            and arg[0] == "-"
            and arg[1] != "-"
            and arg[:2] in _SENSITIVE_SHORT_ARG_FLAG_PREFIXES
        ):
            secret_values.add(arg[2:])
            continue

        if separator and _is_commander_secret_field_lhs(flag) and value:
            secret_values.add(value)
            if value.startswith("$JSON:"):
                _collect_leaf_strings(_safe_json_loads(value[6:]), secret_values)
            else:
                _try_extract_json_or_b64_secrets(value, secret_values)
    return secret_values


def _safe_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def _redact_argv(argv: list[str]) -> list[str]:
    """Return argv with sensitive option values and inline secret text redacted.

    Handles both space-separated (``--token VALUE``) and equals-joined
    (``--token=VALUE``) forms.  Non-option arguments still pass through the
    shared string redactor so values such as ``token=...`` do not leak.
    """
    result: list[str] = []
    redact_next = False
    json_next = False
    for arg in argv:
        if redact_next:
            result.append(_ARGV_REDACTED)
            redact_next = False
            continue
        if json_next:
            result.append(_redact_json_arg(arg))
            json_next = False
            continue

        stripped = arg.lstrip()
        if "=" in stripped:
            flag, _, rhs = stripped.partition("=")
            if flag in _JSON_PAYLOAD_ARG_FLAGS:
                result.append(f"{flag}={_redact_json_arg(rhs)}")
                continue
            if _is_sensitive_arg_flag(flag):
                ws_prefix = arg[: len(arg) - len(stripped)]
                result.append(f"{ws_prefix}{flag}={_ARGV_REDACTED}")
                continue
            if _is_commander_secret_field_lhs(flag):
                result.append(f"{flag}={_INLINE_REDACTED}" if rhs else arg)
                continue

        if stripped in _JSON_PAYLOAD_ARG_FLAGS:
            result.append(arg)
            json_next = True
            continue

        if _is_sensitive_arg_flag(stripped):
            result.append(arg)
            redact_next = True
            continue

        # Attached short-option value: `-phunter2` -> `-p<redacted>`. Guard against
        # long options (`--password...`) by requiring a single leading dash.
        if (
            len(stripped) > 2
            and stripped[0] == "-"
            and stripped[1] != "-"
            and stripped[:2] in _SENSITIVE_SHORT_ARG_FLAG_PREFIXES
        ):
            ws_prefix = arg[: len(arg) - len(stripped)]
            result.append(f"{ws_prefix}{stripped[:2]}{_ARGV_REDACTED}")
            continue

        result.append(_redact_string(arg))
    return result


_SENTINEL_RE = re.compile(
    r"(?:" + "|".join(re.escape(s) for s in (REDACTED, _ARGV_REDACTED, _INLINE_REDACTED)) + r")"
)


def _replace_outside_sentinels(text: str, secret: str, replacement: str) -> str:
    if not secret or secret not in text:
        return text
    parts = _SENTINEL_RE.split(text)
    sentinels = _SENTINEL_RE.findall(text)
    out: list[str] = []
    for idx, chunk in enumerate(parts):
        out.append(chunk.replace(secret, replacement))
        if idx < len(sentinels):
            out.append(sentinels[idx])
    return "".join(out)


def build_provenance_pattern(
    secrets: Iterable[str],
    *,
    sentinels: Iterable[str] = REDACTION_SENTINELS,
) -> re.Pattern[str] | None:
    """Compile a single-pass regex for known secrets, honoring C307/C308 ordering rules.

    Orders both authoritative secrets and redaction sentinels strictly by length
    descending (sentinels win ties) so sentinel-prefixed secrets match before
    their prefix sentinel while exact sentinels still match before shorter
    secrets. 1-2 character secrets use boundary guards.
    """
    sentinel_list = tuple(dict.fromkeys(s for s in sentinels if isinstance(s, str) and s))
    sentinel_set = frozenset(sentinel_list)
    candidates = tuple(
        dict.fromkeys(s for s in secrets if isinstance(s, str) and s and s not in sentinel_set)
    )
    if not candidates:
        return None
    entries: list[tuple[str, bool]] = [(s, False) for s in candidates]
    entries.extend((s, True) for s in sentinel_list)
    entries.sort(key=lambda item: (len(item[0]), item[1]), reverse=True)
    branches: list[str] = []
    for token, is_sentinel in entries:
        escaped = re.escape(token)
        if is_sentinel or len(token) >= 3:
            branches.append(escaped)
        elif token.isdigit():
            branches.append(rf"(?<!\d){escaped}(?!\d)")
        elif token.isalpha() and token.isupper():
            branches.append(rf"(?<![A-Z]){escaped}(?![a-z])")
        else:
            branches.append(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])")
    return re.compile("|".join(branches))


def apply_provenance_scrub(
    text: str,
    pattern: re.Pattern[str] | None,
    *,
    replacement: str = _ARGV_REDACTED,
    sentinels: frozenset[str] = REDACTION_SENTINELS,
) -> str:
    """Replace matched secrets in *text* while preserving exact redaction sentinels."""
    if pattern is None or not text:
        return text

    def _replace(match: re.Match[str]) -> str:
        matched = match.group(0)
        return matched if matched in sentinels else replacement

    return pattern.sub(_replace, text)


def redact_command_output(
    argv: Sequence[str] | str | None,
    text: str,
    *,
    extra_secrets: Iterable[str | None] = (),
) -> str:
    """Scrub diagnostics, including unlabelled echoes of known secret arguments.

    Explicit ``extra_secrets`` are treated as authoritative provenance and are
    never exempted by ``MIN_SECRET_LENGTH`` or ``_NON_SECRET_LITERALS``. Very
    short (``<= 2``-char) explicit secrets redact the containing field cleanly
    while preserving existing redaction sentinels.
    """
    inferred_secrets = extract_command_secrets(argv)
    if "property" in text.lower() and _PROPERTY_GROUPS_JSON_KEY_RE.search(text):
        decoder = json.JSONDecoder()
        for match in _PROPERTY_GROUPS_JSON_KEY_RE.finditer(text):
            try:
                decoded, _end = decoder.raw_decode(text, match.end())
            except ValueError:
                continue
            _collect_property_groups_secrets(decoded, inferred_secrets)
    explicit_secrets: set[str] = set()
    for item in extra_secrets:
        if isinstance(item, str) and item and item not in REDACTION_SENTINELS:
            explicit_secrets.add(item)
            _try_extract_json_or_b64_secrets(item, explicit_secrets)
    explicit_secrets -= REDACTION_SENTINELS

    non_sentinel_chunks = _SENTINEL_RE.split(text)
    for secret in sorted(explicit_secrets, key=len, reverse=True):
        if len(secret) <= 2:
            if any(secret in chunk for chunk in non_sentinel_chunks):
                return _ARGV_REDACTED
        elif secret in text:
            # Exact authoritative secrets may contain sentinel prefixes,
            # so match directly before falling back to sentinel-preserving replace.
            # Use split/join rather than str.replace to keep pure string ops unambiguous.
            text = _ARGV_REDACTED.join(text.split(secret))

    for secret in sorted(inferred_secrets - explicit_secrets, key=len, reverse=True):
        if (
            len(secret) < MIN_SECRET_LENGTH
            or secret.lower() in _NON_SECRET_LITERALS
            or secret in REDACTION_SENTINELS
        ):
            continue
        text = _replace_outside_sentinels(text, secret, _ARGV_REDACTED)
    return _redact_string(text)


def _scrub_marker_value(value: Any, string_fn: Callable[[str], str]) -> Any:
    """Scrub ANSI/BiDi controls and secret patterns inside ownership marker values."""
    from keeper_manifest.core.safe_text import safe_text

    def _scrub_str(text: str) -> str:
        return string_fn(safe_text(text, mode="plain", allow_newlines=False))

    if isinstance(value, str):
        return _scrub_str(value)
    return _redact_tree(value, _scrub_str)


def _redact_tree(value: Any, string_fn: Callable[[str], str]) -> Any:
    if isinstance(value, Mapping):
        is_secret_typed = _is_secret_typed_field(value) and "value" in value
        result: dict[Any, Any] = {}
        for k, v in value.items():
            if is_secret_typed and k == "value":
                result[k] = _redact_field_value(v)
            elif isinstance(k, str) and _key_token(k) == "propertygroups":
                result[k] = _redact_property_groups_value(v, string_fn)
            elif isinstance(k, str) and _is_secret(k):
                result[k] = _redact_secret_value(v)
            elif isinstance(k, str) and _key_token(k) == "keeperdeclarativemanager":
                result[k] = _scrub_marker_value(v, string_fn)
            else:
                result[k] = _redact_tree(v, string_fn)
        return result
    if isinstance(value, list):
        return [_redact_tree(item, string_fn) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_tree(item, string_fn) for item in value)
    if isinstance(value, str):
        return string_fn(value)
    return value


def scrub_diagnostic_context(
    value: Any,
    *,
    command: Sequence[str] | str | None = None,
    extra_secrets: Iterable[str | None] = (),
) -> Any:
    """Recursively redact structured keys and scrub known command/credential secrets."""
    extras = tuple(s for s in extra_secrets if isinstance(s, str) and s)
    return _redact_tree(
        value,
        lambda node: redact_command_output(command, node, extra_secrets=extras),
    )


def _redact_secret_value(value: Any) -> Any:
    if value is None:
        return None
    if value == "":
        return ""
    if value == "<redacted>":
        return "<redacted>"
    if value == REDACTED:
        return REDACTED
    # Typed bool values under secret-matching field names are intent flags, not
    # credential material. String values (including "true"/"false"/"null") and
    # numeric values are redacted because callers can store short/literal secrets
    # as strings or unquoted YAML ints.
    if isinstance(value, bool):
        return bool(value)
    return REDACTED


def redact(value: Any) -> Any:
    """Deep-copy with any secret-flavored field replaced by the sentinel."""
    return _redact_tree(value, _redact_string)


def redact_lines(lines: Iterable[str]) -> Iterator[str]:
    """Yield redacted text lines without materializing the full input."""
    for line in lines:
        yield _redact_string(line)


_KEEPER_UID_RE = re.compile(r"[A-Za-z0-9_-]{22}")
_URL_FRAGMENT_RE = re.compile(r"https?://[^\s#]+#([A-Za-z0-9_+=%/-]{16,})")
_HEX_TOKEN_RE = re.compile(r"[0-9a-fA-F]{32,}")


def _shannon_entropy(text: str) -> float:
    import math

    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _has_high_entropy_fragment(text: str) -> bool:
    """Detect high-entropy secret-like URL ``#fragment`` tokens on custom hosts."""
    for match in _URL_FRAGMENT_RE.finditer(text):
        frag = match.group(1)
        if frag.startswith("/"):
            continue
        if _HEX_TOKEN_RE.fullmatch(frag):
            return True
        classes = sum(
            (
                any(ch.isupper() for ch in frag),
                any(ch.islower() for ch in frag),
                any(ch.isdigit() for ch in frag),
                any(ch in "+/%_=" for ch in frag),
            )
        )
        if classes >= 3 and _shannon_entropy(frag) >= 3.8:
            return True
    return False


def holds_secret(value: Any) -> bool:
    """Whether any text in *value* carries a secret, such as a share link or a URL password."""
    if isinstance(value, Mapping):
        return any(holds_secret(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(holds_secret(item) for item in value)
    # A Keeper UID looks like a random token, but it opens nothing on its own.
    return (
        isinstance(value, str)
        and not _KEEPER_UID_RE.fullmatch(value)
        and (redact(value) != value or _has_high_entropy_fragment(value))
    )
