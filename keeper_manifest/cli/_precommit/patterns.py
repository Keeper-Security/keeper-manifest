"""Secret-detection patterns for git diff scanning.

Patterns here are intentionally distinct from the GHAS webhook bridge
(``keeper_manifest.integrations.secret_scanner_bridge``) which handles post-push
GitHub alerts.  These patterns operate on raw diff text *before* commit.

Each entry is a ``DetectionPattern`` describing one class of secret:
  - ``name``    — human-readable label (used in JSON output)
  - ``regex``   — compiled pattern; must capture the full secret token in
                  group 1 so redact helpers can mask it
  - ``kind``    — coarse category (api_key, password, token, credential)
  - ``vault_field`` — KSM field-type suggestion for the manifest stanza
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionPattern:
    name: str
    regex: re.Pattern[str]
    kind: str
    vault_field: str = "password"


# ---------------------------------------------------------------------------
# Pattern library
# ---------------------------------------------------------------------------
# Ordering: more-specific patterns first (JWT before generic bearer, etc.)

PATTERNS: tuple[DetectionPattern, ...] = (
    DetectionPattern(
        name="jwt",
        regex=re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"),
        kind="token",
        vault_field="password",
    ),
    DetectionPattern(
        name="keeper_device_token",
        regex=re.compile(r"\b(?P<tok>(?:US|EU|AU|JP|CA|GOV):[A-Za-z0-9_-]{20,})\b"),
        kind="token",
        vault_field="password",
    ),
    DetectionPattern(
        name="aws_access_key",
        regex=re.compile(r"\b((?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})\b"),
        kind="api_key",
        vault_field="login",
    ),
    DetectionPattern(
        name="aws_secret_key",
        regex=re.compile(
            r'(?i)(?:aws[_\-\.]?secret[_\-\.]?(?:access[_\-\.]?)?key)\s*[=:]\s*["\']?([A-Za-z0-9/+]{40})["\']?'
        ),
        kind="credential",
        vault_field="password",
    ),
    DetectionPattern(
        name="generic_api_key",
        regex=re.compile(
            r'(?i)(?:api[_\-\.]?key|apikey)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?'
        ),
        kind="api_key",
        vault_field="password",
    ),
    DetectionPattern(
        name="generic_secret",
        regex=re.compile(
            r'(?i)(?:secret[_\-\.]?(?:key|token|value)?)\s*[=:]\s*["\']?([A-Za-z0-9_\-/+]{16,})["\']?'
        ),
        kind="credential",
        vault_field="password",
    ),
    DetectionPattern(
        name="generic_password",
        regex=re.compile(r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']?([^\s\'"]{8,})["\']?'),
        kind="password",
        vault_field="password",
    ),
    DetectionPattern(
        name="private_key_pem",
        regex=re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"),
        kind="credential",
        vault_field="privateKey",
    ),
    DetectionPattern(
        name="bearer_token",
        regex=re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Token)\s+([A-Za-z0-9._~+/=-]{16,})"),
        kind="token",
        vault_field="password",
    ),
    DetectionPattern(
        name="github_pat",
        regex=re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"),
        kind="token",
        vault_field="password",
    ),
    DetectionPattern(
        name="slack_token",
        regex=re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"),
        kind="token",
        vault_field="password",
    ),
    DetectionPattern(
        name="totp_secret_base32",
        regex=re.compile(r"(?i)(?:otpauth://[^\s]*?[?&]secret=)([A-Z2-7]{16,})(?=&|\s|$)"),
        kind="credential",
        vault_field="oneTimeCode",
    ),
    DetectionPattern(
        name="keeper_env_password",
        regex=re.compile(r"\b(KEEPER_(?:PASSWORD|TOTP_SECRET|EMAIL)=[^\s;]+)"),
        kind="credential",
        vault_field="password",
    ),
)
