"""Sealed manifest detection and credential-leakage scanning.

Three-tier credential model
───────────────────────────

Tier 0 - Commit-safe (preferred)
    • ``generate: true`` on pamUser / login records → provider auto-generates
      a cryptographically secure password at apply time; the value never enters
      the YAML or git history.
    • Omit ``password`` on pamUser rows with ``rotation_settings`` → the
      rotation engine sets the live credential on first run.
    • Cross-reference Keeper Vault records by ``uid_ref``.

Tier 1 - Sealed seed (apply-once, never commit)
    • Top-level ``sealed: true`` flag, OR filename matching ``*-seed.yaml`` /
      ``*-sealed.yaml`` / ``*-secrets.yaml``.
    • The CLI emits a loud warning at validate/plan, and requires ``--ack-sealed``
      at apply time.
    • After apply the file should be deleted or encrypted at rest (e.g. SOPS).
    • ``.gitignore`` should cover ``*-seed.yaml``, ``*-sealed.yaml``.

Tier 2 - External reference (future, requires provider plumbing)
    • ``password_ksm_ref: "APP_UID/SECRET_TITLE"`` → resolved from KSM at apply.
    • ``password_from_record: uid_ref`` → resolved from an existing Vault record.

Design note on "treat ALL record fields as sensitive"
──────────────────────────────────────────────────────
Any information a user stores in a secrets manager should be treated as
sensitive. ``find_credential_values()`` therefore flags any explicit non-empty
value in a Keeper record field, not just ``password``-typed fields.  SSH keys,
recovery phrases, bank account numbers, payment card data, software licenses,
and even plain notes are all in scope.  The caller (CLI / MCP layer) decides
what to do with the findings (warn, block, require --ack-sealed).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from keeper_manifest.core.field_names import extract_field_label, fold_reserved_marker_key

# Filenames that conventionally contain sealed (plain-text credential) manifests.
# These should be listed in .gitignore by `pre-commit install`.
_SEALED_FILENAME_RE = re.compile(
    r"(?:[-_](?:seed|sealed|secrets|credentials|creds))\.ya?ml$",
    re.IGNORECASE,
)

# Top-level PAM / pam-environment.v1 credential keys - values are sensitive
# regardless of whether the record also has rotation_settings.
_PAM_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "private_pem_key",
        "otp",
        "totp_seed",
        "traffic_encryption_seed",
        "trafficEncryptionSeed",
        "aws_secret_access_key",
        "az_client_secret",
        "gcp_service_account_key",
        "personal_access_token",
        "oci_admin_private_key",
    }
)

# Scalar credential keys outside pamUser/login rows (connection settings, PAM
# configurations). Suffix matching keeps provider-prefixed variants covered.
_SCALAR_CREDENTIAL_KEY_RE = re.compile(
    r"(?:^|_)(?:password|passphrase|private_key|private_pem_key|client_secret"
    r"|secret_access_key|service_account_key|api_key|api_token|access_token|otp"
    r"|totp_seed|traffic_encryption_seed|trafficencryptionseed)$"
)
_SECRET_LABEL_TOKENS = (
    "apikey",
    "accesskey",
    "accesstoken",
    "clientsecret",
    "privatekey",
    "password",
    "passphrase",
    "secret",
    "token",
    "credential",
    "webhook",
    "onetimecode",
    "totp",
    "trafficencryptionseed",
)


def is_scalar_credential(key: str, value: Any) -> bool:
    """Return True when *key* names a credential and *value* is a non-empty scalar."""
    if isinstance(value, (bool, dict, list)) or value is None or value == "":
        return False
    return key in _PAM_CREDENTIAL_KEYS or bool(_SCALAR_CREDENTIAL_KEY_RE.search(key.lower()))


def is_secret_label(label: str) -> bool:
    """Return True when a custom-field label or key names secret material."""
    compact = re.sub(r"[^a-z0-9]", "", fold_reserved_marker_key(label))
    return any(token in compact for token in _SECRET_LABEL_TOKENS)


# Keeper vault record field types whose ``value`` is always sensitive.
# Canonical twin: ``keeper_manifest.core.redact._SECRET_FIELD_TYPES`` (exact type names).
# Not the same concept as ``redact._SECRET_TOKENS`` (dict-key substring sweep for redaction).
# Sealed scan uses ``_SAFE_VAULT_FIELD_TYPES`` allowlist; this set is documentation parity only.
_SENSITIVE_VAULT_FIELD_TYPES = frozenset(
    {
        "password",
        "pincode",
        "secret",
        "securityquestion",
        "secretquestion",
        "keypair",
        "keyvaluepairs",
        "sshkey",
        "bankaccount",
        "paymentcard",
        "creditcard",
        "ssncard",
        "address",
        "healthinsurance",
        "identity",
        "softwarelicense",
        "encryptednotes",
        "note",
        "multiline",
        "fileref",
        "file",
    }
)

# Field types that are deliberately NOT flagged - structural or non-credential.
_SAFE_VAULT_FIELD_TYPES = frozenset(
    {
        "login",
        "url",
        "name",
        "text",
        "email",
        "phone",
        "host",
        "port",
        "date",
        "label",
    }
)


# ── Public API ────────────────────────────────────────────────────────────────


def is_sealed(raw_dict: dict[str, Any], path: Path | None = None) -> bool:
    """Return True if the manifest is declared as a one-shot sealed seed file.

    A manifest is sealed if either:
    - The top-level ``sealed: true`` key is present, OR
    - The file name matches the sealed-filename convention
      (e.g. ``bootstrap-seed.yaml``, ``org-sealed.yaml``).
    """
    if raw_dict.get("sealed") is True:
        return True
    if path is not None and _SEALED_FILENAME_RE.search(str(path)):
        return True
    return False


def strip_sealed_key(raw_dict: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of *raw_dict* with the top-level ``sealed`` key removed.

    Called by the manifest pre-loader so that the ``sealed`` key does not need
    to be declared in every family's JSON Schema.
    """
    if "sealed" not in raw_dict:
        return raw_dict
    return {k: v for k, v in raw_dict.items() if k != "sealed"}


class CredentialFinding:
    """A single plain-text credential value found in a manifest."""

    __slots__ = ("path", "field_type", "hint")

    def __init__(self, path: str, field_type: str, hint: str = "") -> None:
        self.path = path  # dot-path like "records[0].fields[1].value"
        self.field_type = field_type  # "password", "keypair", "note", etc.
        self.hint = hint  # short human hint for the warning message

    def __repr__(self) -> str:
        return f"CredentialFinding(path={self.path!r}, field_type={self.field_type!r})"


def find_credential_values(raw_dict: dict[str, Any]) -> list[CredentialFinding]:
    """Scan *raw_dict* and return a list of paths that contain explicit credential values.

    Design: treat ALL Keeper record field values as potentially sensitive.
    The scanner walks the manifest structure and reports any non-empty, non-generate
    value found in:

    - PAM user records (``users[*].password``, ``.private_pem_key``, ``.otp``)
    - Nested PAM users inside resources (``resources[*].users[*].password`` etc.)
    - Keeper vault record fields (``records[*].fields[*].value`` for sensitive types)
    - Top-level ``users[*]`` login records (``users[*].password``)

    Values of ``""`` (empty string), ``None``, and records with ``generate: true``
    are skipped - they are commit-safe patterns.
    """
    findings: list[CredentialFinding] = []
    _walk(raw_dict, "", findings)
    return findings


# ── Internal walker ───────────────────────────────────────────────────────────


def _is_empty(value: Any) -> bool:
    return value is None or value == "" or value == []


def _walk(node: Any, path: str, findings: list[CredentialFinding]) -> None:
    if isinstance(node, dict):
        _walk_dict(node, path, findings)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _walk(item, f"{path}[{i}]", findings)


def _node_label_candidates(node: dict[str, Any]) -> list[str]:
    """Return every non-empty string attribute among ``label``, ``name``, and ``key``."""
    candidates: list[str] = []
    for attr in ("label", "name", "key"):
        val = node.get(attr)
        if isinstance(val, str) and val.strip():
            candidates.append(val)
    if not candidates:
        fallback = extract_field_label(node)
        if fallback:
            candidates.append(fallback)
    return candidates


def _walk_dict(node: dict[str, Any], path: str, findings: list[CredentialFinding]) -> None:
    from keeper_manifest.core.credential_refs import CREDENTIAL_REF_KEYS  # noqa: PLC0415
    from keeper_manifest.core.redact import _SECRET_TOKENS_COMPACT  # noqa: PLC0415

    # ── Keeper vault record field: {"type": "password", "value": [...]} ──────
    if "type" in node and "value" in node:
        field_type = str(node.get("type") or "").lower().replace("_", "").replace("-", "")
        secret_tokens = (
            "apikey",
            "accesskey",
            "accesstoken",
            "clientsecret",
            "privatekey",
            "password",
            "passphrase",
            "secret",
            "token",
            "credential",
            "webhook",
            "onetimecode",
            "totp",
            "bearer",
            "signingkey",
            "encryptionkey",
            "recoverycode",
            "backupcode",
            "pincode",
            *_SECRET_TOKENS_COMPACT,
        )
        secret_label = False
        for label in _node_label_candidates(node):
            label_compact = re.sub(r"[^a-z0-9]", "", fold_reserved_marker_key(label))
            label_words = {
                re.sub(r"[^a-z0-9]", "", fold_reserved_marker_key(word))
                for word in re.findall(
                    r"[^\W_]+",
                    re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", label),
                )
            }
            if any(token in label_compact for token in secret_tokens if len(token) >= 4) or bool(
                label_words & {"pw", "pin", "cvv", "cvc", "ssn", "otp"}
            ):
                secret_label = True
                break
        if field_type not in _SAFE_VAULT_FIELD_TYPES or secret_label:
            value = node["value"]
            if not _is_empty(value):
                findings.append(
                    CredentialFinding(
                        path=f"{path}.value",
                        field_type=field_type,
                        hint=(
                            f"Vault field type '{node.get('type')}' contains an explicit value. "
                            "Use generate: true, omit the value, or use a sealed seed manifest."
                        ),
                    )
                )
            # Don't recurse into the value once we've checked it
        # A reference is not a waiver for a simultaneously supplied value.
        # Scan the value first, then skip only the reference notation itself.
        _walk_dict_children(node, path, findings, skip=CREDENTIAL_REF_KEYS)
        return

    # Commander custom fields may use {label, value}, {name, value}, or {key, value}
    # rather than a typed field. Treat secret-looking labels as sensitive even when
    # the type is omitted.
    if "value" in node and any(k in node for k in ("label", "name", "key")):
        val = node["value"]
        custom_secret_tokens = (
            "apikey",
            "accesskey",
            "accesstoken",
            "clientsecret",
            "privatekey",
            "password",
            "passphrase",
            "secret",
            "token",
            "credential",
            "webhook",
            "totp",
            "onetimecode",
        )
        matched_secret_key: str | None = None
        for candidate in _node_label_candidates(node):
            compact = re.sub(r"[^a-z0-9]", "", fold_reserved_marker_key(candidate))
            key_lower = candidate.strip().lower()
            is_policy_scalar = isinstance(val, bool) or (
                isinstance(val, (int, float))
                and (
                    path.startswith("enforcements")
                    or key_lower.startswith(
                        ("allow_", "minimum_", "maximum_", "require_", "restrict_")
                    )
                )
            )
            if not is_policy_scalar and any(token in compact for token in custom_secret_tokens):
                matched_secret_key = candidate
                break
        flagged = False
        if matched_secret_key is not None and not _is_empty(val):
            findings.append(
                CredentialFinding(
                    path=f"{path}.value",
                    field_type="custom",
                    hint=(
                        f"Custom field '{matched_secret_key}' contains an explicit "
                        "secret-looking value."
                    ),
                )
            )
            flagged = True
        _walk_dict_children(node, path, findings, skip={"value"} if flagged else None)
        return

    # PAM connection/configuration models carry provider credentials as scalar
    # properties on the resource itself rather than inside a pamUser record.
    if str(node.get("type") or "").lower() not in ("pamuser", "login"):
        for key, value in node.items():
            if is_scalar_credential(str(key), value):
                findings.append(
                    CredentialFinding(
                        path=f"{path}.{key}",
                        field_type=key,
                        hint=f"PAM configuration field '{key}' contains a plain-text value.",
                    )
                )

    # ── PAM user / login record: check credential keys directly ──────────────
    node_type = str(node.get("type") or "").lower()
    if node_type in ("pamuser", "login"):
        direct_credential_keys = {
            *_PAM_CREDENTIAL_KEYS,
            "generate",
            "password_ksm_ref",
            "password_env_ref",
            "otp_ksm_ref",
            "otp_env_ref",
            "private_key_ksm_ref",
            "private_key_env_ref",
            "private_pem_key_ksm_ref",
            "private_pem_key_env_ref",
        }
        has_direct_credential_shape = any(key in node for key in direct_credential_keys)
        if not has_direct_credential_shape:
            _walk_dict_children(node, path, findings)
            return
        for key in _PAM_CREDENTIAL_KEYS:
            val = node.get(key)
            if not _is_empty(val):
                findings.append(
                    CredentialFinding(
                        path=f"{path}.{key}",
                        field_type=key,
                        hint=(
                            f"PAM user field '{key}' contains a plain-text value. "
                            "For rotated users, omit the field - rotation sets it on first run. "
                            "For non-rotated users, use generate: true or a sealed seed manifest."
                        ),
                    )
                )
        _walk_dict_children(
            node,
            path,
            findings,
            skip=_PAM_CREDENTIAL_KEYS | CREDENTIAL_REF_KEYS | {"generate"},
        )
        return

    _walk_dict_children(node, path, findings)


def _walk_dict_children(
    node: dict[str, Any],
    path: str,
    findings: list[CredentialFinding],
    skip: frozenset[str] | set[str] | None = None,
) -> None:
    for k, v in node.items():
        if skip and k in skip:
            continue
        child_path = f"{path}.{k}" if path else k
        _walk(v, child_path, findings)


# ── Gitignore helpers ─────────────────────────────────────────────────────────

SEALED_GITIGNORE_PATTERNS = (
    "*-seed.yaml",
    "*-seed.yml",
    "*-sealed.yaml",
    "*-sealed.yml",
    "*-secrets.yaml",
    "*-secrets.yml",
    "*-credentials.yaml",
    "*-credentials.yml",
    "*-creds.yaml",
    "*-creds.yml",
)

SEALED_WARNING_HEADER = """\
# ─────────────────────────────────────────────────────────────────────────────
# SEALED MANIFEST - contains plain-text credential values.
#
# This file is a ONE-TIME SEED. Rules:
#   1. NEVER commit this file to git.
#   2. Apply ONCE: keeper-manifest apply --ack-sealed <this-file>
#   3. After apply, DELETE this file or encrypt it at rest (e.g. SOPS/age).
#   4. All other manifests reference these records by uid_ref only.
#
# If you received this file from a colleague, treat it as you would a password.
# ─────────────────────────────────────────────────────────────────────────────
sealed: true
"""
