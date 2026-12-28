"""Credential reference resolution for manifest fields (Tier 2).

Allows manifest authors to write a *reference* to a KSM record or environment
variable instead of embedding a credential value.  The actual secret is fetched
at apply time and never stored in the manifest YAML or git history.

Reference notation
──────────────────

KSM references  (``password_ksm_ref`` / ``value_ksm_ref``)::

    "<record_uid>"                      → field_type = "password"
    "<record_uid>:<field_type>"         → explicit field type
    "<record_uid>:<field_type>:<label>" → disambiguate by custom label

Environment-variable references  (``password_env_ref`` / ``value_env_ref``)::

    "<VAR_NAME>"                        → os.environ["VAR_NAME"]

Manifest fields that trigger resolution
────────────────────────────────────────

PAM user / login records (``pam-environment.v1``):

    password_ksm_ref   →  password
    password_env_ref   →  password
    otp_ksm_ref        →  otp
    otp_env_ref        →  otp

Vault typed fields (``keeper-vault.v1``):

    value_ksm_ref      →  value  (wrapped in a single-element list)
    value_env_ref      →  value  (wrapped in a single-element list)

Plan vs apply behaviour
────────────────────────
* ``plan`` / ``validate`` - refs are **not** resolved.  The reference notation
  is displayed as-is so the plan is safe to read without KSM credentials.
* ``apply`` - :func:`resolve_manifest_credentials` must be called before the
  provider receives the manifest.  It substitutes every ref with the live value.

Usage::

    from keeper_manifest.core.credential_refs import (
        CredentialResolver,
        resolve_manifest_credentials,
    )

    resolver = CredentialResolver()          # auto-discovers KSM config
    resolved = resolve_manifest_credentials(manifest_dict, resolver)
    # resolved is a deep copy - original manifest_dict is unchanged.
"""

from __future__ import annotations

import copy
import os
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from keeper_manifest.core.errors import CapabilityError

# ── Reference parsing ─────────────────────────────────────────────────────────

# All manifest key names whose values are credential references, not values.
# These must be excluded from the credential-leakage scanner in sealed.py.
CREDENTIAL_REF_KEYS: frozenset[str] = frozenset(
    {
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
    }
)

# Target field a ref resolves to (ref_key → manifest_field)
_REF_TARGET: dict[str, str] = {
    "password_ksm_ref": "password",  # nosec B105  # pragma: allowlist secret
    "password_env_ref": "password",  # nosec B105  # pragma: allowlist secret
    "otp_ksm_ref": "otp",
    "otp_env_ref": "otp",
    "private_key_ksm_ref": "private_pem_key",  # pragma: allowlist secret
    "private_key_env_ref": "private_pem_key",  # pragma: allowlist secret
    "private_pem_key_ksm_ref": "private_pem_key",
    "private_pem_key_env_ref": "private_pem_key",
    "value_ksm_ref": "value",
    "value_env_ref": "value",
}

_ENV_PREFIX = re.compile(r"^env:", re.IGNORECASE)


@dataclass(frozen=True)
class KsmRef:
    """Parsed KSM credential reference."""

    uid: str
    field_type: str = "password"
    label: str | None = None

    def notation(self) -> str:
        parts = [self.uid, self.field_type]
        if self.label:
            parts.append(self.label)
        return ":".join(parts)

    def display(self) -> str:
        """Human-readable display string (UID abbreviated for logs)."""
        uid_prefix = self.uid[:8] + "..." if len(self.uid) > 8 else self.uid
        label_part = f":{self.label}" if self.label else ""
        return f"ksm:{uid_prefix}:{self.field_type}{label_part}"


@dataclass(frozen=True)
class EnvRef:
    """Parsed environment-variable credential reference."""

    var_name: str

    def notation(self) -> str:
        return self.var_name

    def display(self) -> str:
        return f"env:{self.var_name}"


CredentialRef = KsmRef | EnvRef


_SENSITIVE_ENV_PREFIXES: tuple[str, ...] = (
    "KEEPER_",
    "KSM_",
    "GITHUB_",
    "GH_",
    "AWS_",
    "AZURE_",
    "ARM_",
    "GOOGLE_",
    "GCP_",
    "OPENAI_",
    "ANTHROPIC_",
    "SSH_",
    "SLACK_",
    "SERVICENOW_",
    "TF_VAR_",
    "VAULT_",
    "GITLAB_",
    "DATABASE_URL",
    "STRIPE_",
)


_ENV_VAR_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")

# Purpose-specific allowlist for CNAPP client secret environment variables.
CNAPP_SECRET_ENV_ALLOWLIST: frozenset[str] = frozenset({"KEEPER_CNAPP_CLIENT_SECRET"})
CNAPP_SECRET_ENV_PATTERN: re.Pattern[str] = re.compile(r"^KEEPER_CNAPP_[A-Z0-9_]+$")


def _env_var_allowed(
    var_name: str,
    *,
    allowed_exact: frozenset[str] = frozenset(),
    allowed_pattern: re.Pattern[str] | None = None,
    require_allowlist: bool = False,
) -> bool:
    if require_allowlist or allowed_pattern is not None:
        if var_name in allowed_exact:
            return True
        return allowed_pattern is not None and bool(allowed_pattern.fullmatch(var_name))
    upper = var_name.upper()
    if upper in {item.upper() for item in allowed_exact}:
        return True
    if not any(upper.startswith(prefix) for prefix in _SENSITIVE_ENV_PREFIXES):
        return True
    raw_allowed = os.environ.get("KEEPER_MANIFEST_ALLOWED_ENV_PREFIXES", "")
    allowed_prefixes = tuple(
        item.strip().upper() for item in raw_allowed.split(",") if item.strip()
    )
    return any(upper.startswith(prefix) for prefix in allowed_prefixes)


def validate_allowed_env_var(
    var_name: str,
    *,
    allowed_exact: frozenset[str] = frozenset(),
    allowed_pattern: re.Pattern[str] | None = None,
    require_allowlist: bool = False,
    label: str = "environment variable",
) -> str:
    """Validate an untrusted/manifest-supplied env var name against syntax and allowlist rules."""
    if not isinstance(var_name, str):
        raise CapabilityError(reason=f"Invalid {label} name: expected string")
    cleaned = var_name.strip()
    if not cleaned or not _ENV_VAR_NAME_RE.fullmatch(cleaned):
        raise CapabilityError(reason=f"Invalid {label} name: {var_name!r}")
    if not _env_var_allowed(
        cleaned,
        allowed_exact=allowed_exact,
        allowed_pattern=allowed_pattern,
        require_allowlist=require_allowlist,
    ):
        if require_allowlist or allowed_pattern is not None:
            raise CapabilityError(
                reason=f"{label} {cleaned!r} is not in the purpose-specific allowlist",
                next_action="use a variable name permitted by the allowlist for this field",
            )
        raise CapabilityError(
            reason=f"{label} {cleaned!r} uses a restricted sensitive prefix",
            next_action=(
                "use a non-reserved env var name, switch to a KSM ref, "
                "or opt in explicitly via KEEPER_MANIFEST_ALLOWED_ENV_PREFIXES"
            ),
        )
    return cleaned


def read_allowed_env_var(
    var_name: str,
    *,
    allowed_exact: frozenset[str] = frozenset(),
    allowed_pattern: re.Pattern[str] | None = None,
    require_allowlist: bool = False,
    default: str | None = None,
    label: str = "environment variable",
) -> str | None:
    """Validate *var_name* via :func:`validate_allowed_env_var` and return its ambient value."""
    validated = validate_allowed_env_var(
        var_name,
        allowed_exact=allowed_exact,
        allowed_pattern=allowed_pattern,
        require_allowlist=require_allowlist,
        label=label,
    )
    return os.environ.get(validated, default)


@dataclass(frozen=True)
class ResolutionPolicy:
    """Source permissions and caller purpose for one resolution operation."""

    purpose: str = "direct-resolution"
    allowed_sources: frozenset[str] = frozenset({"env", "ksm"})

    def __post_init__(self) -> None:
        object.__setattr__(self, "allowed_sources", frozenset(self.allowed_sources))
        if not self.allowed_sources <= {"env", "ksm"}:
            raise ValueError("unknown credential source kind")

    def check(self, ref: CredentialRef) -> None:
        source = "env" if isinstance(ref, EnvRef) else "ksm"
        if source not in self.allowed_sources:
            raise CapabilityError(reason=f"credential source {source!r} denied for {self.purpose}")


@dataclass
class _ResolutionOperation:
    resolver: CredentialResolver
    policy: ResolutionPolicy
    store: Any = None
    records: dict[str, Any] | None = None


_RESOLUTION_OPERATION: ContextVar[_ResolutionOperation | None] = ContextVar(
    "credential_resolution_operation", default=None
)


def validate_credential_notations(
    notations: Sequence[str], policy: ResolutionPolicy
) -> list[CredentialRef]:
    refs = [parse_ref(notation) for notation in notations]
    for ref in refs:
        policy.check(ref)
    return refs


@contextmanager
def credential_resolution_operation(
    resolver: CredentialResolver, notations: Sequence[str], *, policy: ResolutionPolicy
) -> Iterator[None]:
    refs = validate_credential_notations(notations, policy)
    operation = _ResolutionOperation(resolver, policy)
    token = _RESOLUTION_OPERATION.set(operation)
    try:
        uids = list(dict.fromkeys(ref.uid for ref in refs if isinstance(ref, KsmRef)))
        if (
            uids
            and getattr(resolver.resolve, "__func__", None)
            is CredentialResolver._resolve_implementation
        ):
            from keeper_manifest.secrets.ksm import KsmSecretStore

            store = resolver._ksm_store()
            if (
                isinstance(store, KsmSecretStore)
                and getattr(store.field, "__func__", None) is KsmSecretStore._field_implementation
            ):
                operation.store = store
                try:
                    operation.records = store.get_records(uids)
                except CapabilityError as exc:
                    resolver._scrub_ksm_capability_error(exc)
                    raise
        yield
    finally:
        if operation.records is not None:
            operation.records.clear()
        operation.store = None
        _RESOLUTION_OPERATION.reset(token)


def parse_ref(notation: str) -> CredentialRef:
    """Parse a credential reference notation string.

    Accepted forms::

        "RECORD_UID"                  →  KsmRef(uid, field_type="password")
        "RECORD_UID:field_type"       →  KsmRef(uid, field_type)
        "RECORD_UID:field_type:label" →  KsmRef(uid, field_type, label)
        "VAR_NAME"                    →  EnvRef(var_name)  (if no ':' and looks like env var)

    The heuristic for KSM vs env-var: KSM UIDs are 22-character base64url
    strings; env var names are UPPER_SNAKE_CASE.  When ambiguous, prefer KSM
    unless the notation contains only uppercase letters, digits, and underscores.
    """
    if not isinstance(notation, str):
        raise ValueError("credential ref notation must be a string")
    if not notation or not notation.strip():
        raise ValueError("credential ref notation must not be empty")

    s = notation.strip()

    # env:VAR_NAME explicit prefix
    if _ENV_PREFIX.match(s):
        var = s[4:].strip()
        if not var:
            raise ValueError(f"env: ref missing variable name: {s!r}")
        return EnvRef(var_name=var)

    # Plain env-var heuristic: no colons AND matches UPPER_SNAKE env var pattern
    if ":" not in s and re.fullmatch(r"[A-Z][A-Z0-9_]*", s):
        return EnvRef(var_name=s)

    # KSM: "UID" or "UID:field_type" or "UID:field_type:label"
    parts = s.split(":", 2)
    uid = parts[0].strip()
    field_type = parts[1].strip() if len(parts) > 1 else "password"
    label = parts[2].strip() if len(parts) > 2 else None
    if not uid:
        raise ValueError(f"KSM ref notation has empty UID: {s!r}")
    if not field_type:
        field_type = "password"
    return KsmRef(uid=uid, field_type=field_type, label=label or None)


# ── Resolver ──────────────────────────────────────────────────────────────────


class CredentialResolver:
    """Resolve credential references to actual values.

    KSM client is lazy-initialised on first use.  Pass ``ksm_config_path``
    to override the default config discovery (env vars → ``~/.keeper/ksm-config.json``).

    Example::

        resolver = CredentialResolver()
        value = resolver.resolve(parse_ref("AbCdEf1234567890123456"))
        value = resolver.resolve(parse_ref("AbCdEf1234567890123456:login"))
        value = resolver.resolve(parse_ref("MY_ENV_VAR"))
    """

    def __init__(self, ksm_config_path: str | None = None) -> None:
        self._ksm_config_path = ksm_config_path
        self._store: Any | None = None

    def _known_ksm_secrets(self) -> set[str]:
        from keeper_manifest.secrets.ksm import _ksm_known_secrets

        secrets = _ksm_known_secrets(self._ksm_config_path)
        if self._store is not None and hasattr(self._store, "_known_config_secrets"):
            secrets.update(self._store._known_config_secrets())
        return secrets

    def _scrub_ksm_capability_error(self, exc: CapabilityError) -> None:
        from keeper_manifest.core.redact import redact_command_output, scrub_diagnostic_context

        known = self._known_ksm_secrets()
        exc.reason = redact_command_output(None, exc.reason, extra_secrets=known)
        if exc.next_action:
            exc.next_action = redact_command_output(None, exc.next_action, extra_secrets=known)
        exc.context = scrub_diagnostic_context(exc.context, command=None, extra_secrets=known)

    def _ksm_store(self) -> Any:
        if self._store is None:
            from keeper_manifest.secrets.ksm import KsmSecretStore

            self._store = KsmSecretStore(config_path=self._ksm_config_path)
        return self._store

    def resolve(self, ref: CredentialRef, *, policy: ResolutionPolicy | None = None) -> str:
        """Fetch the actual credential value for *ref*.

        Raises :class:`CapabilityError` (provider-grade) if resolution fails.
        Never returns ``None`` or ``""`` - missing values are an error.
        """
        operation = _RESOLUTION_OPERATION.get()
        if operation is not None and operation.resolver is self:
            operation.policy.check(ref)
        (policy or ResolutionPolicy()).check(ref)
        if isinstance(ref, EnvRef):
            return self._resolve_env(ref)
        if isinstance(ref, KsmRef):
            return self._resolve_ksm(ref)
        raise TypeError(f"unknown ref type: {type(ref)!r}")

    _resolve_implementation = resolve

    def _resolve_env(self, ref: EnvRef) -> str:
        from keeper_manifest.core.boundaries import env_export as km_env_export  # noqa: PLC0415

        value = read_allowed_env_var(ref.var_name, label="environment variable")
        if not value:
            export_hint = km_env_export.render_posix_export_line(
                ref.var_name, "<value>", context="credential env hint"
            )
            raise CapabilityError(
                reason=f"environment variable {ref.var_name!r} is not set or empty",
                next_action=(
                    f"{export_hint} before running apply, or switch to a KSM ref (password_ksm_ref)"
                ),
            )
        return value

    def _resolve_ksm(self, ref: KsmRef) -> str:
        from keeper_manifest.core.redact import redact_command_output

        try:
            store = self._ksm_store()
            operation = _RESOLUTION_OPERATION.get()
            if (
                operation is not None
                and operation.resolver is self
                and operation.store is store
                and operation.records is not None
            ):
                value = store._field_from_record(
                    operation.records[ref.uid], ref.field_type, label=ref.label
                )
            else:
                value = store.field(ref.uid, ref.field_type, label=ref.label)
        except CapabilityError as exc:
            self._scrub_ksm_capability_error(exc)
            raise
        except Exception as exc:
            clean = redact_command_output(
                None,
                str(exc),
                extra_secrets=self._known_ksm_secrets(),
            )
            raise CapabilityError(
                reason=(
                    f"KSM credential resolution failed for {ref.uid[:8]}...: "
                    f"{type(exc).__name__}: {clean}"
                ),
                next_action="check KSM config and application shared-folder permissions",
            ) from exc
        if not value:
            label_hint = f" label={ref.label!r}" if ref.label else ""
            raise CapabilityError(
                reason=(
                    f"KSM record {ref.uid[:8]}... field {ref.field_type!r}{label_hint} is empty"
                ),
                next_action=(
                    "populate the field in Keeper Vault browser, or check the field_type / label"
                ),
            )
        return str(value)

    def list_records(self) -> list[dict[str, Any]]:
        """Return a summary of all records visible to the KSM application.

        Used by ``keeper-manifest ksm-ref list``.  No credential values
        are returned - only UIDs, titles, and available field shapes.
        """
        from keeper_manifest.core.redact import redact_command_output

        try:
            store = self._ksm_store()
            records = store.client().get_secrets()
        except CapabilityError as exc:
            self._scrub_ksm_capability_error(exc)
            raise
        except Exception as exc:
            clean = redact_command_output(
                None,
                str(exc),
                extra_secrets=self._known_ksm_secrets(),
            )
            raise CapabilityError(
                reason=f"KSM list failed: {clean}",
                next_action="check KSM config and application permissions",
            ) from exc
        rows = []
        for rec in records or []:
            fields_info = []
            for entry in rec.dict.get("fields") or []:
                ftype = entry.get("type") or ""
                flabel = entry.get("label") or ""
                has_value = bool(entry.get("value"))
                fields_info.append(
                    {
                        "type": ftype,
                        "label": flabel,
                        "has_value": has_value,
                        "notation": f"{rec.uid}:{ftype}" + (f":{flabel}" if flabel else ""),
                    }
                )
            rows.append(
                {
                    "uid": rec.uid,
                    "uid_prefix": rec.uid[:8] + "...",
                    "title": rec.title or "",
                    "fields": fields_info,
                }
            )
        return rows


# ── Manifest walker ───────────────────────────────────────────────────────────

# Keys on a dict that hold a ref whose target should live on the same dict.
_SIBLING_REF_KEYS: tuple[str, ...] = (
    "password_ksm_ref",
    "password_env_ref",
    "otp_ksm_ref",
    "otp_env_ref",
    "private_key_ksm_ref",
    "private_key_env_ref",
    "private_pem_key_ksm_ref",
    "private_pem_key_env_ref",
)

# Keys on a vault typed-field dict that point to the `value` array.
_VALUE_REF_KEYS: tuple[str, ...] = ("value_ksm_ref", "value_env_ref")


def has_credential_refs(manifest_dict: dict[str, Any]) -> bool:
    """Return True if the manifest contains any credential reference keys."""
    return bool(_collect_refs(manifest_dict))


def describe_refs(manifest_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Return a list of ``{path, ref_key, notation, parsed}`` for all refs found.

    Used by ``plan`` output and ``ksm-ref scan`` to annotate what will be resolved.
    """
    return _collect_refs(manifest_dict)


def resolve_manifest_credentials(
    manifest_dict: dict[str, Any],
    resolver: CredentialResolver,
    *,
    policy: ResolutionPolicy | None = None,
) -> dict[str, Any]:
    """Return a deep copy of *manifest_dict* with all credential refs resolved.

    Resolves in place on the copy.  Original is untouched.
    Raises :class:`CapabilityError` on the first resolution failure.
    """
    notations = [entry["notation"] for entry in _collect_refs(manifest_dict)]
    with credential_resolution_operation(
        resolver, notations, policy=policy or ResolutionPolicy(purpose="manifest-apply")
    ):
        result = copy.deepcopy(manifest_dict)
        _resolve_node(result, resolver, "")
        return result


# ── Internal helpers ──────────────────────────────────────────────────────────


def _collect_refs(node: Any, path: str = "") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if isinstance(node, dict):
        for ref_key in (*_SIBLING_REF_KEYS, *_VALUE_REF_KEYS):
            if ref_key in node:
                notation = node[ref_key]
                parse_ref(notation)
                findings.append(
                    {
                        "path": f"{path}.{ref_key}" if path else ref_key,
                        "ref_key": ref_key,
                        "target": _REF_TARGET.get(
                            ref_key, ref_key.replace("_ksm_ref", "").replace("_env_ref", "")
                        ),
                        "notation": notation,
                    }
                )
        for k, v in node.items():
            if k not in CREDENTIAL_REF_KEYS:
                child_path = f"{path}.{k}" if path else k
                findings.extend(_collect_refs(v, child_path))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            findings.extend(_collect_refs(item, f"{path}[{i}]"))
    return findings


def _resolve_node(node: Any, resolver: CredentialResolver, path: str) -> None:
    if isinstance(node, dict):
        _resolve_dict(node, resolver, path)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _resolve_node(item, resolver, f"{path}[{i}]")


def _resolve_dict(d: dict[str, Any], resolver: CredentialResolver, path: str) -> None:
    # Sibling refs: resolved value replaces the target key on the same dict
    for ref_key in _SIBLING_REF_KEYS:
        if ref_key not in d:
            continue
        notation = d.pop(ref_key)
        target = _REF_TARGET[ref_key]
        ref = parse_ref(notation)
        d[target] = resolver.resolve(ref)
        # Remove generate: true - the ref supersedes it and it's now misleading
        if ref_key in ("password_ksm_ref", "password_env_ref"):
            d.pop("generate", None)

    # Value refs on vault typed fields
    for ref_key in _VALUE_REF_KEYS:
        if ref_key not in d:
            continue
        notation = d.pop(ref_key)
        ref = parse_ref(notation)
        field_type = str(d.get("type") or "").strip().casefold()
        from keeper_manifest.core.redact import is_secret_field_type, is_secret_key

        if not is_secret_field_type(field_type):
            outer_secret_label = any(
                isinstance(d.get(lk), str) and is_secret_key(d[lk])
                for lk in ("label", "name", "key")
            )
            ref_secret_label = (
                isinstance(ref, KsmRef) and isinstance(ref.label, str) and is_secret_key(ref.label)
            )
            if not outer_secret_label and not ref_secret_label:
                raise CapabilityError(
                    reason=(
                        f"{ref_key} is not allowed on non-secret field type "
                        f"{field_type!r} at {path or 'root'} without a secret label"
                    ),
                    next_action=(
                        "use a secret field type (e.g. password/secret) or attach a "
                        "secret-labelled field label so plan output remains redacted"
                    ),
                )
        resolved = resolver.resolve(ref)
        d["value"] = [resolved]

    # Recurse into children
    for k, v in d.items():
        if k in CREDENTIAL_REF_KEYS:
            continue
        child_path = f"{path}.{k}" if path else k
        _resolve_node(v, resolver, child_path)


# ── Title-similarity matcher (used by ksm-ref inject) ────────────────────────


def _normalize_title(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def score_title_match(manifest_title: str, ksm_title: str) -> float:
    """Return 0-1 similarity score between two record titles.

    Uses simple substring containment plus token overlap.  Good enough
    for the inject workflow; not a fuzzy-match library dependency.
    """
    a = _normalize_title(manifest_title)
    b = _normalize_title(ksm_title)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    if a in b or b in a:
        return 0.8
    # token overlap
    tokens_a = set(re.findall(r"[a-z0-9]{3,}", a))
    tokens_b = set(re.findall(r"[a-z0-9]{3,}", b))
    if not tokens_a or not tokens_b:
        return 0.0
    overlap = len(tokens_a & tokens_b) / max(len(tokens_a), len(tokens_b))
    return overlap


# ── Manifest-field scanner (used by ksm-ref scan + inject) ──────────────────


@dataclass
class ManifestCredentialField:
    """A credential field in a manifest that could be backed by a KSM ref."""

    path: str  # dot-path in the manifest
    uid_ref: str  # the uid_ref of the enclosing record
    title: str  # the title of the enclosing record
    current_pattern: str  # "generate", "empty", "plain", "ksm_ref", "env_ref"
    ref_key: str  # which ref key to inject (e.g. "password_ksm_ref")
    current_ref: str = ""  # existing ref notation if already linked


def scan_manifest_credential_fields(manifest_dict: dict[str, Any]) -> list[ManifestCredentialField]:
    """Find all credential fields in a manifest and describe their current state.

    Returns one entry per credential field, indicating whether it:
    - is already backed by a KSM ref
    - uses ``generate: true``
    - is empty
    - contains a plain value (potential security issue)
    """
    fields: list[ManifestCredentialField] = []
    _scan_for_cred_fields(manifest_dict, "", fields)
    return fields


def _scan_for_cred_fields(
    node: Any,
    path: str,
    results: list[ManifestCredentialField],
) -> None:
    if isinstance(node, dict):
        _scan_dict_for_cred_fields(node, path, results)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _scan_for_cred_fields(item, f"{path}[{i}]", results)


_SAFE_VAULT_FIELD_TYPES_FOR_SCAN: frozenset[str] = frozenset(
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


def _scan_dict_for_cred_fields(
    d: dict[str, Any],
    path: str,
    results: list[ManifestCredentialField],
) -> None:
    node_type = str(d.get("type") or "").lower()
    uid_ref = str(d.get("uid_ref") or "")
    title = str(d.get("title") or uid_ref or path.rsplit(".", 1)[-1])

    # PAM user / login records
    if node_type in ("pamuser", "login"):
        _add_pam_cred_field(d, path, uid_ref, title, "password", "password_ksm_ref", results)
        if node_type == "pamuser":
            _add_pam_cred_field(d, path, uid_ref, title, "otp", "otp_ksm_ref", results)
        return

    # Vault typed field: {"type": "...", "value": [...]}
    if "type" in d and ("value" in d or "value_ksm_ref" in d or "value_env_ref" in d):
        ft = node_type.replace("_", "").replace("-", "")
        if ft not in _SAFE_VAULT_FIELD_TYPES_FOR_SCAN:
            _add_vault_cred_field(d, path, uid_ref, title, results)
        return

    for k, v in d.items():
        _scan_for_cred_fields(v, f"{path}.{k}" if path else k, results)


def _add_pam_cred_field(
    d: dict,
    path: str,
    uid_ref: str,
    title: str,
    field_name: str,
    ref_key: str,
    results: list,
) -> None:
    existing_ksm = d.get(ref_key, "")
    existing_env = d.get(field_name.replace("password", "password_env") + "_ref", "")
    existing_ref = existing_ksm or existing_env

    if existing_ref:
        pattern = "ksm_ref" if existing_ksm else "env_ref"
    elif d.get("generate"):
        pattern = "generate"
    elif not d.get(field_name):
        pattern = "empty"
        if "rotation_settings" in d:
            return  # rotation handles it - not a candidate for KSM ref
    else:
        pattern = "plain"

    results.append(
        ManifestCredentialField(
            path=f"{path}.{field_name}",
            uid_ref=uid_ref,
            title=title,
            current_pattern=pattern,
            ref_key=ref_key,
            current_ref=str(existing_ref),
        )
    )


def _add_vault_cred_field(
    d: dict,
    path: str,
    uid_ref: str,
    title: str,
    results: list,
) -> None:
    ksm_ref = d.get("value_ksm_ref", "")
    env_ref = d.get("value_env_ref", "")
    existing_ref = ksm_ref or env_ref

    value = d.get("value") or []
    if existing_ref:
        pattern = "ksm_ref" if ksm_ref else "env_ref"
    elif not value or value == []:
        pattern = "empty"
    else:
        pattern = "plain"

    label = d.get("label") or ""
    field_label = f"{d.get('type', 'field')}{'/' + label if label else ''}"

    results.append(
        ManifestCredentialField(
            path=f"{path}.value",
            uid_ref=uid_ref,
            title=f"{title} [{field_label}]",
            current_pattern=pattern,
            ref_key="value_ksm_ref",
            current_ref=str(existing_ref),
        )
    )


# ── Manifest writer (used by ksm-ref inject) ─────────────────────────────────


def inject_ref_into_manifest(
    manifest_dict: dict[str, Any],
    *,
    uid_ref: str,
    ref_key: str,
    notation: str,
    field_type: str = "password",
) -> dict[str, Any]:
    """Return a deep copy with a credential ref injected at the specified uid_ref.

    Removes the plain ``password`` / ``value`` field (if present) when injecting
    the ref, and removes ``generate: true`` (since a ref supersedes it).
    """
    result = copy.deepcopy(manifest_dict)
    _inject_into_node(
        result, uid_ref=uid_ref, ref_key=ref_key, notation=notation, field_type=field_type
    )
    return result


def _inject_into_node(
    node: Any,
    uid_ref: str,
    ref_key: str,
    notation: str,
    field_type: str,
) -> bool:
    """Return True if injection happened."""
    if isinstance(node, dict):
        if node.get("uid_ref") == uid_ref:
            node[ref_key] = notation
            # Remove superseded fields
            target = _REF_TARGET.get(ref_key, "")
            if target and target in node:
                del node[target]
            if "generate" in node and ref_key in ("password_ksm_ref", "password_env_ref"):
                del node["generate"]
            return True
        for v in node.values():
            if _inject_into_node(
                v, uid_ref=uid_ref, ref_key=ref_key, notation=notation, field_type=field_type
            ):
                return True
    elif isinstance(node, list):
        for item in node:
            if _inject_into_node(
                item, uid_ref=uid_ref, ref_key=ref_key, notation=notation, field_type=field_type
            ):
                return True
    return False
