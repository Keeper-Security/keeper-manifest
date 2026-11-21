"""Agent identity broker - capability 2.

This module turns a declarative ``ai-token.v1`` manifest into a short-lived
process-scoped credential injection and executes the child process with it.

The public entry-point is :func:`run_agent_identity`.  All sub-steps are
broken out as private functions so unit tests can exercise them in isolation
without a real KSM or subprocess.

Design decisions
----------------
- ``os.execvpe`` replaces the current process.  The audit record is therefore
  written *before* exec with ``exit_code: null`` and ``duration_seconds: null``
  (see ``docs/KEEPER_MANIFEST_RUN.md`` for the full rationale).
- Credential acquisition is delegated to ``keeper_manifest.cli._run.acquire`` which
  accepts a ``_acquire_fn`` test seam.
- The ``--dry-run`` flag resolves and validates the manifest, prints the
  resolved identity block, then exits without acquiring credentials or
  executing anything.
"""

from __future__ import annotations

import hashlib
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.models_ai_token import AiCapabilityToken, AiTokenManifestV1
from keeper_manifest.core.redact import _redact_argv, _redact_string
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    read_text_limited,
    yaml_loads_limited,
)

# ---------------------------------------------------------------------------
# Public data types
# ---------------------------------------------------------------------------


@dataclass
class BrokerOptions:
    """All user-supplied options for a single ``keeper-manifest run`` invocation."""

    identity_id: str
    child_argv: list[str]
    manifest_path: Path | None = None
    max_seconds: int | None = None
    dry_run: bool = False
    audit_sink: str | None = None


@dataclass
class ResolvedIdentity:
    """Outcome of manifest resolution + validation, ready for credential acquisition."""

    token: AiCapabilityToken
    manifest_sha256: str
    manifest_path: Path
    scope_uids: list[str] = field(default_factory=list)
    expires_at: str | None = None
    bound_principal: str | None = None
    effective_ttl: int = 900


# ---------------------------------------------------------------------------
# Public entry-point
# ---------------------------------------------------------------------------


def run_agent_identity(
    opts: BrokerOptions,
    *,
    _acquire_fn: Callable[..., dict[str, str]] | None = None,
    _exec_fn: Callable[[list[str], dict[str, str]], None] | None = None,
    _base_env: dict[str, str] | None = None,
    _on_secrets_acquired: Callable[[tuple[str, ...]], None] | None = None,
) -> None:
    """Orchestrate resolve -> acquire -> pre-exec audit -> build_child_env -> exec_child.

    Parameters
    ----------
    opts:
        User-supplied options from the CLI.
    _acquire_fn:
        Test seam for credential acquisition.  Production code must NEVER pass
        this; it is None by default so the real acquisition path is used.
    _exec_fn:
        Test seam for child-process execution.  Production code must NEVER pass
        this; it is None by default so ``exec_child.exec_child`` is called.
    _base_env:
        Test seam for the base environment.  Defaults to ``os.environ``.
    _on_secrets_acquired:
        Optional callback notified immediately after acquisition with the
        provenance-bounded secret values so CLI error handlers can scrub
        downstream exceptions before writing to stderr.
    """
    resolved = _resolve_and_validate(opts)

    if opts.dry_run:
        _print_dry_run(opts, resolved)
        sys.exit(0)

    # 1. Acquire credential
    from keeper_manifest.cli._run.acquire import AcquiredCredentials, acquire_credential

    credential_vars = acquire_credential(
        scope_uids=resolved.scope_uids,
        identity_id=opts.identity_id,
        ttl_seconds=resolved.effective_ttl,
        _acquire_fn=_acquire_fn,
    )
    acquired = AcquiredCredentials.from_credential_vars(credential_vars)
    if _on_secrets_acquired is not None:
        _on_secrets_acquired(acquired.acquired_secret_values)

    # 2. Write pre-exec intent audit record (fail-closed when explicit --audit-sink is set)
    from keeper_manifest.cli._run.audit import build_audit_record, write_audit_record

    audit_record = build_audit_record(
        identity_id=opts.identity_id,
        manifest_sha256=resolved.manifest_sha256,
        bound_principal=resolved.bound_principal,
        scope_resolved=resolved.scope_uids,
        expires_at=resolved.expires_at,
        child_argv=opts.child_argv,
        extra_secrets=acquired.acquired_secret_values,
    )
    write_audit_record(
        audit_record,
        sink=opts.audit_sink,
        extra_secrets=acquired.acquired_secret_values,
    )

    # 3. Build sanitized child env after durable pre-exec audit succeeds
    from keeper_manifest.cli._run.inject import build_child_env

    child_env = build_child_env(acquired.credential_vars, base_env=_base_env)

    # 4. Replace process image (or invoke test seam)
    if _exec_fn is not None:
        _exec_fn(opts.child_argv, child_env)
        return

    from keeper_manifest.cli._run.exec_child import exec_child

    exec_child(
        opts.child_argv,
        child_env,
        extra_secrets=acquired.acquired_secret_values,
    )


# ---------------------------------------------------------------------------
# Manifest resolution
# ---------------------------------------------------------------------------


def _resolve_and_validate(opts: BrokerOptions) -> ResolvedIdentity:
    """Find, load, and validate the manifest; return a ResolvedIdentity."""
    manifest_path = _find_manifest(opts.identity_id, explicit=opts.manifest_path)
    try:
        manifest_text = read_text_limited(
            manifest_path,
            max_bytes=1 * 1024 * 1024,
            label="ai-token manifest",
            limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        )
    except ResourceLimitError as exc:
        raise CapabilityError(
            reason=f"ai-token manifest {manifest_path} failed resource check: {exc}",
            next_action="provide a regular file <= 1 MiB for --manifest",
        ) from exc
    manifest_sha = hashlib.sha256(manifest_text.encode()).hexdigest()

    try:
        ai_manifest = _load_ai_token_manifest(manifest_path)
    except ResourceLimitError as exc:
        raise CapabilityError(
            reason=f"ai-token manifest {manifest_path} failed resource check: {exc}",
            next_action="ensure --manifest conforms to size and parse depth limits",
        ) from exc
    token = _find_token(ai_manifest, identity_id=opts.identity_id)

    scope_uids = [b.uid_ref for b in token.resources]
    effective_ttl = token.ttl_seconds
    if opts.max_seconds is not None:
        if opts.max_seconds < 1:
            raise CapabilityError(
                reason=f"--max-seconds {opts.max_seconds} is not a valid TTL (must be ≥ 1)",
                next_action="provide a positive integer for --max-seconds",
            )
        if opts.max_seconds > token.ttl_seconds:
            raise CapabilityError(
                reason=(
                    f"--max-seconds {opts.max_seconds} exceeds manifest ttl_seconds "
                    f"{token.ttl_seconds} for identity {opts.identity_id!r}"
                ),
                next_action=(
                    "lower --max-seconds to be ≤ the manifest ttl_seconds, "
                    "or remove --max-seconds to use the manifest value"
                ),
            )
        effective_ttl = opts.max_seconds

    return ResolvedIdentity(
        token=token,
        manifest_sha256=manifest_sha,
        manifest_path=manifest_path,
        scope_uids=scope_uids,
        effective_ttl=effective_ttl,
        bound_principal=token.agent_uid_ref,
    )


_MANIFEST_SEARCH_DIRS = [
    Path("."),
    Path("examples/agent-kit"),
    Path.home() / ".config/keeper-manifest",
    Path.home() / ".config" / "keeper_manifest",
]

_MANIFEST_SUFFIXES = [".yaml", ".yml", ".json"]


def _search_dir_has_symlink(search_dir: Path) -> bool:
    """Return True when *search_dir* or a relative/home-subpath prefix is a symlink.

    Avoids walking above CWD or ``Path.home()`` so OS-managed root symlinks
    (such as ``/var -> /private/var`` on macOS) do not trigger false positives.
    """
    if search_dir.is_symlink():
        return True
    if not search_dir.is_absolute():
        parts = search_dir.parts
        for idx in range(1, len(parts) + 1):
            prefix = Path(*parts[:idx])
            if prefix != Path(".") and prefix.is_symlink():
                return True
        return False

    try:
        home = Path.home()
        rel_to_home = search_dir.relative_to(home)
    except ValueError:
        return search_dir.is_symlink()

    cur = home
    if cur.is_symlink():
        return True
    for part in rel_to_home.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _manifest_matches_identity(manifest: AiTokenManifestV1, identity_id: str) -> bool:
    """Return True when *manifest* defines or names *identity_id*."""
    if any(tok.name == identity_id for tok in manifest.tokens):
        return True
    return manifest.name == identity_id


def _find_manifest(identity_id: str, *, explicit: Path | None) -> Path:
    """Return the Path to the manifest file.

    If ``explicit`` is given and exists, return it directly.  Otherwise
    search the standard discovery directories fail-closed: refusing
    symlinked search directories, symlinked manifest candidates, oversized
    files (>1 MiB), and ambiguous duplicate identity matches across search
    paths.
    """
    if explicit is not None:
        if explicit.is_symlink():
            raise CapabilityError(
                reason=f"refusing symlinked manifest path: {explicit}",
                next_action="pass a regular non-symlink file path to --manifest",
            )
        if not explicit.is_file():
            raise CapabilityError(
                reason=f"manifest not found at explicit path: {explicit}",
                next_action="check --manifest path is correct",
            )
        return explicit

    matched_manifests: list[Path] = []
    stem_candidates: list[Path] = []
    seen_resolved: set[Path] = set()

    for search_dir in _MANIFEST_SEARCH_DIRS:
        if _search_dir_has_symlink(search_dir):
            raise CapabilityError(
                reason=f"refusing symlinked manifest search directory: {search_dir}",
                next_action=(
                    "pass --manifest PATH explicitly or replace the symlinked "
                    "search directory with a regular directory"
                ),
            )
        if not search_dir.is_dir():
            continue

        for suffix in _MANIFEST_SUFFIXES:
            for candidate in sorted(search_dir.glob(f"*{suffix}")):
                if candidate.is_symlink():
                    raise CapabilityError(
                        reason=(
                            f"refusing symlinked manifest file during implicit discovery: "
                            f"{candidate}"
                        ),
                        next_action=(
                            "pass --manifest PATH explicitly or replace the symlink "
                            "with a regular file"
                        ),
                    )
                if not candidate.is_file():
                    continue

                resolved_candidate = candidate.resolve()
                if resolved_candidate in seen_resolved:
                    continue
                seen_resolved.add(resolved_candidate)

                try:
                    manifest = _load_ai_token_manifest(candidate)
                except ResourceLimitError as exc:
                    raise CapabilityError(
                        reason=(f"manifest candidate {candidate} exceeds resource limit: {exc}"),
                        next_action=(
                            "shrink or remove oversized YAML/JSON files in implicit "
                            "search directories, or pass --manifest PATH explicitly"
                        ),
                    ) from exc
                except Exception:  # noqa: BLE001
                    if identity_id in candidate.stem:
                        stem_candidates.append(candidate)
                    continue

                if _manifest_matches_identity(manifest, identity_id):
                    matched_manifests.append(candidate)
                elif identity_id in candidate.stem:
                    stem_candidates.append(candidate)

    if len(matched_manifests) == 1:
        return matched_manifests[0]

    if len(matched_manifests) > 1:
        paths = ", ".join(str(c) for c in matched_manifests)
        raise CapabilityError(
            reason=f"ambiguous manifest discovery for identity {identity_id!r}: {paths}",
            next_action="use --manifest PATH to select the correct manifest explicitly",
        )

    if len(stem_candidates) > 1:
        paths = ", ".join(str(c) for c in stem_candidates)
        raise CapabilityError(
            reason=f"ambiguous manifest discovery for identity {identity_id!r}: {paths}",
            next_action="use --manifest PATH to select the correct manifest explicitly",
        )

    if len(stem_candidates) == 1:
        return stem_candidates[0]

    raise CapabilityError(
        reason=f"no ai-token.v1 manifest found for identity {identity_id!r}",
        next_action=(
            "pass --manifest PATH to specify the manifest file, or place "
            f"a manifest named *{identity_id}*.yaml in the current directory "
            "or ~/.config/keeper-manifest/"
        ),
    )


def _quick_name_from_file(path: Path) -> str:
    """Extract the top-level ``name`` field from a YAML/JSON file cheaply."""
    import json

    suffix = path.suffix.lower()
    text = read_text_limited(
        path,
        max_bytes=1 * 1024 * 1024,
        label="manifest discovery candidate",
        limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
    )
    if suffix == ".json":
        doc = json.loads(text)
    else:
        try:
            doc = yaml_loads_limited(
                text,
                max_bytes=1_048_576,
                max_depth=64,
                label="agent manifest",
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
        except ImportError:
            import json as _json

            doc = _json.loads(text)
    if isinstance(doc, dict):
        return str(doc.get("name", ""))
    return ""


def _load_ai_token_manifest(path: Path) -> AiTokenManifestV1:
    """Load and type-validate an ai-token.v1 manifest from a file."""
    import json

    suffix = path.suffix.lower()
    text = read_text_limited(
        path,
        max_bytes=1 * 1024 * 1024,
        label="ai-token manifest",
        limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
    )

    if suffix == ".json":
        doc: Any = json.loads(text)
    else:
        try:
            doc = yaml_loads_limited(
                text,
                max_bytes=1_048_576,
                max_depth=64,
                label="agent manifest",
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
        except ImportError:
            doc = json.loads(text)

    if not isinstance(doc, dict):
        raise SchemaError(
            reason=f"manifest at {path} is not a mapping",
            next_action="ensure the file is a valid YAML or JSON object",
        )

    family = doc.get("schema", "")
    if family != "ai-token.v1":
        raise CapabilityError(
            reason=f"manifest at {path} has schema {family!r}; expected 'ai-token.v1'",
            next_action="provide an ai-token.v1 manifest or use --manifest to specify the correct file",
        )

    try:
        return AiTokenManifestV1.model_validate(doc)
    except Exception as exc:
        raise SchemaError(
            reason=f"ai-token.v1 manifest validation failed in {path}: {exc}",
            next_action="fix the reported fields and retry",
        ) from exc


def _find_token(manifest: AiTokenManifestV1, *, identity_id: str) -> AiCapabilityToken:
    """Return the AiCapabilityToken matching ``identity_id``.

    Matching rules (first match wins):
    1. A token whose ``name`` equals ``identity_id``.
    2. If the manifest has exactly one token and the manifest ``name`` equals
       ``identity_id``, return that single token.
    """
    for token in manifest.tokens:
        if token.name == identity_id:
            return token

    if len(manifest.tokens) == 1 and manifest.name == identity_id:
        return manifest.tokens[0]

    if not manifest.tokens:
        raise CapabilityError(
            reason=f"manifest {manifest.name!r} has no tokens",
            next_action="add at least one token block to the ai-token.v1 manifest",
        )

    available = ", ".join(t.name for t in manifest.tokens)
    raise CapabilityError(
        reason=(
            f"identity {identity_id!r} not found in manifest {manifest.name!r}. "
            f"Available token names: {available}"
        ),
        next_action=(
            "set --identity to one of the available token names, "
            "or check the manifest name field matches your identity ID"
        ),
    )


# ---------------------------------------------------------------------------
# Dry-run output
# ---------------------------------------------------------------------------


def _print_dry_run(opts: BrokerOptions, resolved: ResolvedIdentity) -> None:
    """Print the resolved identity block to stdout (no credentials acquired)."""
    import json

    block = {
        "dry_run": True,
        "identity_id": opts.identity_id,
        "manifest_path": str(resolved.manifest_path),
        "manifest_sha256": resolved.manifest_sha256[:16] + "…",
        "token_name": resolved.token.name,
        "bound_principal": resolved.bound_principal,
        "scope_resolved": resolved.scope_uids,
        "effective_ttl_seconds": resolved.effective_ttl,
        "child_argv": _redact_argv(opts.child_argv),
        "audit_sink": _redact_string(opts.audit_sink or "") or None,
        "note": "No credentials acquired. No child process executed.",
    }
    sys.stdout.write(json.dumps(block, indent=2) + "\n")
