"""Credential-safety helpers shared by CLI command paths."""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from keeper_manifest.core.manifest_loader import _max_manifest_bytes, _parse
from keeper_manifest.core.resource_limits import expanded_node_count, read_text_limited

_MAX_MANIFEST_BYTES = 10 * 1024 * 1024


def _read_credential_manifest(manifest_path: Path) -> Any:
    raw = read_text_limited(
        manifest_path,
        max_bytes=min(_MAX_MANIFEST_BYTES, _max_manifest_bytes()),
        label="manifest",
        limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
    )
    document = _parse(raw, manifest_path.suffix)
    expanded_node_count(document)
    return document or {}


def scan_credential_leakage(manifest_path: Path) -> tuple[bool, list[Any]]:
    """Return sealed status and plain-text credential findings for a manifest."""
    from keeper_manifest.core.sealed import find_credential_values, is_sealed

    raw = _read_credential_manifest(manifest_path)
    if not isinstance(raw, dict):
        return False, []
    return is_sealed(raw, manifest_path), find_credential_values(raw)


def enforce_plaintext_credentials_allowed(
    runtime: ModuleType,
    manifest_path: Path,
    *,
    allow_plaintext_credentials: bool = False,
    quiet: bool = False,
) -> bool:
    """Fail closed for unsealed manifests with plain-text credentials."""
    try:
        sealed, findings = runtime._scan_credential_leakage(manifest_path)
    except Exception as exc:  # noqa: BLE001
        raise runtime.CapabilityError(
            reason="plaintext credential scan failed",
            next_action=(
                "fix the manifest so it can be scanned, or pass "
                "--allow-plaintext-credentials only after manual review"
            ),
            context={"error_type": type(exc).__name__},
        ) from exc
    if not findings:
        return sealed
    if not quiet:
        runtime._emit_credential_leakage_warning(manifest_path, sealed=sealed, findings=findings)
    if sealed or allow_plaintext_credentials:
        return sealed
    raise runtime.CapabilityError(
        reason=(
            "Manifest contains plaintext credentials. Seal the manifest with "
            "`keeper-manifest seal` or pass --allow-plaintext-credentials to override"
        ),
        next_action=(
            "use generate, KSM/env refs, sealed seed flow, or rerun with "
            "--allow-plaintext-credentials after explicit review"
        ),
        context={"finding_count": len(findings)},
    )


def warn_credential_leakage(
    runtime: ModuleType,
    manifest_path: Path,
    *,
    quiet: bool = False,
) -> bool:
    """Scan for plain-text credential values and emit non-fatal warnings."""
    try:
        sealed, findings = runtime._scan_credential_leakage(manifest_path)
        if not findings:
            return sealed
        if quiet:
            return sealed
        runtime._emit_credential_leakage_warning(manifest_path, sealed=sealed, findings=findings)
        return sealed
    except Exception:  # noqa: BLE001 - warning path must not crash command
        return False


def resolve_credential_refs_in_memory(
    runtime: ModuleType, manifest_path: Path
) -> dict[str, Any] | None:
    """Resolve credential refs strictly in memory; return ``None`` when none are present."""
    try:
        from keeper_manifest.core.credential_refs import (
            CredentialResolver,
            ResolutionPolicy,
            has_credential_refs,
            resolve_manifest_credentials,
        )

        raw = _read_credential_manifest(manifest_path)
        if not isinstance(raw, dict) or not has_credential_refs(raw):
            return None

        resolver = CredentialResolver()
        return resolve_manifest_credentials(
            raw, resolver, policy=ResolutionPolicy(purpose="apply-in-memory-manifest")
        )
    except Exception as exc:  # noqa: BLE001
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"credential-ref resolution failed: {runtime.redact(str(exc))}")
        sys.exit(runtime.EXIT_GENERIC)
