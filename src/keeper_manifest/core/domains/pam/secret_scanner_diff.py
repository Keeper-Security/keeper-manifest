"""Desired-vs-live diff for ``secret-scanner-bridge.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.pam.models_secret_scanner import SecretScannerBridgeManifestV1


def _bridge_settings(manifest: SecretScannerBridgeManifestV1) -> dict[str, Any]:
    settings: dict[str, Any] = {
        "source": str(manifest.source),
        "require_liveness_verified": bool(manifest.require_liveness_verified),
        "dry_run_mode": bool(manifest.dry_run_mode),
        "webhook": manifest.webhook.model_dump(mode="python", exclude_none=True),
    }
    if manifest.findings_file is not None:
        settings["findings_file"] = manifest.findings_file
    if manifest.ai_triage_min_confidence is not None:
        settings["ai_triage_min_confidence"] = manifest.ai_triage_min_confidence
    return settings


def _repo_payload(repo: Any, manifest: SecretScannerBridgeManifestV1) -> dict[str, Any]:
    payload = _bridge_settings(manifest)
    payload["repo"] = str(repo)
    return payload


def _mapping_payload(mapping: Any, manifest: SecretScannerBridgeManifestV1) -> dict[str, Any]:
    payload = mapping.model_dump(mode="python", exclude_none=True)
    payload.update(_bridge_settings(manifest))
    return payload


_SPEC = FamilyDiffSpec(
    live_keys=("repos", "mappings"),
    live_unsupported_error=(
        "secret-scanner-bridge.v1 live readback requires a Keeper scanner-to-rotation "
        "bridge API - pass live=None"
    ),
    include_orphans=True,
    collections=(
        CollectionDiffSpec(
            attr="repos",
            resource_type="secret_scanner_repo",
            uid_ref_fn=lambda _item, name, idx: f"{name}.repos.{idx}",
            title_fn=lambda repo, _name, _idx, _uid_ref: str(repo),
            payload_fn=_repo_payload,
        ),
        CollectionDiffSpec(
            attr="mappings",
            resource_type="secret_scanner_mapping",
            uid_ref_fn=lambda _item, name, idx: f"{name}.mappings.{idx}",
            title_fn=lambda mapping, _name, _idx, uid_ref: str(
                getattr(mapping, "name", getattr(mapping, "repo", uid_ref))
            ),
            payload_fn=_mapping_payload,
        ),
    ),
)

compute_secret_scanner_diff = make_family_diff(
    _SPEC,
    SecretScannerBridgeManifestV1,
    name="compute_secret_scanner_diff",
    doc="Emit diff rows for every declared secret scanner bridge resource.",
    module=__name__,
)

__all__ = ["compute_secret_scanner_diff"]
