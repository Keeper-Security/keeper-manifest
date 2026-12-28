"""Desired-vs-live diff for ``compliance-bundle.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.compliance.models_compliance import (
    ComplianceBundleManifestV1,
    ControlMapping,
)


def _evidence_output_path(output_dir: str, control: ControlMapping) -> str:
    return str(PurePosixPath(output_dir) / control.evidence_file)


def compute_compliance_diff(
    manifest: ComplianceBundleManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared compliance bundle resource."""
    live_index = extract_live_collection(
        live,
        ("controls", "attestation_records", "frameworks"),
        "compliance-bundle.v1 live readback requires a Commander compliance-bundle "
        "or attestation-record inventory API - pass live=None",
    )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, control in enumerate(manifest.controls):
        uid_ref = f"{name}.controls.{idx}"
        payload = control.model_dump(mode="python", exclude_none=True)
        payload["report"] = str(control.report)
        payload["output_dir"] = manifest.output_dir
        payload["output_path"] = _evidence_output_path(manifest.output_dir, control)
        scope_payload = manifest.scope.model_dump(mode="python", exclude_none=True)
        if scope_payload.get("manifest_paths") or scope_payload.get("node") is not None:
            payload["scope"] = scope_payload
        state_payload = manifest.state.model_dump(mode="python", exclude_none=True)
        if state_payload:
            payload["state"] = state_payload
        payload["mode"] = "evidence-generation-only"
        control_id = str(getattr(control, "control_id", "") or "")
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="compliance_evidence_export",
                title=uid_ref,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
                match_keys=(control_id,) if control_id else (),
            ),
        )

    for record in manifest.attestation_records:
        uid_ref = record.uid_ref
        payload = record.model_dump(mode="python", exclude_none=True)
        payload["mode"] = "vault-reference-only"
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="compliance_attestation_record",
                title=record.title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    for idx, framework in enumerate(manifest.frameworks):
        uid_ref = f"{name}.frameworks.{idx}"
        title = str(framework)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="compliance_framework",
                title=title,
                payload={"framework": title},
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_compliance_diff"]
