"""Mixin wrapper for Commander compliance evidence families."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.compliance import (
    _CMMC_FAMILY,
    _COMPLIANCE_FAMILY,
    _DORA_FAMILY,
    _EVIDENCE_STREAM_FAMILY,
    ComplianceHandler,
    _apply_mapping_report_plan,
    _attestation_reference_outcome,
    _framework_outcome,
    _manifest_base_dir,
    _maybe_update_manifest_generation_state,
    _parse_report_payload,
    _plan_changes,
    _raise_if_attestation_apply_required,
    _report_command,
    _safe_evidence_output_path,
)


class _ComplianceMixin:
    """Compatibility surface for compliance evidence methods."""

    if TYPE_CHECKING:
        _apply_manifest_path: str | None

        def _run_cmd(self, args: list[str]) -> str: ...

    def _compliance_handler(self) -> ComplianceHandler:
        return ComplianceHandler(
            run_cmd=lambda args: self._run_cmd(args),
            apply_manifest_path=getattr(self, "_apply_manifest_path", None),
        )

    def discover_compliance_m(self, manifest_source: Any) -> dict[str, Any]:
        return self._compliance_handler().discover_compliance_m(manifest_source)

    def apply_compliance_m_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        return self._compliance_handler().apply_compliance_m_plan(plan, dry_run=dry_run)

    def discover_evidence_stream(self, manifest_source: Any) -> dict[str, Any]:
        return self._compliance_handler().discover_evidence_stream(manifest_source)

    def apply_evidence_stream_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        return self._compliance_handler().apply_evidence_stream_plan(plan, dry_run=dry_run)

    def discover_cmmc(self, manifest_source: Any) -> dict[str, Any]:
        return self._compliance_handler().discover_cmmc(manifest_source)

    def apply_cmmc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._compliance_handler().apply_cmmc_plan(plan, dry_run=dry_run)

    def discover_dora(self, manifest_source: Any) -> dict[str, Any]:
        return self._compliance_handler().discover_dora(manifest_source)

    def apply_dora_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._compliance_handler().apply_dora_plan(plan, dry_run=dry_run)

    def discover_ai_act(self, manifest_source: Any) -> dict[str, Any]:
        return self._compliance_handler().discover_ai_act(manifest_source)

    def apply_ai_act_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._compliance_handler().apply_ai_act_plan(plan, dry_run=dry_run)

    def _apply_compliance_evidence_export(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        return self._compliance_handler().apply_compliance_evidence_export(
            change,
            dry_run=dry_run,
        )


__all__ = [
    "_CMMC_FAMILY",
    "_COMPLIANCE_FAMILY",
    "_DORA_FAMILY",
    "_EVIDENCE_STREAM_FAMILY",
    "_ComplianceMixin",
    "_apply_mapping_report_plan",
    "_attestation_reference_outcome",
    "_framework_outcome",
    "_manifest_base_dir",
    "_maybe_update_manifest_generation_state",
    "_parse_report_payload",
    "_plan_changes",
    "_raise_if_attestation_apply_required",
    "_report_command",
    "_safe_evidence_output_path",
]
