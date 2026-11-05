"""Handler for Commander compliance evidence families."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    kind_noop_outcome as _noop_outcome,
)
from keeper_manifest.core.outcome_helpers import (
    reason_conflict_outcome as _reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact
from keeper_manifest.core.report_args import ReportArgsError, validate_report_args

_COMPLIANCE_FAMILY = "compliance-bundle.v1"
_EVIDENCE_STREAM_FAMILY = "continuous-evidence-stream.v1"
_CMMC_FAMILY = "cmmc-profile.v1"
_DORA_FAMILY = "dora-profile.v1"

RunCommander = Callable[[list[str]], str]


class ComplianceHandler:
    """Commander evidence-generation behavior for compliance families."""

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        apply_manifest_path: str | None,
    ) -> None:
        self._run_cmd = run_cmd
        self._apply_manifest_path = apply_manifest_path

    def discover_compliance_m(self, manifest_source: Any) -> dict[str, Any]:
        """Discover compliance bundle profiles once Commander exposes an API."""
        if manifest_source:
            return {}
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=(
                "compliance-bundle discover is upstream-gap - no Commander compliance-bundle API"
            ),
            next_action=(
                "use evidence-generation reports until Commander exposes compliance-bundle readback"
            ),
        )

    def apply_compliance_m_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Generate compliance-bundle evidence files from Commander reports."""
        changes = _plan_changes(plan)
        if not dry_run:
            _raise_if_attestation_apply_required(changes)

        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(_reason_conflict_outcome(change))
                continue
            if change.resource_type == "compliance_evidence_export":
                outcomes.append(self.apply_compliance_evidence_export(change, dry_run=dry_run))
                continue
            if change.resource_type == "compliance_attestation_record":
                outcomes.append(self._apply_attestation_record(change, dry_run=dry_run))
                continue
            if change.resource_type == "compliance_framework":
                outcomes.append(_framework_outcome(change, dry_run=dry_run))
                continue
            outcomes.append(_noop_outcome(change, family=_COMPLIANCE_FAMILY, dry_run=dry_run))
        return outcomes

    def _apply_attestation_record(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        if dry_run:
            return _attestation_reference_outcome(change, dry_run=True)
        after = change.after or {}
        folder_uid = str(after.get("folder_uid") or after.get("folder_uid_ref") or "").strip()
        if not folder_uid:
            return _attestation_reference_outcome(change, dry_run=False)
        title = str(after.get("title") or change.uid_ref or "Compliance Attestation").strip()
        record_type = str(after.get("record_type") or "login").strip()
        notes = str(
            after.get("notes")
            or after.get("description")
            or f"Compliance attestation for {change.uid_ref}"
        )
        raw = self._run_cmd(
            [
                "record-add",
                "--title",
                title,
                "--record-type",
                record_type,
                "--folder",
                folder_uid,
                f"notes={notes}",
            ]
        )
        keeper_uid = (raw or "").strip() or (change.uid_ref or "")
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=keeper_uid,
            action="create" if change.kind is ChangeKind.CREATE else "update",
            details={
                "dry_run": False,
                "family": _COMPLIANCE_FAMILY,
                "mode": "vault-attestation-record",
                "folder_uid": folder_uid,
                "vault_attestation_supported": True,
            },
        )

    def discover_evidence_stream(self, manifest_source: Any) -> dict[str, Any]:
        """Commander readback for evidence_stream not yet available."""
        if manifest_source:
            return {}
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason="continuous-evidence-stream discover is upstream-gap - no Commander evidence-stream API",
            next_action="use scheduled evidence-generation reports until Commander exposes streaming evidence-stream readback",
        )

    def apply_evidence_stream_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Plan continuous-evidence-stream.v1 as scheduled exports or audit-alert webhooks."""
        changes = _plan_changes(plan)
        if not dry_run:
            has_unbacked_schedule = any(
                c.resource_type == "evidence_export_schedule"
                and c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
                and not str(
                    (c.after or {}).get("webhook_url") or (c.after or {}).get("webhook") or ""
                ).strip()
                for c in changes
            )
            if has_unbacked_schedule or not any(
                c.resource_type == "evidence_export_schedule"
                and c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
                for c in changes
            ):
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=(
                        "continuous-evidence-stream.v1 is a scheduled evidence export "
                        "declaration; Commander has no scheduler or streaming apply verb"
                    ),
                    next_action=(
                        "run `keeper-manifest plan` and wire the listed Commander reports "
                        "into cron, CI, drift-watch, or another scheduler"
                    ),
                )
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(_reason_conflict_outcome(change))
                continue
            if change.resource_type == "evidence_export_schedule":
                webhook_url = str(
                    (change.after or {}).get("webhook_url")
                    or (change.after or {}).get("webhook")
                    or ""
                ).strip()
                if (
                    not dry_run
                    and webhook_url
                    and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
                ):
                    name = str(
                        (change.after or {}).get("title")
                        or (change.after or {}).get("report")
                        or change.uid_ref
                        or "evidence-stream"
                    ).strip()
                    raw = self._run_cmd(
                        ["audit-alert", "add", "--name", name, "--webhook", webhook_url]
                    )
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=(raw or "").strip() or name,
                            action="create" if change.kind is ChangeKind.CREATE else "update",
                            details={
                                "dry_run": False,
                                "family": _EVIDENCE_STREAM_FAMILY,
                                "mode": "audit-alert-webhook",
                                "streaming": True,
                                "webhook_url": webhook_url,
                                "report": str(change.after.get("report", "")),
                                "schedule": str(change.after.get("schedule", "")),
                            },
                        )
                    )
                    continue
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="would_schedule",
                        details={
                            "dry_run": True,
                            "family": _EVIDENCE_STREAM_FAMILY,
                            "mode": "scheduled-evidence-export",
                            "streaming": False,
                            "report": str(change.after.get("report", "")),
                            "schedule": str(change.after.get("schedule", "")),
                        },
                    )
                )
                continue
            outcomes.append(_noop_outcome(change, family=_EVIDENCE_STREAM_FAMILY, dry_run=True))
        return outcomes

    def discover_cmmc(self, manifest_source: Any) -> dict[str, Any]:
        """Discover CMMC compliance profiles once Commander exposes an API."""
        if manifest_source:
            return {}
        raise CapabilityError.from_command(
            family=_CMMC_FAMILY,
            reason="cmmc discover is upstream-gap - no Commander CMMC API",
            next_action="upgrade Commander once a CMMC compliance profile readback API exists",
        )

    def apply_cmmc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return _apply_mapping_report_plan(
            plan,
            family=_CMMC_FAMILY,
            dry_run=dry_run,
            missing_policy="Commander has no CMMC policy apply verb",
        )

    def discover_dora(self, manifest_source: Any) -> dict[str, Any]:
        """Discover DORA compliance profiles once Commander exposes an API."""
        if manifest_source:
            return {}
        raise CapabilityError.from_command(
            family=_DORA_FAMILY,
            reason="dora discover is upstream-gap - no Commander DORA API",
            next_action="upgrade Commander once a DORA compliance profile readback API exists",
        )

    def apply_dora_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return _apply_mapping_report_plan(
            plan,
            family=_DORA_FAMILY,
            dry_run=dry_run,
            missing_policy="Commander has no DORA policy apply verb",
        )

    def discover_ai_act(self, manifest_source: Any) -> dict[str, Any]:
        """Discover EU AI Act profiles."""
        if manifest_source:
            return {}
        return {}

    def apply_ai_act_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return _apply_mapping_report_plan(
            plan,
            family="ai-act-profile.v1",
            dry_run=dry_run,
            missing_policy="Commander has no AI Act policy apply verb",
        )

    def apply_compliance_evidence_export(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = change.after if change.kind is not ChangeKind.DELETE else change.before
        command = _report_command(payload)
        output_path = _safe_evidence_output_path(
            _manifest_base_dir(self._apply_manifest_path),
            payload,
        )
        details: dict[str, Any] = {
            "dry_run": dry_run,
            "family": _COMPLIANCE_FAMILY,
            "mode": "evidence-generation-only",
            "report": str(payload.get("report", "")),
            "command": command,
            "output_path": str(output_path),
        }
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid="",
                action="would_generate",
                details=details,
            )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        raw = self._run_cmd(command)
        generated_at = datetime.now(UTC).isoformat()
        evidence = {
            "schema": "keeper-manifest.v1.compliance-evidence",
            "control_id": payload.get("control_id"),
            "description": payload.get("description", ""),
            "report": str(payload.get("report", "")),
            "command": command,
            "generated_at": generated_at,
            "mode": "evidence-generation-only",
            "payload": _parse_report_payload(raw),
        }
        output_path.write_text(json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8")
        state_path = _maybe_update_manifest_generation_state(
            self._apply_manifest_path,
            generated_at,
        )
        details["generated_at"] = generated_at
        if state_path is not None:
            details["state_update_path"] = state_path
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=str(output_path),
            action="generate",
            details=details,
        )


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _raise_if_attestation_apply_required(changes: Iterable[Change]) -> None:
    for change in changes:
        if change.resource_type == "compliance_attestation_record" and change.kind in (
            ChangeKind.CREATE,
            ChangeKind.UPDATE,
            ChangeKind.DELETE,
        ):
            after = change.after or {}
            folder_uid = str(after.get("folder_uid") or after.get("folder_uid_ref") or "").strip()
            if folder_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                continue
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=(
                    "compliance-bundle.v1 attestation vault record apply is not "
                    "implemented; Commander apply is evidence-generation-only mode"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=(
                    "remove attestation_records for automated evidence generation, "
                    "or create/update the Keeper attestation record manually after export"
                ),
            )


def _report_command(payload: dict[str, Any]) -> list[str]:
    report = str(payload.get("report", "")).strip()
    # Manifest-supplied args are spliced into a privileged Commander argv; gate them.
    try:
        args = validate_report_args(payload.get("report_args"))
    except ReportArgsError as exc:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=str(exc),
            next_action="remove the disallowed report_args entry from the manifest",
        ) from exc
    if report in {"security-audit", "security-audit-report"}:
        return ["security-audit", "report", "--format", "json", *args]
    if report == "compliance-report":
        return ["compliance", "report", "--format", "json", *args]
    if report == "password-report":
        return ["password-report", "--format", "json", *args]
    if report == "risk-report":
        return ["risk-management", "security-benchmarks-get", "--format", "json", *args]
    raise CapabilityError.from_command(
        family=_COMPLIANCE_FAMILY,
        reason=f"unsupported compliance report type {report!r}",
        next_action=(
            "use one of security-audit, security-audit-report, compliance-report, "
            "risk-report, password-report"
        ),
    )


def _manifest_base_dir(apply_manifest_path: str | None) -> Path:
    if apply_manifest_path:
        return Path(apply_manifest_path).expanduser().resolve(strict=False).parent
    return Path.cwd().resolve(strict=False)


def _safe_evidence_output_path(base_dir: Path, payload: dict[str, Any]) -> Path:
    evidence_file = str(payload.get("evidence_file") or "")
    if not evidence_file:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason="compliance evidence export missing evidence_file",
            next_action="set controls[].evidence_file",
        )
    if "\x00" in evidence_file:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason="unsafe evidence_file contains NUL byte",
            next_action="remove NUL bytes from the evidence_file path in the manifest",
        )
    relative = Path(evidence_file)
    if relative.is_absolute() or ".." in relative.parts:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe evidence_file {evidence_file!r}",
            next_action="use a relative evidence_file path inside output_dir",
        )

    output_dir = Path(str(payload.get("output_dir") or "compliance-evidence/"))
    if ".." in output_dir.parts:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe output_dir {str(output_dir)!r}",
            next_action="use a relative output_dir beneath the manifest directory",
        )
    root = (
        output_dir.resolve(strict=False)
        if output_dir.is_absolute()
        else (base_dir / output_dir).resolve(strict=False)
    )
    if not root.is_relative_to(base_dir):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe output_dir {str(output_dir)!r}: path escapes manifest directory",
            next_action="use an output_dir beneath the manifest directory",
        )
    candidate = (root / relative).resolve(strict=False)
    if not candidate.is_relative_to(root):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe evidence_file {evidence_file!r}: resolved path escapes output_dir",
            next_action="use a relative evidence_file path inside output_dir",
        )
    return candidate


def _parse_report_payload(raw: str) -> Any:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text}


def _maybe_update_manifest_generation_state(
    apply_manifest_path: str | None,
    generated_at: str,
) -> str | None:
    if not apply_manifest_path:
        return None
    manifest_path = Path(apply_manifest_path).expanduser().resolve(strict=False)
    if not manifest_path.exists():
        return None

    try:
        raw = manifest_path.read_text(encoding="utf-8")
        if manifest_path.suffix.lower() == ".json":
            document = json.loads(raw) if raw.strip() else {}
        else:
            import yaml  # noqa: PLC0415

            document = yaml.safe_load(raw) or {}
    except Exception as exc:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=(
                "could not update compliance-bundle state.last_generated_at: "
                f"{type(exc).__name__}: {redact(str(exc))}"
            ),
            next_action="fix the manifest file or run with a writable canonical YAML/JSON manifest",
            exc=exc,
        ) from exc

    if not isinstance(document, dict):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason="could not update compliance-bundle state.last_generated_at: manifest root is not an object",
            next_action="fix the manifest file before applying compliance evidence generation",
        )
    state = document.get("state")
    if state is None:
        state = {}
    if not isinstance(state, dict):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason="could not update compliance-bundle state.last_generated_at: state is not an object",
            next_action="set state to an object or remove it before applying compliance evidence generation",
        )
    state["last_generated_at"] = generated_at
    document["state"] = state

    if manifest_path.suffix.lower() == ".json":
        manifest_path.write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    else:
        import yaml  # noqa: PLC0415

        manifest_path.write_text(
            yaml.safe_dump(document, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
    return str(manifest_path)


def _apply_mapping_report_plan(
    plan: Plan,
    *,
    family: str,
    dry_run: bool,
    missing_policy: str,
) -> list[ApplyOutcome]:
    changes = _plan_changes(plan)
    allow_live_report = any(
        bool((c.after or {}).get("write_mapping_report") or (c.after or {}).get("report_output"))
        for c in changes
    )
    if not dry_run and not allow_live_report:
        raise CapabilityError.from_command(
            family=family,
            reason=f"{family} apply is mapping-report-only: {missing_policy}",
            next_action="run plan/export evidence and apply any policy changes manually",
        )
    outcomes: list[ApplyOutcome] = []
    for change in changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_reason_conflict_outcome(change))
            continue
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid="",
                action="would_generate_mapping_report" if dry_run else "generate_mapping_report",
                details={
                    "dry_run": dry_run,
                    "family": family,
                    "mode": "mapping-report-only",
                    "policy_apply_supported": False,
                },
            )
        )
    return outcomes


def _attestation_reference_outcome(change: Change, *, dry_run: bool) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid="",
        action="would_store_attestation_ref" if dry_run else "attestation_ref",
        details={
            "dry_run": dry_run,
            "family": _COMPLIANCE_FAMILY,
            "mode": "vault-reference-only",
            "vault_attestation_supported": False,
        },
    )


def _framework_outcome(change: Change, *, dry_run: bool) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid="",
        action="reference",
        details={
            "dry_run": dry_run,
            "family": _COMPLIANCE_FAMILY,
            "framework": change.after.get("framework"),
        },
    )


__all__ = [
    "_CMMC_FAMILY",
    "_COMPLIANCE_FAMILY",
    "_DORA_FAMILY",
    "_EVIDENCE_STREAM_FAMILY",
    "ComplianceHandler",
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
