"""Handler for Commander compliance evidence families."""

from __future__ import annotations

import json
import os
import re
import unicodedata
from base64 import urlsafe_b64encode
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries.exec import reject_leading_dash
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    kind_noop_outcome as _noop_outcome,
)
from keeper_manifest.core.outcome_helpers import (
    reason_conflict_outcome as _reason_conflict_outcome,
)
from keeper_manifest.core.path_guard import (
    atomic_write_text,
    is_symlink_or_junction,
    is_windows_unsafe_path_name,
    matches_protected_entry_on_disk,
    normalize_segment_for_match,
    unsafe_segment_spelling_reason,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact, redact_command_output
from keeper_manifest.core.report_args import ReportArgsError, validate_report_args
from keeper_manifest.providers._commander_facade import import_commander_module

_COMPLIANCE_FAMILY = "compliance-bundle.v1"
_EVIDENCE_STREAM_FAMILY = "continuous-evidence-stream.v1"
_CMMC_FAMILY = "cmmc-profile.v1"
_DORA_FAMILY = "dora-profile.v1"
_CANONICAL_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_FORBIDDEN_EVIDENCE_SEGMENTS = frozenset(
    {
        ".git",
        ".github",
        ".githooks",
        ".husky",
        ".vscode",
        ".idea",
        ".venv",
        "venv",
        "node_modules",
        "site-packages",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".terraform",
        ".direnv",
        ".aws",
        ".ssh",
        ".gnupg",
        ".keeper",
    }
)

RunCommander = Callable[[list[str]], str]


class ComplianceHandler:
    """Commander evidence-generation behavior for compliance families."""

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        apply_manifest_path: str | None,
        get_keeper_params: Callable[[], Any] | None = None,
        with_keeper_session_refresh: Callable[[Callable[[], Any]], Any] | None = None,
        ensure_enterprise_queried: Callable[[Any], Any] | None = None,
        extra_secrets_fn: Callable[[], tuple[str, ...]] | None = None,
    ) -> None:
        self._run_cmd = run_cmd
        self._apply_manifest_path = apply_manifest_path
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_enterprise_queried = ensure_enterprise_queried
        self._extra_secrets_fn = extra_secrets_fn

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
        for label, val in (
            ("title", title),
            ("record_type", record_type),
            ("folder_uid", folder_uid),
        ):
            if not val or val.startswith("-") or "\x00" in val:
                raise CapabilityError.from_command(
                    family=_COMPLIANCE_FAMILY,
                    command="record-add",
                    reason=f"unsafe attestation {label} {val!r}: empty, NUL, or leading '-' refused",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=f"replace attestation {label} with a valid non-option value",
                )
        if not _CANONICAL_UID_RE.fullmatch(folder_uid):
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                command="record-add",
                reason="attestation folder_uid must be a canonical 22-character Keeper folder UID",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="set attestation_records[].folder_uid to an owned 22-character Keeper folder UID",
            )
        _verify_attestation_folder_owned(
            folder_uid=folder_uid,
            change=change,
            get_keeper_params=self._get_keeper_params,
            with_keeper_session_refresh=self._with_keeper_session_refresh,
            extra_secrets=self._extra_secrets_fn() if self._extra_secrets_fn is not None else (),
        )
        notes = str(
            after.get("notes")
            or after.get("description")
            or f"Compliance attestation for {change.uid_ref}"
        )
        raw = self._run_cmd(
            [
                "record-add",
                f"--title={title}",
                f"--record-type={record_type}",
                f"--folder={folder_uid}",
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
                    if not name:
                        raise CapabilityError.from_command(
                            family=_EVIDENCE_STREAM_FAMILY,
                            command="audit-alert",
                            reason=f"unsafe evidence-stream alert name {name!r}",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="set a non-empty alert title that does not start with '-'",
                        )
                    try:
                        reject_leading_dash(name, label="alert name")
                    except ValueError as exc:
                        raise CapabilityError.from_command(
                            family=_EVIDENCE_STREAM_FAMILY,
                            command="audit-alert",
                            reason=f"unsafe evidence-stream alert name {name!r}: {exc}",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="set a non-empty alert title that does not start with '-'",
                        ) from exc
                    try:
                        reject_leading_dash(webhook_url, label="webhook_url")
                    except ValueError as exc:
                        raise CapabilityError.from_command(
                            family=_EVIDENCE_STREAM_FAMILY,
                            command="audit-alert",
                            reason=f"unsafe evidence-stream webhook_url: {exc}",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="set an http:// or https:// webhook_url that does not start with '-'",
                        ) from exc
                    if any(
                        ch.isspace()
                        or ord(ch) < 32
                        or 0x7F <= ord(ch) <= 0x9F
                        or unicodedata.category(ch) in {"Cc", "Cf", "Zs", "Zl", "Zp"}
                        for ch in webhook_url
                    ) or not webhook_url.lower().startswith(("http://", "https://")):
                        raise CapabilityError.from_command(
                            family=_EVIDENCE_STREAM_FAMILY,
                            command="audit-alert",
                            reason="unsafe evidence-stream webhook_url: must be an http(s) URL without whitespace or control characters",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="set a valid http:// or https:// webhook_url",
                        )
                    extras = self._extra_secrets_fn() if self._extra_secrets_fn is not None else ()
                    if change.kind is ChangeKind.CREATE:
                        prior_ids = _prepare_evidence_stream_alert_create(
                            desired_alert_name=name,
                            change=change,
                            get_keeper_params=self._get_keeper_params,
                            with_keeper_session_refresh=self._with_keeper_session_refresh,
                            ensure_enterprise_queried=self._ensure_enterprise_queried,
                            extra_secrets=extras,
                        )
                        raw = self._run_cmd(["audit-alert", "add", "--name", name])
                        alert_id = _resolve_created_evidence_stream_alert_id(
                            raw_output=raw,
                            desired_alert_name=name,
                            prior_ids=prior_ids,
                            change=change,
                            get_keeper_params=self._get_keeper_params,
                            with_keeper_session_refresh=self._with_keeper_session_refresh,
                            ensure_enterprise_queried=self._ensure_enterprise_queried,
                            extra_secrets=extras,
                        )
                        self._run_cmd(
                            [
                                "audit-alert",
                                "recipient",
                                alert_id,
                                "add",
                                "--name",
                                f"{name}-webhook",
                                "--webhook",
                                webhook_url,
                            ]
                        )
                    else:
                        before_map = change.before if isinstance(change.before, Mapping) else {}
                        alert_id = _require_numeric_evidence_alert_id(change, before_map)
                        old_webhook_url = str(
                            before_map.get("webhook_url") or before_map.get("webhook") or ""
                        ).strip()
                        recip_action, recip_ident = _reconcile_evidence_stream_recipient(
                            target_alert_name=alert_id,
                            desired_alert_name=name,
                            old_webhook_url=old_webhook_url,
                            change=change,
                            get_keeper_params=self._get_keeper_params,
                            with_keeper_session_refresh=self._with_keeper_session_refresh,
                            ensure_enterprise_queried=self._ensure_enterprise_queried,
                            extra_secrets=extras,
                        )
                        self._run_cmd(["audit-alert", "edit", alert_id, "--name", name])
                        if recip_action == "edit" and recip_ident is not None:
                            self._run_cmd(
                                [
                                    "audit-alert",
                                    "recipient",
                                    alert_id,
                                    "edit",
                                    recip_ident,
                                    "--name",
                                    f"{name}-webhook",
                                    "--webhook",
                                    webhook_url,
                                ]
                            )
                        else:
                            self._run_cmd(
                                [
                                    "audit-alert",
                                    "recipient",
                                    alert_id,
                                    "add",
                                    "--name",
                                    f"{name}-webhook",
                                    "--webhook",
                                    webhook_url,
                                ]
                            )
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=alert_id,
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

        base_dir = _manifest_base_dir(self._apply_manifest_path)
        _reject_symlinks_under_root(base_dir, output_path, label="evidence_file")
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
        _reject_symlinks_under_root(base_dir, output_path, label="evidence_file")
        atomic_write_text(
            output_path,
            json.dumps(evidence, indent=2, sort_keys=True),
            mode=0o600,
            root=base_dir,
        )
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


def _reconcile_alert_webhook_recipient_dict(
    alert: Mapping[str, Any],
    *,
    target_alert_name: str,
    desired_alert_name: str,
    old_webhook_url: str,
    family: str,
    change: Change,
) -> tuple[str, str | None]:
    raw_recipients = alert.get("recipients")
    recipients = (
        [r for r in raw_recipients if isinstance(r, Mapping)]
        if isinstance(raw_recipients, list)
        else []
    )
    owned_names = {
        f"{target_alert_name}-webhook".casefold(),
        f"{desired_alert_name}-webhook".casefold(),
    }
    named_matches = [
        r for r in recipients if str(r.get("name") or "").strip().casefold() in owned_names
    ]
    if len(named_matches) > 1:
        raise CapabilityError.from_command(
            family=family,
            reason=(
                f"ambiguous audit-alert webhook recipient state on {target_alert_name!r}: "
                f"multiple ({len(named_matches)}) duplicate recipients match owned webhook name"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=(
                "deduplicate the audit-alert webhook recipients in Keeper Commander "
                "before re-running apply"
            ),
        )
    if len(named_matches) == 1:
        owned = named_matches[0]
        ident = _require_numeric_recipient_id(
            owned,
            target_alert_name=target_alert_name,
            family=family,
            change=change,
        )
        return ("edit", ident)

    if old_webhook_url:
        url_matches = [
            r
            for r in recipients
            if isinstance(r.get("webhook"), Mapping)
            and str(r["webhook"].get("url") or "").strip() == old_webhook_url
        ]
        if len(url_matches) > 1:
            raise CapabilityError.from_command(
                family=family,
                reason=(
                    f"ambiguous audit-alert webhook recipient state on {target_alert_name!r}: "
                    f"multiple ({len(url_matches)}) recipients match previous webhook URL"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=(
                    "deduplicate the audit-alert webhook recipients in Keeper Commander "
                    "before re-running apply"
                ),
            )
        if len(url_matches) == 1:
            owned = url_matches[0]
            ident = _require_numeric_recipient_id(
                owned,
                target_alert_name=target_alert_name,
                family=family,
                change=change,
            )
            return ("edit", ident)

    return ("add", None)


def _reconcile_evidence_stream_recipient(
    *,
    target_alert_name: str,
    desired_alert_name: str,
    old_webhook_url: str,
    change: Change,
    get_keeper_params: Callable[[], Any] | None = None,
    with_keeper_session_refresh: Callable[[Callable[[], Any]], Any] | None = None,
    ensure_enterprise_queried: Callable[[Any], Any] | None = None,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[str, str | None]:
    if not target_alert_name.isdecimal() or int(target_alert_name) <= 0:
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason=(
                f"audit-alert UPDATE requires a positive numeric alert ID "
                f"(got {target_alert_name!r}); refusing name-based lookup"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set keeper_uid / alert_id to the numeric Commander audit-alert ID",
        )

    try:
        alert_mod = import_commander_module("keepercommander.commands.audit_alerts")
    except ImportError as exc:
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason="audit-alert UPDATE requires keepercommander.commands.audit_alerts",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="upgrade keepercommander to 18.1.9+ before running apply",
        ) from exc

    mixin = getattr(alert_mod, "AuditSettingMixin", None)
    get_cfg = getattr(mixin, "get_alert_configuration", None) if mixin is not None else None
    if not callable(get_cfg):
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason=(
                "audit-alert UPDATE requires AuditSettingMixin.get_alert_configuration "
                "for recipient reconciliation"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="upgrade keepercommander to 18.1.9+ before running apply",
        )

    def _lookup() -> Mapping[str, Any]:
        params: Any = None
        if get_keeper_params is not None:
            try:
                params = get_keeper_params()
            except CapabilityError:
                raise
            except Exception as exc:  # noqa: BLE001
                safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=(
                        f"failed to acquire Keeper Commander session before audit-alert UPDATE: "
                        f"{safe_msg}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "verify Keeper Commander login credentials and session configuration"
                    ),
                ) from exc

            try:
                if ensure_enterprise_queried is not None:
                    ensure_enterprise_queried(params)
                else:
                    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                        _ensure_enterprise_session_queried,
                    )

                    _ensure_enterprise_session_queried(params)
            except CapabilityError:
                raise
            except Exception as exc:  # noqa: BLE001
                safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=(
                        f"Keeper Commander enterprise query failed before audit-alert UPDATE: "
                        f"{safe_msg}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "verify Keeper Commander enterprise session permissions before running apply"
                    ),
                ) from exc

            if params is None or getattr(params, "enterprise", None) is None:
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=(
                        "Keeper Commander enterprise session is unavailable before "
                        "audit-alert UPDATE"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "ensure Keeper Commander enterprise data is loaded before running apply"
                    ),
                )

        invalidate = getattr(mixin, "invalidate_alerts", None)
        if callable(invalidate):
            invalidate()

        alert_obj: Any = None
        last_exc: Exception | None = None
        try:
            alert_obj = get_cfg(params, target_alert_name)
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            msg = str(exc).lower()
            if "alerts with name" in msg or "use alert id" in msg or "multiple" in msg:
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=(
                        f"ambiguous audit-alert target {target_alert_name!r}: "
                        "multiple alerts matched"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="deduplicate audit alerts or specify a unique numeric alert ID",
                ) from exc

        if last_exc is not None:
            safe_msg = redact_command_output(None, str(last_exc), extra_secrets=extra_secrets)
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason=(
                    f"audit-alert {target_alert_name!r} lookup failed before UPDATE: {safe_msg}"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify the existing audit-alert ID exists in Keeper Commander before updating",
            ) from last_exc

        if not isinstance(alert_obj, Mapping):
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason=(
                    f"audit-alert {target_alert_name!r} lookup returned non-mapping configuration "
                    "before UPDATE"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify Keeper Commander audit-alert settings format before updating",
            )

        live_id = alert_obj.get("id")
        if (
            isinstance(live_id, bool)
            or not str(live_id or "").strip().isdecimal()
            or int(str(live_id).strip()) != int(target_alert_name)
        ):
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason=f"audit-alert ID mismatch: expected {target_alert_name!r}, got {live_id!r}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="re-plan with the canonical numeric Commander audit-alert ID",
            )

        live_alert_name = str(alert_obj.get("name") or "").strip()
        if (
            desired_alert_name
            and live_alert_name
            and desired_alert_name.strip().casefold() != live_alert_name.casefold()
        ):
            dest_obj: Any = None
            try:
                dest_obj = get_cfg(params, desired_alert_name)
            except Exception as exc:  # noqa: BLE001
                msg = str(exc).lower()
                if "alerts with name" in msg or "use alert id" in msg or "multiple" in msg:
                    raise CapabilityError.from_command(
                        family=_EVIDENCE_STREAM_FAMILY,
                        reason=(
                            f"audit-alert rename collision on {desired_alert_name!r}: "
                            "multiple alerts share the same name at destination"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="deduplicate destination audit alerts before renaming",
                    ) from exc
                if "not found" not in msg:
                    safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                    raise CapabilityError.from_command(
                        family=_EVIDENCE_STREAM_FAMILY,
                        reason=(
                            f"audit-alert destination {desired_alert_name!r} lookup failed "
                            f"before UPDATE: {safe_msg}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="verify Keeper Commander audit-alert settings before renaming",
                    ) from exc
            if dest_obj is not None:
                src_id = alert_obj.get("id")
                dest_id = dest_obj.get("id") if isinstance(dest_obj, Mapping) else None
                if not isinstance(dest_obj, Mapping) or src_id is None or dest_id != src_id:
                    raise CapabilityError.from_command(
                        family=_EVIDENCE_STREAM_FAMILY,
                        reason=(
                            f"audit-alert rename collision: alert {desired_alert_name!r} "
                            f"already exists while renaming {target_alert_name!r}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "choose a unique destination alert name or remove the conflicting "
                            "audit-alert in Keeper Commander"
                        ),
                    )

        return alert_obj

    resolved_alert = (
        with_keeper_session_refresh(_lookup)
        if with_keeper_session_refresh is not None
        else _lookup()
    )
    existing_alert_name = str(resolved_alert.get("name") or target_alert_name).strip()
    return _reconcile_alert_webhook_recipient_dict(
        resolved_alert,
        target_alert_name=existing_alert_name,
        desired_alert_name=desired_alert_name,
        old_webhook_url=old_webhook_url,
        family=_EVIDENCE_STREAM_FAMILY,
        change=change,
    )


def _require_numeric_recipient_id(
    recipient: Mapping[str, Any],
    *,
    target_alert_name: str,
    family: str,
    change: Change,
) -> str:
    raw_id = recipient.get("id")
    if isinstance(raw_id, bool) or raw_id is None:
        raw_text = ""
    else:
        raw_text = str(raw_id).strip()
    if not raw_text.isdecimal() or int(raw_text) <= 0:
        raise CapabilityError.from_command(
            family=family,
            reason=(
                f"audit-alert webhook recipient on {target_alert_name!r} lacks a positive "
                "numeric recipient id; refusing name fallback"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="inspect the audit-alert recipients in Keeper Commander before updating",
        )
    return str(int(raw_text))


def _require_numeric_evidence_alert_id(
    change: Change,
    before_map: Mapping[str, Any],
) -> str:
    after_map = change.after if isinstance(change.after, Mapping) else {}
    raw_candidates = [
        val
        for val in (
            change.keeper_uid,
            before_map.get("keeper_uid"),
            before_map.get("id"),
            before_map.get("alert_id"),
            after_map.get("keeper_uid"),
            after_map.get("id"),
            after_map.get("alert_id"),
        )
        if val not in (None, "") or isinstance(val, bool)
    ]
    if not raw_candidates:
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason=(
                "continuous-evidence-stream audit-alert UPDATE requires a positive numeric "
                "alert ID (keeper_uid / alert_id); refusing name fallback"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="provide the numeric Commander audit-alert ID on keeper_uid",
        )
    parsed: set[str] = set()
    for cand in raw_candidates:
        if isinstance(cand, bool):
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason="invalid boolean audit-alert ID on evidence-stream UPDATE",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="provide a positive numeric Commander audit-alert ID",
            )
        text = str(cand).strip()
        if not text.isdecimal() or int(text) <= 0:
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason=(
                    f"continuous-evidence-stream audit-alert UPDATE requires a positive numeric "
                    f"alert ID (got {cand!r}); refusing name fallback"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="replace alert name with the positive numeric Commander audit-alert ID",
            )
        parsed.add(str(int(text)))
    if len(parsed) > 1:
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason="conflicting numeric audit-alert IDs on evidence-stream UPDATE",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="reconcile keeper_uid and alert_id to a single numeric alert ID",
        )
    return next(iter(parsed))


def _prepare_evidence_stream_alert_create(
    *,
    desired_alert_name: str,
    change: Change,
    get_keeper_params: Callable[[], Any] | None,
    with_keeper_session_refresh: Callable[[Callable[[], Any]], Any] | None,
    ensure_enterprise_queried: Callable[[Any], Any] | None,
    extra_secrets: tuple[str, ...],
) -> set[str]:
    if get_keeper_params is None:
        return set()
    try:
        alert_mod = import_commander_module("keepercommander.commands.audit_alerts")
    except ImportError:
        return set()
    mixin = getattr(alert_mod, "AuditSettingMixin", None)
    load_settings = getattr(mixin, "load_settings", None) if mixin is not None else None
    if not callable(load_settings):
        return set()

    def _snapshot() -> set[str]:
        params = get_keeper_params()
        if ensure_enterprise_queried is not None:
            ensure_enterprise_queried(params)
        settings = load_settings(params, reload=True)
        rows = settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
        if not isinstance(rows, list):
            return set()
        ids: set[str] = set()
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            if str(row.get("name") or "").strip().casefold() == desired_alert_name.casefold():
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=f"audit-alert {desired_alert_name!r} already exists before CREATE",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="choose a unique alert title or switch to UPDATE with numeric alert ID",
                )
            rid = row.get("id")
            if (
                not isinstance(rid, bool)
                and str(rid or "").strip().isdecimal()
                and int(str(rid).strip()) > 0
            ):
                ids.add(str(int(str(rid).strip())))
        return ids

    try:
        return (
            with_keeper_session_refresh(_snapshot)
            if with_keeper_session_refresh is not None
            else _snapshot()
        )
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
        raise CapabilityError.from_command(
            family=_EVIDENCE_STREAM_FAMILY,
            reason=f"audit-alert preflight failed before CREATE: {safe_msg}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify Keeper Commander enterprise session before creating audit-alert webhooks",
        ) from exc


def _resolve_created_evidence_stream_alert_id(
    *,
    raw_output: str,
    desired_alert_name: str,
    prior_ids: set[str],
    change: Change,
    get_keeper_params: Callable[[], Any] | None,
    with_keeper_session_refresh: Callable[[Callable[[], Any]], Any] | None,
    ensure_enterprise_queried: Callable[[Any], Any] | None,
    extra_secrets: tuple[str, ...],
) -> str:
    stripped = (raw_output or "").strip()
    if stripped.isdecimal() and int(stripped) > 0:
        return str(int(stripped))
    try:
        parsed = json.loads(stripped) if stripped.startswith("{") else None
    except ValueError:
        parsed = None
    if isinstance(parsed, Mapping):
        cand = parsed.get("id") or parsed.get("alert_id")
        if (
            not isinstance(cand, bool)
            and str(cand or "").strip().isdecimal()
            and int(str(cand).strip()) > 0
        ):
            return str(int(str(cand).strip()))

    if get_keeper_params is not None:
        try:
            alert_mod = import_commander_module("keepercommander.commands.audit_alerts")
        except ImportError:
            alert_mod = None  # type: ignore[assignment]
        mixin = getattr(alert_mod, "AuditSettingMixin", None) if alert_mod is not None else None
        load_settings = getattr(mixin, "load_settings", None) if mixin is not None else None
        if callable(load_settings):

            def _read_created() -> str:
                params = get_keeper_params()
                if ensure_enterprise_queried is not None:
                    ensure_enterprise_queried(params)
                settings = load_settings(params, reload=True)
                rows = settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
                if not isinstance(rows, list):
                    return ""
                matches: list[str] = []
                for row in rows:
                    if not isinstance(row, Mapping):
                        continue
                    if (
                        str(row.get("name") or "").strip().casefold()
                        != desired_alert_name.casefold()
                    ):
                        continue
                    rid = row.get("id")
                    if (
                        isinstance(rid, bool)
                        or not str(rid or "").strip().isdecimal()
                        or int(str(rid).strip()) <= 0
                    ):
                        continue
                    norm_id = str(int(str(rid).strip()))
                    if norm_id not in prior_ids:
                        matches.append(norm_id)
                if len(matches) > 1:
                    raise CapabilityError.from_command(
                        family=_EVIDENCE_STREAM_FAMILY,
                        reason=f"created audit-alert {desired_alert_name!r} matched multiple numeric IDs",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="deduplicate audit alerts in Keeper Commander before attaching webhook recipients",
                    )
                return matches[0] if len(matches) == 1 else ""

            try:
                resolved = (
                    with_keeper_session_refresh(_read_created)
                    if with_keeper_session_refresh is not None
                    else _read_created()
                )
            except CapabilityError:
                raise
            except Exception as exc:  # noqa: BLE001
                safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                raise CapabilityError.from_command(
                    family=_EVIDENCE_STREAM_FAMILY,
                    reason=f"created audit-alert ID readback failed: {safe_msg}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect created audit alerts in Keeper Commander and re-plan",
                ) from exc
            if resolved:
                return resolved

    raise CapabilityError.from_command(
        family=_EVIDENCE_STREAM_FAMILY,
        reason=(
            f"created audit-alert for {desired_alert_name!r} did not yield a verified positive "
            "numeric alert ID; refusing to attach webhook recipient by name"
        ),
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="inspect the created audit-alert numeric ID in Keeper Commander before retrying",
    )


def _verify_attestation_folder_owned(
    *,
    folder_uid: str,
    change: Change,
    get_keeper_params: Callable[[], Any] | None,
    with_keeper_session_refresh: Callable[[Callable[[], Any]], Any] | None,
    extra_secrets: tuple[str, ...],
) -> None:
    if get_keeper_params is None:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            command="record-add",
            reason="compliance attestation record apply requires a Commander session to verify folder ownership",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="run apply through an authenticated CommanderCliProvider session",
        )

    def _check() -> None:
        params = get_keeper_params()
        if params is None:
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                command="record-add",
                reason="Commander session unavailable before attestation folder ownership check",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="authenticate Keeper Commander before running apply",
            )
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
            _is_live_commander_params,
        )

        _ensure_vault_session_synced(params, force=_is_live_commander_params(params))
        folder_cache = getattr(params, "folder_cache", None)
        shared_cache = getattr(params, "shared_folder_cache", None)
        if not isinstance(folder_cache, Mapping) or folder_uid not in folder_cache:
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                command="record-add",
                reason=f"attestation folder {folder_uid!r} not found in synced Commander folder_cache",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify the attestation folder UID exists in the logged-in vault",
            )
        node = folder_cache.get(folder_uid)
        node_type = str(getattr(node, "type", "") or "")
        is_shared = node_type == "shared_folder" or (
            isinstance(shared_cache, Mapping) and folder_uid in shared_cache
        )
        if is_shared:
            from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
                _pam_shared_folder_owner_uids,
            )

            account = getattr(params, "account_uid_bytes", None)
            account_uid = (
                urlsafe_b64encode(account).rstrip(b"=").decode()
                if isinstance(account, bytes) and account
                else ""
            )
            owner_uids = _pam_shared_folder_owner_uids(params)
            if not account_uid or owner_uids.get(folder_uid) != account_uid:
                raise CapabilityError.from_command(
                    family=_COMPLIANCE_FAMILY,
                    command="record-add",
                    reason=f"attestation shared folder {folder_uid!r} is not proven owned by this account",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="use a folder owned by the authenticated Keeper account",
                )
            return

        seen: set[str] = set()
        cur: str | None = folder_uid
        while cur:
            if cur in seen:
                raise CapabilityError.from_command(
                    family=_COMPLIANCE_FAMILY,
                    command="record-add",
                    reason="attestation folder hierarchy contains a cycle",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect the vault folder tree before retrying",
                )
            seen.add(cur)
            cur_node = folder_cache.get(cur)
            cur_type = str(getattr(cur_node, "type", "") or "")
            if (
                cur_node is None
                or cur_type != "user_folder"
                or (isinstance(shared_cache, Mapping) and cur in shared_cache)
            ):
                raise CapabilityError.from_command(
                    family=_COMPLIANCE_FAMILY,
                    command="record-add",
                    reason=f"attestation folder {folder_uid!r} is not an owned user folder",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="use an owned user folder UID for compliance attestation records",
                )
            parent = getattr(cur_node, "parent_uid", None)
            cur = str(parent) if parent not in (None, "") else None

    try:
        if with_keeper_session_refresh is not None:
            with_keeper_session_refresh(_check)
        else:
            _check()
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            command="record-add",
            reason=f"attestation folder ownership verification failed: {safe_msg}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify Keeper Commander login and folder ownership before running apply",
        ) from None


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
        raw_path = Path(apply_manifest_path).expanduser()
        if is_symlink_or_junction(raw_path):
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=f"refusing symbolic link for compliance manifest {raw_path.name}",
                next_action="replace the symbolic link with a regular manifest file",
            )
        return Path(os.path.abspath(raw_path)).parent
    return Path.cwd().resolve(strict=False)


def _reject_symlinks_under_root(root: Path, target: Path, *, label: str) -> None:
    abs_root = Path(os.path.abspath(root))
    abs_target = Path(os.path.abspath(target))
    try:
        rel = abs_target.relative_to(abs_root)
    except ValueError:
        resolved_root = root.resolve(strict=False)
        try:
            rel = abs_target.relative_to(resolved_root)
        except ValueError:
            if is_symlink_or_junction(target):
                raise CapabilityError.from_command(
                    family=_COMPLIANCE_FAMILY,
                    reason=f"refusing symbolic link for {label} {target.name}",
                    next_action=f"remove the symbolic link at {target.name} before running apply",
                ) from None
            return
        abs_root = resolved_root
    cur = abs_root
    for part in rel.parts:
        cur = cur / part
        if is_symlink_or_junction(cur):
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=f"refusing symbolic link in {label} path component {part!r}",
                next_action=f"remove symbolic links beneath {abs_root} before running apply",
            )


_FORBIDDEN_EVIDENCE_SEGMENTS_FOLDED = frozenset(
    normalize_segment_for_match(name) for name in _FORBIDDEN_EVIDENCE_SEGMENTS
)


def _reject_forbidden_or_unsafe_segments(path_str: str, *, label: str) -> None:
    for segment in path_str.replace("\\", "/").split("/"):
        if not segment or segment == ".":
            continue
        spelling_reason = unsafe_segment_spelling_reason(segment)
        if spelling_reason is not None:
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=f"unsafe {label} {path_str!r}: {spelling_reason}",
                next_action=f"choose a clean portable {label}",
            )
        folded = normalize_segment_for_match(segment)
        if folded in _FORBIDDEN_EVIDENCE_SEGMENTS_FOLDED:
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=f"unsafe {label} {path_str!r}: forbidden path segment {segment!r}",
                next_action=f"choose a {label} outside repository/config directories",
            )
        win_reason = is_windows_unsafe_path_name(segment)
        if win_reason is not None:
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=f"unsafe {label} {path_str!r}: {win_reason}",
                next_action=f"choose a safe portable {label}",
            )


def _reject_samefile_protected_ancestors(root: Path, target: Path, *, label: str) -> None:
    abs_root = Path(os.path.abspath(root))
    abs_target = Path(os.path.abspath(target))
    try:
        rel = abs_target.relative_to(abs_root)
    except ValueError:
        resolved_root = root.resolve(strict=False)
        try:
            rel = abs_target.relative_to(resolved_root)
        except ValueError:
            return
        abs_root = resolved_root
    cur = abs_root
    for part in rel.parts:
        cur = cur / part
        matched = matches_protected_entry_on_disk(cur, _FORBIDDEN_EVIDENCE_SEGMENTS)
        if matched is not None:
            raise CapabilityError.from_command(
                family=_COMPLIANCE_FAMILY,
                reason=f"unsafe {label} {part!r}: matches protected entry {matched!r} on disk",
                next_action=f"choose a {label} outside repository/config directories",
            )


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
    _reject_forbidden_or_unsafe_segments(evidence_file, label="evidence_file")
    relative = Path(evidence_file)
    if relative.is_absolute() or ".." in relative.parts:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe evidence_file {evidence_file!r}",
            next_action="use a relative evidence_file path inside output_dir",
        )
    if relative.suffix.lower() != ".json":
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe evidence_file {evidence_file!r}: must end with .json",
            next_action="use a .json filename for controls[].evidence_file",
        )

    output_dir_raw = str(payload.get("output_dir") or "compliance-evidence/")
    if "\x00" in output_dir_raw:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason="unsafe output_dir contains NUL byte",
            next_action="remove NUL bytes from output_dir in the manifest",
        )
    output_dir = Path(output_dir_raw)
    if ".." in output_dir.parts:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe output_dir {str(output_dir)!r}",
            next_action="use a relative output_dir beneath the manifest directory",
        )
    resolved_base = base_dir.resolve(strict=False)
    raw_root = output_dir if output_dir.is_absolute() else (base_dir / output_dir)
    _reject_symlinks_under_root(base_dir, raw_root, label="output_dir")
    root = (
        output_dir.resolve(strict=False)
        if output_dir.is_absolute()
        else (resolved_base / output_dir).resolve(strict=False)
    )
    if not root.is_relative_to(resolved_base):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe output_dir {str(output_dir)!r}: path escapes manifest directory",
            next_action="use an output_dir beneath the manifest directory",
        )
    if root == resolved_base:
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe output_dir {str(output_dir)!r}: must be a subdirectory, not manifest root",
            next_action="use a dedicated output_dir subdirectory such as 'compliance-evidence/'",
        )
    if not output_dir.is_absolute():
        _reject_forbidden_or_unsafe_segments(str(output_dir), label="output_dir")
    _reject_forbidden_or_unsafe_segments(str(root.relative_to(resolved_base)), label="output_dir")
    _reject_samefile_protected_ancestors(resolved_base, root, label="output_dir")
    candidate = (root / relative).resolve(strict=False)
    if not candidate.is_relative_to(root):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"unsafe evidence_file {evidence_file!r}: resolved path escapes output_dir",
            next_action="use a relative evidence_file path inside output_dir",
        )
    _reject_symlinks_under_root(root, root / relative, label="evidence_file")
    _reject_samefile_protected_ancestors(root, root / relative, label="evidence_file")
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
    raw_manifest = Path(apply_manifest_path).expanduser()
    if is_symlink_or_junction(raw_manifest):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"refusing symbolic link for compliance manifest {raw_manifest.name}",
            next_action="replace the symbolic link with a regular manifest file",
        )
    manifest_path = Path(os.path.abspath(raw_manifest))
    if is_symlink_or_junction(manifest_path):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"refusing symbolic link for compliance manifest {manifest_path.name}",
            next_action="replace the symbolic link with a regular manifest file",
        )
    if not manifest_path.exists():
        return None

    try:
        from keeper_manifest.core.resource_limits import (  # noqa: PLC0415
            read_json_file_limited,
            read_yaml_file_limited,
        )

        if manifest_path.suffix.lower() == ".json":
            document = (
                read_json_file_limited(
                    manifest_path,
                    max_bytes=10 * 1024 * 1024,
                    max_depth=64,
                    label="compliance manifest",
                    byte_limit_name="KEEPER_MANIFEST_MAX_FILE_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
                )
                or {}
            )
        else:
            document = (
                read_yaml_file_limited(
                    manifest_path,
                    max_bytes=10 * 1024 * 1024,
                    max_depth=64,
                    label="compliance manifest",
                    byte_limit_name="KEEPER_MANIFEST_MAX_FILE_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
                )
                or {}
            )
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

    if is_symlink_or_junction(manifest_path):
        raise CapabilityError.from_command(
            family=_COMPLIANCE_FAMILY,
            reason=f"refusing symbolic link for compliance manifest {manifest_path.name}",
            next_action="replace the symbolic link with a regular manifest file",
        )
    if manifest_path.suffix.lower() == ".json":
        atomic_write_text(
            manifest_path,
            json.dumps(document, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )
    else:
        import yaml  # noqa: PLC0415

        atomic_write_text(
            manifest_path,
            yaml.safe_dump(document, sort_keys=False, allow_unicode=True),
            mode=0o600,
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
