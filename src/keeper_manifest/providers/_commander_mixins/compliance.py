"""Mixin wrapper for Commander compliance evidence families."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output, scrub_diagnostic_context
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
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

    def _compliance_extra_secrets(self) -> tuple[str, ...]:
        extra_fn = getattr(self, "_transport_extra_secrets", None)
        if callable(extra_fn):
            return tuple(s for s in extra_fn() if isinstance(s, str) and s)
        extras: list[str] = []
        for attr in ("_password", "_service_api_key"):
            val = getattr(self, attr, None)
            if isinstance(val, str) and val:
                extras.append(val)
        return tuple(extras)

    def _require_compliance_keeper_params(self) -> Any:
        get_params = getattr(self, "_get_keeper_params", None)
        if not callable(get_params):
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason=(
                    "audit-alert UPDATE requires an authenticated Keeper Commander provider session"
                ),
                next_action="run apply with an authenticated CommanderCliProvider session",
            )
        extras = self._compliance_extra_secrets()
        try:
            params = get_params()
        except CapabilityError as exc:
            scrubbed = CapabilityError(
                reason=redact_command_output(None, exc.reason, extra_secrets=extras),
                uid_ref=exc.uid_ref,
                resource_type=exc.resource_type,
                next_action=(
                    redact_command_output(None, exc.next_action, extra_secrets=extras)
                    if exc.next_action is not None
                    else None
                ),
                context=(
                    scrub_diagnostic_context(exc.context, extra_secrets=extras)
                    if exc.context is not None
                    else None
                ),
            )
            if exc.__cause__ is not None:
                raise scrubbed from exc.__cause__
            raise scrubbed from exc
        except Exception as exc:  # noqa: BLE001
            safe_exc = redact_command_output(None, str(exc), extra_secrets=extras)
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason=(
                    f"failed to acquire Keeper Commander session before audit-alert UPDATE: "
                    f"{safe_exc}"
                ),
                next_action=("verify Keeper Commander login credentials and session configuration"),
            ) from exc
        if params is None:
            raise CapabilityError.from_command(
                family=_EVIDENCE_STREAM_FAMILY,
                reason="Keeper Commander session returned None before audit-alert UPDATE",
                next_action="authenticate Keeper Commander before running apply",
            )
        return params

    def _compliance_handler(self) -> ComplianceHandler:
        refresh_fn = getattr(self, "_with_keeper_session_refresh", None)
        ensure_ent_fn = getattr(self, "_ensure_enterprise_queried", None)
        return bind_provider_overrides(
            ComplianceHandler(
                run_cmd=lambda args: self._run_cmd(args),
                apply_manifest_path=getattr(self, "_apply_manifest_path", None),
                get_keeper_params=lambda: self._require_compliance_keeper_params(),
                with_keeper_session_refresh=(
                    (lambda fn: refresh_fn(fn)) if callable(refresh_fn) else None
                ),
                ensure_enterprise_queried=(
                    (lambda params: ensure_ent_fn(params)) if callable(ensure_ent_fn) else None
                ),
                extra_secrets_fn=lambda: self._compliance_extra_secrets(),
            ),
            self,
            _ComplianceMixin,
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
