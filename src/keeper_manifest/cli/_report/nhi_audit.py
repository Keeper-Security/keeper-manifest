"""NHI (Non-Human Identity) inventory, tier compliance, and license optimization report.

Unifies Keeper Commander's ``nhi-report`` (PAM Users, PAM Resources, PAM Gateways),
Keeper Secrets Manager applications/devices (which ``nhi-report`` excludes by default),
Enterprise SCIM/API keys, and declarative AI/MCP/NHI manifests (``nhi-agent.v1``,
``ai-agent.v1``, ``mcp-server-allowlist.v1``, ``agentic-skill-policy.v1``, ``ksm.v1``)
into a single customer-facing NHI audit and tier-optimization report.
"""

from __future__ import annotations

import io
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from keeper_manifest.cli._report.common import (
    PROTECTED_REPORT_SEMANTIC_KEYS,
    _fingerprint_uid,
    normalize_report_bool,
    observation_to_meta_dict,
    prepare_report_rows,
    sanitize_report_text,
)
from keeper_manifest.core.interfaces import ObservationStatus, ObservedSnapshot
from keeper_manifest.core.manifest import read_manifest_document
from keeper_manifest.core.safe_text import safe_rich_text

from ._nhi_collect import (
    _NHI_REPORT_COMMAND,
    _collect_commander_nhi_report_in_process,
    _collect_commander_nhi_report_in_process_with_status,
    _collect_live_commander_nhis,
    _collect_live_commander_nhis_with_status,
    _extract_nhis_from_manifest_doc,
    _is_expired,
    _nhi_detail_source,
    _normalize_access_tier,
    _normalize_control_evidence,
)
from ._nhi_collect import keeper_runner as keeper_runner

STANDARD_TIER_THRESHOLDS: tuple[tuple[str, int], ...] = (
    ("starter", 25),
    ("standard", 100),
    ("enterprise", 500),
    ("enterprise_plus", 2500),
)


def _infer_tier_for_count(count: int) -> tuple[str, int]:
    """Return ``(tier_name, tier_limit)`` for a given NHI count."""
    for name, limit in STANDARD_TIER_THRESHOLDS:
        if count <= limit:
            return name, limit
    return "custom_capacity", count


def _evaluate_tier_compliance(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Audit NHI inventory against Keeper NHI MRD (KPAM-1776), AI-388, and KPAM-1668."""
    findings: list[dict[str, Any]] = []
    non_compliant_ids: set[str] = set()
    rule_counts: Counter[str] = Counter()
    unknown_ids: set[str] = set()
    evidence_gaps: list[dict[str, Any]] = []

    for row in rows:
        nhi_id = str(row.get("nhi_id") or row.get("name") or "unknown")
        category = str(row.get("category") or "unknown")
        tier = str(row.get("access_tier") or "read_only")
        owner = str(row.get("owner") or "").strip()
        rot_days = row.get("rotation_schedule_days")
        has_approval = normalize_report_bool(row.get("requires_human_approval"))
        pinned = normalize_report_bool(row.get("pinned"))
        editable = normalize_report_bool(row.get("editable"))
        expires_at = row.get("expires_at")
        active = normalize_report_bool(row.get("active"))

        unknown = set(row.get("unknown_fields") or [])
        if unknown:
            unknown_ids.add(nhi_id)
            evidence_gaps.append({"nhi_id": nhi_id, "fields": sorted(unknown)})
        # Unknown live metadata is an evidence gap, not proof of a violation.
        # NHI-001: Missing owner
        if "owner" not in unknown and not owner:
            sev = "high" if tier in ("modifies", "high_risk") else "medium"
            findings.append(
                {
                    "rule_id": "NHI-001",
                    "code": "missing_owner",
                    "severity": sev,
                    "nhi_id": nhi_id,
                    "category": category,
                    "access_tier": tier,
                    "message": f"NHI '{nhi_id}' has no assigned human owner (KPAM-1776).",
                    "remediation": "Set 'owner' / 'approved_by' in manifest or assign an application owner in Keeper Admin Console.",
                }
            )
            non_compliant_ids.add(nhi_id)
            rule_counts["NHI-001"] += 1

        # NHI-002: High-risk tier without human approval / Notification Center gate
        if tier == "high_risk" and "requires_human_approval" not in unknown and not has_approval:
            findings.append(
                {
                    "rule_id": "NHI-002",
                    "code": "high_risk_without_approval",
                    "severity": "critical",
                    "nhi_id": nhi_id,
                    "category": category,
                    "access_tier": tier,
                    "message": f"High-risk NHI '{nhi_id}' lacks human-in-the-loop approval gating (AI-388 / KPAM-1668).",
                    "remediation": "Enable 'requires_human_approval: true' and bind to Notification Center ('approval_channel: notification_center') or KEPM policy.",
                }
            )
            non_compliant_ids.add(nhi_id)
            rule_counts["NHI-002"] += 1

        # NHI-003: Modifies / high-risk tier without rotation policy (or > 90 days)
        if tier in ("modifies", "high_risk") and "rotation_schedule_days" not in unknown:
            rot_int = int(rot_days) if isinstance(rot_days, int) and rot_days > 0 else None
            if rot_int is None or rot_int > 90:
                findings.append(
                    {
                        "rule_id": "NHI-003",
                        "code": "missing_or_weak_rotation_policy",
                        "severity": "high",
                        "nhi_id": nhi_id,
                        "category": category,
                        "access_tier": tier,
                        "message": f"NHI '{nhi_id}' ({tier}) has rotation_schedule_days={rot_days!r} (must be <= 90 days).",
                        "remediation": "Configure PAM/KSM credential rotation <= 90 days (<= 30 days recommended for high_risk).",
                    }
                )
                non_compliant_ids.add(nhi_id)
                rule_counts["NHI-003"] += 1

        # NHI-004: Overprivileged KSM write share
        if category == "ksm_applications" and editable:
            findings.append(
                {
                    "rule_id": "NHI-004",
                    "code": "overprivileged_write_access",
                    "severity": "medium",
                    "nhi_id": nhi_id,
                    "category": category,
                    "access_tier": tier,
                    "message": f"KSM application '{nhi_id}' has editable=true (write access to shared records).",
                    "remediation": "Downgrade KSM record/folder share to 'editable: false' (read_only tier) unless runtime secret write-back is required.",
                }
            )
            non_compliant_ids.add(nhi_id)
            rule_counts["NHI-004"] += 1

        # NHI-005: Unpinned MCP server or agentic skill
        if (
            row.get("nhi_type") in ("mcp_server", "agentic_skill")
            and "pinned" not in unknown
            and not pinned
        ):
            findings.append(
                {
                    "rule_id": "NHI-005",
                    "code": "unpinned_mcp_or_skill",
                    "severity": "high",
                    "nhi_id": nhi_id,
                    "category": category,
                    "access_tier": tier,
                    "message": f"MCP server/skill '{nhi_id}' lacks 'sha256_pin' and 'version_constraint' (OWASP MCP Tool Poisoning).",
                    "remediation": "Pin 'sha256_pin' or 'version_constraint' in mcp-server-allowlist.v1 / agentic-skill-policy.v1.",
                }
            )
            non_compliant_ids.add(nhi_id)
            rule_counts["NHI-005"] += 1

        # NHI-006: Expired or dormant NHI consuming tier quota
        if _is_expired(expires_at) or active is False:
            findings.append(
                {
                    "rule_id": "NHI-006",
                    "code": "stale_or_expired_nhi",
                    "severity": "medium",
                    "nhi_id": nhi_id,
                    "category": category,
                    "access_tier": tier,
                    "message": f"NHI '{nhi_id}' is dormant or expired (status={row.get('status')!r}, key_count={row.get('key_count')!r}).",
                    "remediation": "Revoke and remove dormant NHI or unshared KSM application to reclaim tier quota.",
                }
            )
            non_compliant_ids.add(nhi_id)
            rule_counts["NHI-006"] += 1

    total = len(rows)
    non_compliant = len(non_compliant_ids)
    compliant = max(0, total - len(non_compliant_ids | unknown_ids))
    score = None if unknown_ids else (round((compliant / total) * 100.0, 1) if total > 0 else 100.0)

    return {
        "total_evaluated": total,
        "unknown_nhis": len(unknown_ids),
        "evidence_complete": not unknown_ids,
        "evidence_gaps": evidence_gaps,
        "compliant_nhis": compliant,
        "non_compliant_nhis": non_compliant,
        "compliance_score_pct": score,
        "violations_by_rule": dict(sorted(rule_counts.items())),
        "findings": findings,
    }


def _evaluate_tier_optimization(
    rows: Sequence[Mapping[str, Any]],
    *,
    tier_limit: int | None,
    compliance_findings: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Compute tier utilization, reclaimable NHIs, and license right-sizing recommendations."""
    provisioned = len(rows)
    active = sum(1 for r in rows if r.get("active") is True)
    dormant_rows = [r for r in rows if r.get("active") is False or _is_expired(r.get("expires_at"))]

    if tier_limit is not None and tier_limit > 0:
        current_tier = "custom"
        effective_limit = tier_limit
    else:
        current_tier, effective_limit = "unknown", None

    recommendations: list[dict[str, Any]] = []
    reclaimable_ids: set[str] = set()

    # 1. Orphan / zero-key KSM applications or dormant NHIs
    for r in dormant_rows:
        nid = str(r.get("nhi_id") or r.get("name") or "")
        if nid:
            reclaimable_ids.add(nid)
    if dormant_rows:
        recommendations.append(
            {
                "action": "reclaim_dormant_or_expired_nhis",
                "target_nhis": sorted(str(r.get("nhi_id") or "") for r in dormant_rows),
                "estimated_nhis_saved": len(dormant_rows),
                "reason": "Dormant, expired, or zero-share KSM applications consume NHI inventory without active secret consumption.",
            }
        )

    # 2. Duplicate KSM applications sharing identical record/folder sets
    share_groups: dict[str, list[str]] = {}
    for r in rows:
        if r.get("category") != "ksm_applications":
            continue
        fp = str(r.get("share_fingerprint") or "").strip()
        if fp:
            share_groups.setdefault(fp, []).append(str(r.get("nhi_id") or ""))
    duplicate_savings = 0
    duplicate_targets: list[str] = []
    for _fp, app_ids in share_groups.items():
        if len(app_ids) > 1:
            redundant = app_ids[1:]
            duplicate_savings += len(redundant)
            duplicate_targets.extend(redundant)
            for rid in redundant:
                reclaimable_ids.add(rid)
    if duplicate_savings > 0:
        recommendations.append(
            {
                "action": "consolidate_duplicate_ksm_apps",
                "target_nhis": sorted(duplicate_targets),
                "estimated_nhis_saved": duplicate_savings,
                "reason": "Multiple KSM applications share identical record/folder scopes; consolidate into a single KSM app with per-client device tokens.",
            }
        )

    # 3. Downgrade overprivileged modifies/high_risk NHIs to read_only
    downgrade_candidates = [
        str(r.get("nhi_id") or "")
        for r in rows
        if r.get("category") == "ksm_applications" and r.get("editable")
    ]
    if downgrade_candidates:
        recommendations.append(
            {
                "action": "downgrade_to_read_only_tier",
                "target_nhis": sorted(downgrade_candidates),
                "estimated_nhis_saved": 0,
                "reason": f"{len(downgrade_candidates)} KSM application(s) use 'modifies' (editable) access; downgrade to 'read_only' to reduce blast radius and tier risk profile.",
            }
        )

    reclaimable_count = len(reclaimable_ids)
    optimized_count = max(0, provisioned - reclaimable_count)
    recommended_tier, recommended_limit = _infer_tier_for_count(max(1, optimized_count))

    current_util_pct = (
        round((provisioned / effective_limit) * 100.0, 1)
        if effective_limit is not None and effective_limit > 0
        else None
    )
    optimized_util_pct = (
        round((optimized_count / effective_limit) * 100.0, 1)
        if effective_limit is not None and effective_limit > 0
        else None
    )
    headroom = max(0, effective_limit - provisioned) if effective_limit is not None else None

    if (
        effective_limit is not None
        and recommended_limit < effective_limit
        and current_tier != "custom"
    ):
        recommendations.append(
            {
                "action": "tier_rightsizing",
                "target_nhis": [],
                "estimated_nhis_saved": reclaimable_count,
                "reason": (
                    f"Reclaiming {reclaimable_count} NHI(s) reduces count from {provisioned} to "
                    f"{optimized_count}, fitting within the '{recommended_tier}' tier (limit {recommended_limit})."
                ),
            }
        )

    critical_violations = sum(1 for f in compliance_findings if f.get("severity") == "critical")
    tier_compliant = (
        ((provisioned <= effective_limit) and (critical_violations == 0))
        if effective_limit is not None
        else None
    )

    return {
        "current_tier": current_tier,
        "tier_limit": effective_limit,
        "recommended_tier": recommended_tier,
        "recommended_tier_limit": recommended_limit,
        "provisioned_nhis": provisioned,
        "active_nhis": active,
        "reclaimable_nhis_count": reclaimable_count,
        "optimized_nhi_count": optimized_count,
        "current_utilization_pct": current_util_pct,
        "optimized_utilization_pct": optimized_util_pct,
        "headroom_nhis": headroom,
        "over_limit_by": max(0, provisioned - effective_limit)
        if effective_limit is not None
        else None,
        "entitlement_source": "explicit" if effective_limit is not None else "unknown",
        "tier_compliant": tier_compliant,
        "recommendations": recommendations,
    }


def run_nhi_audit_report(
    *,
    provider: Any | None = None,
    manifest_paths: Sequence[str | Path] = (),
    manifest_documents: Sequence[tuple[str, Mapping[str, Any]]] | None = None,
    tier_limit: int | None = None,
    created: str = "year_to_date",
    sanitize_uids: bool = False,
    quiet: bool = False,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Run unified NHI inventory, tier compliance, and license optimization audit."""
    all_rows: list[dict[str, Any]] = []
    sources: list[str] = []
    succeeded_sources: list[str] = []
    degraded_sources: list[str] = []

    # 1. Load from declarative manifests if supplied
    for mp in manifest_paths:
        path_obj = Path(mp)
        doc = read_manifest_document(path_obj)
        extracted = _extract_nhis_from_manifest_doc(doc, f"manifest:{path_obj.name}")
        all_rows.extend(extracted)
        src_label = f"manifest:{path_obj.name}"
        sources.append(src_label)
        succeeded_sources.append(src_label)

    # Callers that already performed bounded reads can provide parsed documents
    # without reopening a mutable source path. Even an empty supplied sequence
    # explicitly selects offline reporting.
    if manifest_documents is not None:
        if not manifest_documents:
            succeeded_sources.append("offline")
        for source_label, supplied_doc in manifest_documents:
            all_rows.extend(_extract_nhis_from_manifest_doc(supplied_doc, source_label))
            sources.append(source_label)
            succeeded_sources.append(source_label)

    # 2. Load from provider or live Commander when no manifests or in hybrid mode
    includes_ksm_devices = True
    if provider is not None or (not manifest_paths and manifest_documents is None):
        (
            live_rows,
            live_sources,
            live_succeeded,
            live_degraded,
            live_includes_ksm,
        ) = _collect_live_commander_nhis_with_status(
            provider=provider,
            created=created,
            keeper_bin=keeper_bin,
            config_file=config_file,
            password=password,
        )
        all_rows.extend(live_rows)
        sources.extend(live_sources)
        succeeded_sources.extend(live_succeeded)
        degraded_sources.extend(live_degraded)
        if not manifest_paths and manifest_documents is None:
            includes_ksm_devices = live_includes_ksm

    all_rows = [_normalize_control_evidence(row) for row in all_rows]

    # Unite only identities linked by concrete UID or declared marker handles.
    # A matching display title is not proof that two NHIs are the same entity.
    parents = list(range(len(all_rows)))
    seen: dict[tuple[str, str], int] = {}

    def find(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    for index, row in enumerate(all_rows):
        category = str(row.get("category") or "")
        for alias in (row.get("nhi_id"), row.get("uid_ref"), row.get("keeper_uid")):
            if alias in (None, ""):
                continue
            key = (category, str(alias))
            if key in seen:
                left, right = find(index), find(seen[key])
                parents[max(left, right)] = min(left, right)
            seen[key] = index
    deduped_map: dict[int, dict[str, Any]] = {}
    for index, row in enumerate(all_rows):
        group_index = find(index)
        if group_index not in deduped_map:
            deduped_map[group_index] = dict(row)
        else:
            existing = deduped_map[group_index]
            unknown_fields = set(existing.get("unknown_fields") or []) & set(
                row.get("unknown_fields") or []
            )
            for field, value in row.items():
                if not existing.get(field) and value is not None:
                    existing[field] = value
            for control in ("requires_human_approval", "pinned", "active"):
                if row.get(control) is False:
                    existing[control] = False
            existing["unknown_fields"] = sorted(unknown_fields)
            # An observed permission is never hidden by a default manifest false.
            if row.get("editable") is True:
                existing["editable"] = True
                existing["access_tier"] = _normalize_access_tier(
                    existing.get("access_tier"), editable=True
                )
    rows = sorted(
        deduped_map.values(),
        key=lambda r: (str(r.get("category") or ""), str(r.get("nhi_id") or "")),
    )

    overlap_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        overlap_groups.setdefault(
            (str(row.get("category") or ""), str(row.get("name") or "")), []
        ).append(row)
    possible_overlap = any(
        name and len(group) > 1 and len({str(row.get("source") or "") for row in group}) > 1
        for (_, name), group in overlap_groups.items()
    )

    by_category: dict[str, int] = {
        "pam_users": 0,
        "pam_resources": 0,
        "pam_gateways": 0,
        "ksm_applications": 0,
        "ai_and_mcp_agents": 0,
        "scim_and_api_keys": 0,
    }
    by_tier: dict[str, int] = {
        "read_only": 0,
        "modifies": 0,
        "high_risk": 0,
    }
    for r in rows:
        cat = str(r.get("category") or "ai_and_mcp_agents")
        by_category[cat] = by_category.get(cat, 0) + 1
        t = str(r.get("access_tier") or "read_only")
        by_tier[t] = by_tier.get(t, 0) + 1

    active_count = sum(1 for r in rows if r.get("active") is True)
    dormant_count = sum(
        1 for r in rows if r.get("active") is False or _is_expired(r.get("expires_at"))
    )

    compliance = _evaluate_tier_compliance(rows)
    optimization = _evaluate_tier_optimization(
        rows,
        tier_limit=tier_limit,
        compliance_findings=compliance["findings"],
    )

    optimization["capacity_compliant"] = (
        (len(rows) <= tier_limit) if tier_limit is not None and tier_limit > 0 else None
    )
    optimization["control_compliant"] = (
        False if compliance["non_compliant_nhis"] else None if compliance["unknown_nhis"] else True
    )
    if optimization["capacity_compliant"] is False or optimization["control_compliant"] is False:
        optimization["tier_compliant"] = False
    elif optimization["capacity_compliant"] is True and optimization["control_compliant"] is True:
        optimization["tier_compliant"] = True
    else:
        optimization["tier_compliant"] = None
    if possible_overlap:
        optimization["tier_compliant"] = None
        optimization["capacity_compliant"] = None
        optimization["identity_count_note"] = (
            "Matching display names across unlinked sources may overlap; total_nhis counts observed identities, not a proven unique tenant count."
        )

    safe_rows = prepare_report_rows(
        rows,
        sanitize_uids=sanitize_uids,
        quiet=quiet,
        fingerprint_keys=("nhi_id", "keeper_uid", "uid_ref"),
    )
    safe_findings = prepare_report_rows(
        compliance["findings"],
        sanitize_uids=sanitize_uids,
        quiet=quiet,
        fingerprint_keys=("nhi_id",),
    )
    compliance_out = dict(compliance)
    compliance_out["findings"] = safe_findings
    optimization_out = dict(optimization)

    if sanitize_uids or quiet:
        safe_gaps: list[dict[str, Any]] = []
        for gap in compliance_out.get("evidence_gaps") or []:
            if not isinstance(gap, Mapping):
                continue
            gap_copy = dict(gap)
            gap_id = gap_copy.get("nhi_id")
            if isinstance(gap_id, str) and gap_id:
                gap_copy["nhi_id"] = _fingerprint_uid(gap_id)
            safe_gaps.append(gap_copy)
        compliance_out["evidence_gaps"] = safe_gaps

        safe_recs: list[dict[str, Any]] = []
        for rec in optimization_out.get("recommendations") or []:
            if not isinstance(rec, Mapping):
                continue
            rec_copy = dict(rec)
            targets = rec_copy.get("target_nhis")
            if isinstance(targets, list):
                rec_copy["target_nhis"] = [
                    _fingerprint_uid(item) if isinstance(item, str) and item else item
                    for item in targets
                ]
            reason = rec_copy.get("reason")
            if isinstance(reason, str) and reason:
                rec_copy["reason"] = sanitize_report_text(reason)
            safe_recs.append(rec_copy)
        optimization_out["recommendations"] = safe_recs

    deduped_degraded = tuple(dict.fromkeys(degraded_sources))
    obs_status: ObservationStatus
    if not deduped_degraded:
        obs_status = "complete"
        obs_verified_empty = len(rows) == 0
        obs_reason = ""
    elif succeeded_sources or len(rows) > 0:
        obs_status = "partial"
        obs_verified_empty = False
        obs_reason = f"degraded_sources:{','.join(deduped_degraded)}"
    else:
        obs_status = "failed"
        obs_verified_empty = False
        obs_reason = f"all_sources_failed:{','.join(deduped_degraded)}"
    if deduped_degraded:
        compliance_out["evidence_complete"] = False
        compliance_out["compliance_score_pct"] = None
    obs = ObservedSnapshot(
        items=tuple(safe_rows),
        status=obs_status,
        verified_empty=obs_verified_empty,
        degraded_sources=deduped_degraded,
        reason=obs_reason,
        source=",".join(sorted(set(sources)) or ["offline"]),
    )

    payload = {
        "keeper_manifest_report_version": 1,
        "command": "nhi-audit",
        "summary": {
            "total_nhis": len(rows),
            "identity_count_status": "possible_overlap"
            if possible_overlap
            else "deduplicated_by_proven_identity",
            "active_nhis": active_count,
            "dormant_or_orphan_nhis": dormant_count,
            "unknown_activity_nhis": sum(1 for r in rows if r.get("active") is None),
            "by_category": by_category,
            "by_tier": by_tier,
            "includes_ksm_devices": includes_ksm_devices,
        },
        "tier_compliance": compliance_out,
        "tier_optimization": optimization_out,
        "nhis": safe_rows,
        "meta": {
            "sources": sorted(set(sources)) or ["offline"],
            "created_window": created,
            "sanitize_uids": sanitize_uids,
            "observation": observation_to_meta_dict(obs),
        },
    }

    if sanitize_uids or quiet:
        identities = {
            str(value)
            for row in rows
            for key in ("nhi_id", "uid_ref", "keeper_uid")
            if (value := row.get(key)) not in (None, "")
        }
        if identities:
            pattern = re.compile(
                r"(?<![A-Za-z0-9_.:-])(?:"
                + "|".join(re.escape(v) for v in sorted(identities, key=len, reverse=True))
                + r")(?![A-Za-z0-9_.:-])"
            )

            def scrub(value: Any, *, key: str | None = None) -> Any:
                if key in PROTECTED_REPORT_SEMANTIC_KEYS:
                    if isinstance(value, str):
                        return value
                    if isinstance(value, list):
                        return [scrub(item) if isinstance(item, dict) else item for item in value]
                if isinstance(value, str):
                    if value.startswith("<uid:") and value.endswith(">"):
                        return value
                    return pattern.sub(lambda match: _fingerprint_uid(match.group(0)), value)
                if isinstance(value, list):
                    return [scrub(item) for item in value]
                if isinstance(value, dict):
                    return {k: scrub(item, key=str(k)) for k, item in value.items()}
                return value

            payload = scrub(payload)
    return payload


def render_nhi_audit_table(payload: Mapping[str, Any]) -> str:
    """Render human-readable Rich tables for NHI inventory, tier compliance, and optimization."""
    console = Console(file=io.StringIO(), force_terminal=False, record=True, width=110)
    summary = payload.get("summary") or {}
    compliance = payload.get("tier_compliance") or {}
    optimization = payload.get("tier_optimization") or {}
    by_cat = summary.get("by_category") or {}
    by_tier = summary.get("by_tier") or {}

    inv_table = Table(title="NHI Inventory & Tier Breakdown (Includes PAM + KSM + AI/MCP + SCIM)")
    inv_table.add_column("Metric / Category")
    inv_table.add_column("Count", justify="right")
    inv_table.add_column("Notes")
    inv_table.add_row(
        "Total Provisioned NHIs",
        safe_rich_text(summary.get("total_nhis", 0)),
        "All tracked non-human identities",
    )
    inv_table.add_row(
        "Active NHIs",
        safe_rich_text(summary.get("active_nhis", 0)),
        "Currently active / non-expired",
    )
    inv_table.add_row(
        "Dormant / Orphan NHIs",
        safe_rich_text(summary.get("dormant_or_orphan_nhis", 0)),
        "Reclaimable quota candidates",
    )
    inv_table.add_row(
        "PAM Users",
        safe_rich_text(by_cat.get("pam_users", 0)),
        "Rotated / active PAM user accounts",
    )
    inv_table.add_row(
        "PAM Resources",
        safe_rich_text(by_cat.get("pam_resources", 0)),
        "PAM machines, databases, directories",
    )
    inv_table.add_row(
        "PAM Gateways",
        safe_rich_text(by_cat.get("pam_gateways", 0)),
        "Keeper PAM Gateways",
    )
    inv_table.add_row(
        "KSM Applications",
        safe_rich_text(by_cat.get("ksm_applications", 0)),
        "Secrets Manager apps (bridged beyond nhi-report)",
    )
    inv_table.add_row(
        "AI & MCP Agents",
        safe_rich_text(by_cat.get("ai_and_mcp_agents", 0)),
        "NHI agents, AI agents, MCP servers, skills",
    )
    inv_table.add_row(
        "SCIM & Enterprise API Keys",
        safe_rich_text(by_cat.get("scim_and_api_keys", 0)),
        "Provisioning & automation tokens",
    )
    inv_table.add_row(
        "Access Tiers (AI-388)",
        safe_rich_text(
            f"RO={by_tier.get('read_only', 0)} / MOD={by_tier.get('modifies', 0)} / HIGH={by_tier.get('high_risk', 0)}"
        ),
        "read_only / modifies / high_risk",
    )
    console.print(inv_table)

    opt_table = Table(title="Tier Compliance & License Optimization")
    opt_table.add_column("Field")
    opt_table.add_column("Value")
    opt_table.add_row(
        "Current Tier / Limit",
        safe_rich_text(
            f"{optimization.get('current_tier')} ({optimization.get('tier_limit')} NHIs)"
        ),
    )
    opt_table.add_row(
        "Current Utilization",
        safe_rich_text(
            f"{optimization.get('current_utilization_pct')}% (headroom: {optimization.get('headroom_nhis')} NHIs)"
        ),
    )
    opt_table.add_row(
        "Reclaimable NHIs", safe_rich_text(optimization.get("reclaimable_nhis_count", 0))
    )
    opt_table.add_row(
        "Optimized NHI Count / Tier",
        safe_rich_text(
            f"{optimization.get('optimized_nhi_count', 0)} NHIs -> {optimization.get('recommended_tier')} ({optimization.get('optimized_utilization_pct')}%)"
        ),
    )
    opt_table.add_row(
        "Compliance Score",
        safe_rich_text(
            f"{compliance.get('compliance_score_pct', 100.0)}% ({compliance.get('compliant_nhis', 0)}/{compliance.get('total_evaluated', 0)} compliant)"
        ),
    )
    opt_table.add_row(
        "Tier Compliant",
        "UNKNOWN"
        if optimization.get("tier_compliant") is None
        else ("YES" if optimization.get("tier_compliant") else "NO"),
    )
    console.print(opt_table)

    findings = compliance.get("findings") or []
    if findings:
        f_table = Table(title="NHI Tier Compliance Findings")
        f_table.add_column("Rule")
        f_table.add_column("Severity")
        f_table.add_column("NHI ID")
        f_table.add_column("Tier")
        f_table.add_column("Issue")
        for f in findings[:25]:
            if isinstance(f, Mapping):
                f_table.add_row(
                    safe_rich_text(f.get("rule_id") or ""),
                    safe_rich_text(f.get("severity") or ""),
                    safe_rich_text(f.get("nhi_id") or ""),
                    safe_rich_text(f.get("access_tier") or ""),
                    safe_rich_text(f.get("message") or ""),
                )
        console.print(f_table)

    recs = optimization.get("recommendations") or []
    if recs:
        r_table = Table(title="Optimization Recommendations")
        r_table.add_column("Action")
        r_table.add_column("NHIs Saved", justify="right")
        r_table.add_column("Recommendation")
        for rec in recs:
            if isinstance(rec, Mapping):
                r_table.add_row(
                    safe_rich_text(rec.get("action") or ""),
                    safe_rich_text(rec.get("estimated_nhis_saved") or 0),
                    safe_rich_text(rec.get("reason") or ""),
                )
        console.print(r_table)

    return console.export_text()


__all__ = [
    "STANDARD_TIER_THRESHOLDS",
    "_NHI_REPORT_COMMAND",
    "_collect_commander_nhi_report_in_process",
    "_collect_commander_nhi_report_in_process_with_status",
    "_collect_live_commander_nhis",
    "_collect_live_commander_nhis_with_status",
    "_evaluate_tier_compliance",
    "_evaluate_tier_optimization",
    "_extract_nhis_from_manifest_doc",
    "_infer_tier_for_count",
    "_is_expired",
    "_nhi_detail_source",
    "_normalize_access_tier",
    "_normalize_control_evidence",
    "render_nhi_audit_table",
    "run_nhi_audit_report",
]
