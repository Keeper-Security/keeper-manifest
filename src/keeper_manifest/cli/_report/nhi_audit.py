"""NHI (Non-Human Identity) inventory, tier compliance, and license optimization report.

Unifies Keeper Commander's ``nhi-report`` (PAM Users, PAM Resources, PAM Gateways),
Keeper Secrets Manager applications/devices (which ``nhi-report`` excludes by default),
Enterprise SCIM/API keys, and declarative AI/MCP/NHI manifests (``nhi-agent.v1``,
``ai-agent.v1``, ``mcp-server-allowlist.v1``, ``agentic-skill-policy.v1``, ``ksm.v1``)
into a single customer-facing NHI audit and tier-optimization report.
"""

from __future__ import annotations

import io
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import (
    PROTECTED_REPORT_SEMANTIC_KEYS,
    _fingerprint_uid,
    is_commander_cli_provider,
    mapping_error_reason,
    normalize_report_bool,
    observation_to_meta_dict,
    prepare_report_rows,
    provider_report_source,
    sanitize_report_text,
)
from keeper_manifest.cli._report.ksm_usage import run_ksm_usage_report
from keeper_manifest.core.interfaces import ObservationStatus, ObservedSnapshot
from keeper_manifest.core.manifest import read_manifest_document

_NHI_REPORT_COMMAND = ["nhi-report", "--format", "json"]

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


def _normalize_access_tier(raw_tier: Any, *, editable: bool | None = None) -> str:
    """Normalize access/risk level to Desktop 18.7 AI-388 tiers: read_only, modifies, high_risk."""
    val = str(raw_tier or "").strip().lower().replace("-", "_")
    if val in ("high_risk", "critical", "high", "admin", "privileged"):
        return "high_risk"
    if val in ("modifies", "write", "read_write", "medium", "editable"):
        return "modifies"
    if editable:
        return "modifies"
    if val in ("read_only", "readonly", "read", "low"):
        return "read_only"
    return "read_only" if editable is False else "unknown"


def _is_expired(expires_at: Any) -> bool:
    """Return True when an ISO-8601 date/timestamp string is in the past."""
    if not expires_at or not isinstance(expires_at, str):
        return False
    text = expires_at.strip()
    if not text:
        return False
    try:
        if "T" in text:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        else:
            dt = datetime.fromisoformat(f"{text}T00:00:00+00:00")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt < datetime.now(UTC)
    except ValueError:
        return False


def _extract_nhis_from_manifest_doc(
    doc: Mapping[str, Any], source_label: str
) -> list[dict[str, Any]]:
    """Extract normalized NHI rows from a parsed declarative manifest dictionary."""
    schema = str(doc.get("schema") or "").strip()
    rows: list[dict[str, Any]] = []

    if schema == "nhi-agent.v1":
        for agent in doc.get("resources") or doc.get("agents") or []:
            if not isinstance(agent, Mapping):
                continue
            uid = str(agent.get("uid_ref") or agent.get("name") or "")
            raw_tier = (
                agent.get("permission_tier")
                or agent.get("access_tier")
                or agent.get("risk_level")
                or "read_only"
            )
            rot_status = str(agent.get("rotation_status") or "active").lower()
            status = str(
                agent.get("status") or ("expired" if rot_status == "expired" else "active")
            ).lower()
            exp = agent.get("expiration") or agent.get("expires_at")
            rot_days = agent.get("rotation_schedule_days")
            if rot_days is None:
                if rot_status == "compliant":
                    rot_days = 30
                elif isinstance(agent.get("secret_age_days"), int):
                    rot_days = int(agent["secret_age_days"])
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(agent.get("name") or uid),
                    "category": "ai_and_mcp_agents",
                    "nhi_type": str(agent.get("type") or agent.get("agent_type") or "nhi_agent"),
                    "access_tier": _normalize_access_tier(raw_tier),
                    "owner": str(agent.get("owner_email") or agent.get("owner") or ""),
                    "status": status,
                    "active": status == "active" and not _is_expired(exp),
                    "rotation_schedule_days": rot_days,
                    "requires_human_approval": bool(
                        agent.get("requires_human_approval") or agent.get("approval_channel")
                    ),
                    "expires_at": exp,
                    "pinned": True,
                    "key_count": len(agent.get("scope") or agent.get("allowed_record_refs") or [])
                    or 1,
                    "source": source_label,
                }
            )

    elif schema == "ai-agent.v1":
        for agent in doc.get("agents") or []:
            if not isinstance(agent, Mapping):
                continue
            uid = str(agent.get("uid_ref") or agent.get("name") or "")
            raw_tier = agent.get("access_tier") or agent.get("risk_tier") or "modifies"
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(agent.get("name") or uid),
                    "category": "ai_and_mcp_agents",
                    "nhi_type": "ai_agent",
                    "access_tier": _normalize_access_tier(raw_tier),
                    "owner": str(agent.get("owner") or agent.get("owner_email") or ""),
                    "status": str(agent.get("status") or "active").lower(),
                    "active": True,
                    "rotation_schedule_days": agent.get("rotation_schedule_days"),
                    "requires_human_approval": bool(agent.get("requires_human_approval")),
                    "expires_at": agent.get("expires_at"),
                    "pinned": True,
                    "key_count": len(agent.get("secret_refs") or agent.get("allowed_records") or [])
                    or 1,
                    "source": source_label,
                }
            )

    elif schema == "mcp-server-allowlist.v1":
        for srv in doc.get("servers") or []:
            if not isinstance(srv, Mapping):
                continue
            uid = str(srv.get("uid_ref") or srv.get("name") or "")
            raw_tier = (
                srv.get("permission_tier")
                or srv.get("access_tier")
                or srv.get("risk_level")
                or "read_only"
            )
            has_pin = bool(srv.get("sha256_pin") or srv.get("version_constraint"))
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(srv.get("name") or uid),
                    "category": "ai_and_mcp_agents",
                    "nhi_type": "mcp_server",
                    "access_tier": _normalize_access_tier(raw_tier),
                    "owner": str(srv.get("approved_by") or srv.get("owner") or ""),
                    "status": "active",
                    "active": True,
                    "rotation_schedule_days": srv.get("rotation_schedule_days") or 90,
                    "requires_human_approval": bool(
                        srv.get("requires_human_approval") or srv.get("approval_channel")
                    ),
                    "expires_at": srv.get("expires_at"),
                    "pinned": has_pin,
                    "key_count": len(srv.get("allowed_tools") or []) or 1,
                    "source": source_label,
                }
            )

    elif schema == "agentic-skill-policy.v1":
        for skill in doc.get("skills") or []:
            if not isinstance(skill, Mapping):
                continue
            uid = str(skill.get("uid_ref") or skill.get("skill_id") or skill.get("name") or "")
            raw_tier = (
                skill.get("permission_tier")
                or skill.get("access_tier")
                or skill.get("risk_level")
                or "read_only"
            )
            has_pin = bool(skill.get("sha256_pin") or skill.get("version_constraint"))
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(skill.get("name") or uid),
                    "category": "ai_and_mcp_agents",
                    "nhi_type": "agentic_skill",
                    "access_tier": _normalize_access_tier(raw_tier),
                    "owner": str(skill.get("approved_by") or skill.get("owner") or ""),
                    "status": "active",
                    "active": True,
                    "rotation_schedule_days": 90,
                    "requires_human_approval": bool(
                        skill.get("requires_human_approval")
                        or skill.get("kepm_privilege_policy")
                        or skill.get("kepm_policy_ref")
                    ),
                    "expires_at": None,
                    "pinned": has_pin,
                    "key_count": 1,
                    "source": source_label,
                }
            )

    elif schema in ("ksm.v1", "keeper-ksm.v1"):
        shares = [
            s
            for s in (doc.get("record_shares") or doc.get("shares") or [])
            if isinstance(s, Mapping)
        ]
        for app in doc.get("apps") or doc.get("applications") or []:
            if not isinstance(app, Mapping):
                continue
            uid = str(app.get("uid_ref") or app.get("name") or "")
            app_shares = [
                s
                for s in shares
                if str(s.get("app_uid_ref") or "").endswith(uid) or s.get("app_uid_ref") == uid
            ]
            permissions = [normalize_report_bool(share.get("editable")) for share in app_shares]
            if "editable" in app:
                permissions.append(normalize_report_bool(app.get("editable")))
            any_editable = (
                True
                if any(p is True for p in permissions)
                else None
                if any(p is None for p in permissions)
                else False
            )
            share_targets = tuple(
                sorted(
                    str(s.get("record_uid_ref") or s.get("folder_uid_ref") or "")
                    for s in app_shares
                    if s.get("record_uid_ref") or s.get("folder_uid_ref")
                )
            )
            key_count = len(app_shares) or int(app.get("key_count") or 0)
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(app.get("name") or uid),
                    "category": "ksm_applications",
                    "nhi_type": "ksm_application",
                    "access_tier": _normalize_access_tier(
                        app.get("access_tier"), editable=any_editable
                    ),
                    "owner": str(app.get("owner") or doc.get("manager") or ""),
                    "status": "active" if key_count > 0 else "dormant",
                    "active": key_count > 0,
                    "rotation_schedule_days": app.get("rotation_schedule_days") or 90,
                    "requires_human_approval": bool(app.get("requires_human_approval")),
                    "expires_at": app.get("expires_at"),
                    "pinned": True,
                    "editable": any_editable,
                    "key_count": key_count,
                    "share_fingerprint": ",".join(share_targets),
                    "source": source_label,
                }
            )

    elif schema in ("pam-environment.v1", "keeper-pam.v1"):
        for gw in doc.get("gateways") or []:
            if isinstance(gw, Mapping):
                uid = str(gw.get("uid_ref") or gw.get("name") or "")
                rows.append(
                    {
                        "nhi_id": uid,
                        "name": str(gw.get("name") or uid),
                        "category": "pam_gateways",
                        "nhi_type": "pam_gateway",
                        "access_tier": "high_risk",
                        "owner": str(gw.get("owner") or doc.get("manager") or ""),
                        "status": "active",
                        "active": True,
                        "rotation_schedule_days": 90,
                        "requires_human_approval": True,
                        "expires_at": None,
                        "pinned": True,
                        "key_count": 1,
                        "source": source_label,
                    }
                )
        for rec in doc.get("records") or []:
            if not isinstance(rec, Mapping):
                continue
            uid = str(rec.get("uid_ref") or rec.get("title") or "")
            rtype = str(rec.get("record_type") or rec.get("type") or "pamMachine")
            is_user = "user" in rtype.lower() or "directory" in rtype.lower()
            has_rot = bool(rec.get("rotation") or rec.get("rotation_schedule"))
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(rec.get("title") or uid),
                    "category": "pam_users" if is_user else "pam_resources",
                    "nhi_type": rtype,
                    "access_tier": "modifies" if is_user else "high_risk",
                    "owner": str(rec.get("owner") or doc.get("manager") or ""),
                    "status": "active",
                    "active": True,
                    "rotation_schedule_days": 30 if has_rot else None,
                    "requires_human_approval": True,
                    "expires_at": None,
                    "pinned": True,
                    "key_count": 1,
                    "source": source_label,
                }
            )

    elif schema in ("enterprise-api-key.v1", "scim.v1"):
        items = (
            doc.get("api_keys")
            or doc.get("keys")
            or doc.get("endpoints")
            or doc.get("scim_configs")
            or []
        )
        for item in items:
            if not isinstance(item, Mapping):
                continue
            uid = str(item.get("uid_ref") or item.get("name") or "")
            rows.append(
                {
                    "nhi_id": uid,
                    "name": str(item.get("name") or uid),
                    "category": "scim_and_api_keys",
                    "nhi_type": "scim_token" if schema == "scim.v1" else "enterprise_api_key",
                    "access_tier": _normalize_access_tier(item.get("access_tier") or "high_risk"),
                    "owner": str(item.get("owner") or doc.get("manager") or ""),
                    "status": "active",
                    "active": not _is_expired(item.get("expires_at")),
                    "rotation_schedule_days": item.get("rotation_schedule_days"),
                    "requires_human_approval": bool(item.get("requires_human_approval", True)),
                    "expires_at": item.get("expires_at"),
                    "pinned": True,
                    "key_count": 1,
                    "source": source_label,
                }
            )

    identities: dict[str, Mapping[str, Any]] = {}

    def collect(node: Any) -> None:
        if isinstance(node, Mapping):
            if node.get("uid_ref"):
                identities[str(node["uid_ref"])] = node
            for value in node.values():
                collect(value)
        elif isinstance(node, list):
            for value in node:
                collect(value)

    collect(doc)
    for row in rows:
        declared = identities.get(str(row.get("nhi_id") or ""), {})
        row["owner"] = declared.get(
            "owner_email",
            declared.get("owner", declared.get("approved_by", doc.get("manager", ""))),
        )
        # Manifest dictionaries are declarations, not evidence of deployed defaults.
        # Preserve explicit false controls; absent approval/schedule stays unknown.
        row["requires_human_approval"] = normalize_report_bool(
            declared.get("requires_human_approval")
        )
        row["rotation_schedule_days"] = declared.get("rotation_schedule_days")
        if "pinned" in declared:
            row["pinned"] = normalize_report_bool(declared["pinned"])
        elif row.get("nhi_type") not in {"mcp_server", "agentic_skill"}:
            row["pinned"] = None
        if "active" in declared:
            row["active"] = normalize_report_bool(declared["active"])
        elif "status" in declared:
            status = str(declared["status"]).casefold()
            row["active"] = (
                True
                if status == "active"
                else False
                if status in {"inactive", "dormant", "expired", "disabled"}
                else None
            )
        elif row.get("category") != "ksm_applications":
            row["active"] = None
        raw_tier = (
            declared.get("permission_tier")
            or declared.get("access_tier")
            or declared.get("risk_level")
            or declared.get("risk_tier")
        )
        row["access_tier"] = _normalize_access_tier(
            raw_tier, editable=normalize_report_bool(row.get("editable"))
        )
        row["uid_ref"] = declared.get("uid_ref")
        row["keeper_uid"] = (
            declared.get("keeper_uid") or declared.get("record_uid") or declared.get("app_uid")
        )
    return rows


def _collect_live_commander_nhis(
    *,
    provider: Any | None,
    created: str,
    keeper_bin: str | None,
    config_file: str | None,
    password: str | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect live NHIs from Commander ``nhi-report`` + KSM app usage + provider discovery."""
    rows, sources, _succeeded, _degraded, _includes_ksm = _collect_live_commander_nhis_with_status(
        provider=provider,
        created=created,
        keeper_bin=keeper_bin,
        config_file=config_file,
        password=password,
    )
    return rows, sources


def _collect_live_commander_nhis_with_status(
    *,
    provider: Any | None,
    created: str,
    keeper_bin: str | None,
    config_file: str | None,
    password: str | None,
) -> tuple[list[dict[str, Any]], list[str], list[str], list[str], bool]:
    """Collect live NHIs while tracking succeeded vs degraded discovery sources."""
    rows: list[dict[str, Any]] = []
    sources: list[str] = []
    succeeded_sources: list[str] = []
    degraded_sources: list[str] = []

    # 1. PAM Users, PAM Resources, and Gateways from in-process NhiReportCommand,
    #    provider.discover_nhi(), or batch CLI fallback.
    nhi_data: dict[str, Any] = {}
    in_process_attempted = False
    nhi_primary_src = "commander:nhi-report"
    nhi_primary_degraded = False
    if (
        provider is not None
        and is_commander_cli_provider(provider)
        and callable(getattr(provider, "_get_keeper_params", None))
    ):
        in_process_attempted = True
        nhi_data, in_process_ok = _collect_commander_nhi_report_in_process_with_status(
            provider, created=created
        )
        if in_process_ok:
            if nhi_data:
                sources.append("commander:nhi-report")
        elif not hasattr(provider, "discover_nhi"):
            nhi_primary_degraded = True
            degraded_sources.append("commander:nhi-report")

    if not nhi_data and provider is not None and hasattr(provider, "discover_nhi"):
        detail_src = _nhi_detail_source(provider, "nhi-report")
        nhi_primary_src = detail_src
        try:
            try:
                discovered = provider.discover_nhi({})
            except TypeError:
                discovered = provider.discover_nhi()
            if isinstance(discovered, Mapping):
                nhi_data = dict(discovered)
                sources.append(detail_src)
                if isinstance(nhi_data.get("agents"), (list, tuple)) and nhi_data.get("agents"):
                    sources.append(_nhi_detail_source(provider, "vault-nhi"))
            else:
                nhi_primary_degraded = True
                degraded_sources.append(detail_src)
        except Exception:
            nhi_data = {}
            nhi_primary_degraded = True
            degraded_sources.append(detail_src)
    elif (
        provider is not None and not in_process_attempted and not hasattr(provider, "discover_nhi")
    ):
        skipped_nhi_src = _nhi_detail_source(provider, "nhi-report")
        nhi_primary_src = skipped_nhi_src
        nhi_primary_degraded = True
        degraded_sources.append(skipped_nhi_src)
    elif in_process_attempted and not nhi_data and nhi_primary_degraded:
        if "commander:nhi-report" not in degraded_sources:
            degraded_sources.append("commander:nhi-report")

    if not nhi_data and provider is None:
        try:
            raw = keeper_runner.run_keeper_batch(
                [*_NHI_REPORT_COMMAND, "--created", created],
                keeper_bin=keeper_bin,
                config_file=config_file,
                password=password,
            )
            parsed = json.loads(raw) if (raw and raw.strip()) else None
            if isinstance(parsed, Mapping):
                nhi_data = {"nhi_report": dict(parsed)}
                sources.append("commander:nhi-report")
            else:
                nhi_primary_degraded = True
                degraded_sources.append("commander:nhi-report")
        except Exception:
            nhi_data = {}
            nhi_primary_degraded = True
            degraded_sources.append("commander:nhi-report")

    nhi_rep_source = _nhi_detail_source(provider, "nhi-report")
    vault_nhi_source = _nhi_detail_source(provider, "vault-nhi")
    nhi_rep: Mapping[str, Any] = nhi_data
    if "nhi_report" in nhi_data:
        if isinstance(nhi_data["nhi_report"], Mapping):
            nhi_rep = nhi_data["nhi_report"]
        else:
            nhi_rep = {}
            nhi_primary_degraded = True
            if nhi_primary_src not in degraded_sources:
                degraded_sources.append(nhi_primary_src)
    nhi_extracted_count = 0
    if isinstance(nhi_data, Mapping) and mapping_error_reason(nhi_data):
        nhi_primary_degraded = True
        if nhi_primary_src not in degraded_sources:
            degraded_sources.append(nhi_primary_src)
    if isinstance(nhi_rep, Mapping):
        if mapping_error_reason(nhi_rep):
            nhi_primary_degraded = True
            if nhi_primary_src not in degraded_sources:
                degraded_sources.append(nhi_primary_src)
        for source_key, category, kind, default_tier in (
            ("pam_users", "pam_users", "pam_user", "modifies"),
            ("pam_resources", "pam_resources", "pam_resource", "high_risk"),
            ("gateways", "pam_gateways", "pam_gateway", "high_risk"),
        ):
            if source_key not in nhi_rep:
                continue
            raw_seq = nhi_rep[source_key]
            if not isinstance(raw_seq, (list, tuple)):
                nhi_primary_degraded = True
                if nhi_primary_src not in degraded_sources:
                    degraded_sources.append(nhi_primary_src)
                continue
            for entry in raw_seq:
                if not isinstance(entry, Mapping) and not (
                    isinstance(entry, str) and entry.strip()
                ):
                    nhi_primary_degraded = True
                    if nhi_primary_src not in degraded_sources:
                        degraded_sources.append(nhi_primary_src)
                    continue
                metadata = dict(entry) if isinstance(entry, Mapping) else {"uid": entry.strip()}
                identity_values = (
                    metadata.get("keeper_uid"),
                    metadata.get("uid"),
                    metadata.get("uid_ref"),
                )
                uid = next(
                    (v.strip() for v in identity_values if isinstance(v, str) and v.strip()), ""
                )
                if not uid:
                    nhi_primary_degraded = True
                    if nhi_primary_src not in degraded_sources:
                        degraded_sources.append(nhi_primary_src)
                    continue
                nhi_extracted_count += 1
                rows.append(
                    {
                        "nhi_id": uid,
                        "keeper_uid": metadata.get("keeper_uid") or metadata.get("uid"),
                        "uid_ref": metadata.get("uid_ref"),
                        "name": str(metadata.get("name") or metadata.get("title") or uid),
                        "category": category,
                        "nhi_type": kind,
                        "access_tier": _normalize_access_tier(metadata.get("access_tier")),
                        "owner": metadata.get("owner"),
                        "status": metadata.get("status", "active"),
                        "active": metadata.get("active"),
                        "rotation_schedule_days": metadata.get("rotation_schedule_days"),
                        "requires_human_approval": metadata.get("requires_human_approval"),
                        "expires_at": metadata.get("expires_at"),
                        "pinned": metadata.get("pinned"),
                        "key_count": metadata.get("key_count", 1),
                        "source": nhi_rep_source,
                        "unknown_fields": [
                            key
                            for key in (
                                "owner",
                                "rotation_schedule_days",
                                "requires_human_approval",
                                "pinned",
                            )
                            if key not in metadata
                        ],
                    }
                )

    raw_agents = nhi_data.get("agents")
    if "agents" in nhi_data:
        if not isinstance(raw_agents, (list, tuple)):
            nhi_primary_degraded = True
            if vault_nhi_source not in degraded_sources:
                degraded_sources.append(vault_nhi_source)
            raw_agents = []
        elif any(not isinstance(a, Mapping) for a in raw_agents):
            nhi_primary_degraded = True
            if vault_nhi_source not in degraded_sources:
                degraded_sources.append(vault_nhi_source)
    for agent in raw_agents or []:
        if not isinstance(agent, Mapping):
            continue
        identity_values = (agent.get("uid"), agent.get("uid_ref"), agent.get("name"))
        uid = next((v.strip() for v in identity_values if isinstance(v, str) and v.strip()), "")
        if not uid:
            nhi_primary_degraded = True
            if vault_nhi_source not in degraded_sources:
                degraded_sources.append(vault_nhi_source)
            continue
        nhi_extracted_count += 1
        rows.append(
            {
                "nhi_id": uid,
                "name": str(agent.get("name") or agent.get("title") or uid),
                "category": "ai_and_mcp_agents",
                "nhi_type": str(agent.get("agent_type") or "nhi_agent"),
                "access_tier": _normalize_access_tier(
                    agent.get("access_tier") or agent.get("risk_level")
                ),
                "owner": agent.get("owner"),
                "unknown_fields": [
                    key
                    for key in (
                        "owner",
                        "rotation_schedule_days",
                        "requires_human_approval",
                        "pinned",
                    )
                    if key not in agent
                ],
                "status": str(agent.get("status") or "active").lower(),
                "active": agent.get(
                    "active",
                    (str(agent["status"]).lower() == "active") if "status" in agent else None,
                ),
                "rotation_schedule_days": agent.get("rotation_schedule_days"),
                "requires_human_approval": agent.get("requires_human_approval"),
                "expires_at": agent.get("expires_at"),
                "pinned": agent.get("pinned"),
                "key_count": 1,
                "source": vault_nhi_source,
            }
        )

    if not nhi_primary_degraded or nhi_extracted_count > 0:
        succeeded_sources.append(nhi_primary_src)

    # 2. KSM Applications (bridges Commander nhi-report's exclusion of KSM devices)
    ksm_supported = (
        provider is None
        or (
            is_commander_cli_provider(provider)
            and callable(getattr(provider, "_get_keeper_params", None))
        )
        or hasattr(provider, "discover_ksm_state")
        or hasattr(provider, "discover_ksm_apps")
    )
    includes_ksm_devices = bool(ksm_supported)
    if not ksm_supported:
        degraded_sources.append("ksm-usage")
    else:
        try:
            ksm_payload = run_ksm_usage_report(
                provider=provider,
                sanitize_uids=False,
                quiet=False,
                keeper_bin=keeper_bin,
                config_file=config_file,
                password=password,
            )
            if ksm_payload.get("warning") == "ksm_unavailable":
                degraded_sources.append("ksm-usage")
                includes_ksm_devices = False
            else:
                ksm_obs = (ksm_payload.get("meta") or {}).get("observation") or {}
                ksm_status = ksm_obs.get("status")
                if ksm_status == "failed":
                    degraded_sources.append("ksm-usage")
                elif ksm_status == "partial":
                    succeeded_sources.append("ksm-usage")
                    degraded_sources.append("ksm-usage")
                else:
                    succeeded_sources.append("ksm-usage")
                ksm_apps = ksm_payload.get("apps") or []
                if ksm_apps:
                    sources.append(
                        str((ksm_payload.get("meta") or {}).get("source") or "ksm-usage")
                    )
                for app in ksm_apps:
                    if not isinstance(app, Mapping):
                        continue
                    app_uid = str(app.get("app_uid") or app.get("uid_ref") or app.get("name") or "")
                    raw_kc = app.get("key_count")
                    key_count_known = bool(app.get("key_count_known", raw_kc is not None))
                    key_count: int | None = int(raw_kc) if raw_kc is not None else None
                    last_access = app.get("last_access_at")
                    is_active = (
                        True
                        if (key_count is not None and key_count > 0) or last_access
                        else False
                        if key_count_known
                        else None
                    )
                    rows.append(
                        {
                            "nhi_id": app_uid,
                            "name": str(app.get("name") or app_uid),
                            "category": "ksm_applications",
                            "nhi_type": "ksm_application",
                            "access_tier": (
                                _normalize_access_tier(
                                    app.get("access_tier"),
                                    editable=normalize_report_bool(app.get("editable")),
                                )
                                if app.get("access_tier") is not None
                                or app.get("editable") is not None
                                else "unknown"
                            ),
                            "owner": app.get("owner"),
                            "uid_ref": app.get("uid_ref"),
                            "keeper_uid": app.get("app_uid"),
                            "share_fingerprint": app.get("share_fingerprint"),
                            "unknown_fields": app.get("unknown_fields", []),
                            "status": "active"
                            if is_active is True
                            else "dormant"
                            if is_active is False
                            else "unknown",
                            "active": is_active,
                            "rotation_schedule_days": app.get("rotation_schedule_days"),
                            "requires_human_approval": app.get("requires_human_approval"),
                            "expires_at": None,
                            "pinned": app.get("pinned"),
                            "editable": normalize_report_bool(app.get("editable")),
                            "key_count": key_count,
                            "last_access_at": last_access,
                            "source": "ksm-usage",
                        }
                    )
        except Exception:
            degraded_sources.append("ksm-usage")
            includes_ksm_devices = False

    return rows, sources, succeeded_sources, degraded_sources, includes_ksm_devices


def _nhi_detail_source(provider: Any | None, detail: str) -> str:
    base = provider_report_source(provider, commander_detail=detail)
    return base if ":" in base else f"{base}:{detail}"


def _collect_commander_nhi_report_in_process(
    provider: Any,
    *,
    created: str,
) -> dict[str, Any]:
    """Execute ``NhiReportCommand`` in-process on shared ``KeeperParams`` (0 subprocesses)."""
    data, _ok = _collect_commander_nhi_report_in_process_with_status(provider, created=created)
    return data


def _collect_commander_nhi_report_in_process_with_status(
    provider: Any,
    *,
    created: str,
) -> tuple[dict[str, Any], bool]:
    """Execute ``NhiReportCommand`` in-process and report whether execution succeeded."""
    import importlib as _importlib  # noqa: PLC0415

    try:
        nhi_mod: Any = _importlib.import_module("keepercommander.commands.nhi_report")
        cmd_cls = getattr(nhi_mod, "NhiReportCommand", None)
        if cmd_cls is None:
            return {}, False

        def _run_once() -> Any:
            params = provider._get_keeper_params()
            return cmd_cls().execute(params, created=created, format="json")

        refresh = getattr(provider, "_with_keeper_session_refresh", None)
        raw = refresh(_run_once) if callable(refresh) else _run_once()
        if isinstance(raw, str) and raw.strip():
            parsed = json.loads(raw)
        elif isinstance(raw, Mapping):
            parsed = dict(raw)
        else:
            return {}, False
        if isinstance(parsed, Mapping):
            return {"nhi_report": dict(parsed)}, True
    except Exception:
        return {}, False
    return {}, False


def _normalize_control_evidence(row: dict[str, Any]) -> dict[str, Any]:
    """Keep actual controls tri-state and mark every required evidence gap."""
    row = dict(row)
    unknown = set(row.get("unknown_fields") or [])
    for key in ("requires_human_approval", "pinned", "editable", "active"):
        row[key] = normalize_report_bool(row.get(key))
    row["access_tier"] = _normalize_access_tier(
        row.get("access_tier"), editable=normalize_report_bool(row.get("editable"))
    )
    rotation = row.get("rotation_schedule_days")
    if isinstance(rotation, str) and rotation.strip().isdigit():
        rotation = int(rotation.strip())
    row["rotation_schedule_days"] = (
        rotation
        if isinstance(rotation, int) and not isinstance(rotation, bool) and rotation >= 0
        else None
    )
    if not isinstance(row.get("owner"), str):
        row["owner"] = None
    required = {"owner", "access_tier", "active"}
    if row["access_tier"] in {"modifies", "high_risk", "unknown"}:
        required.add("rotation_schedule_days")
    if row["access_tier"] in {"high_risk", "unknown"}:
        required.add("requires_human_approval")
    if row.get("nhi_type") in {"mcp_server", "agentic_skill"}:
        required.add("pinned")
    if row.get("category") == "ksm_applications":
        required.add("editable")
    # An explicit null or malformed value is just as unknown as an absent key.
    unknown = {key for key in unknown if key in required}
    unknown.update(
        key
        for key in required
        if row.get(key) is None or (key == "access_tier" and row.get(key) == "unknown")
    )
    if row.get("active") is None:
        row["status"] = "unknown"
    elif row.get("active") is False and row.get("status") == "active":
        row["status"] = "inactive"
    row["unknown_fields"] = sorted(unknown)
    return row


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
        str(summary.get("total_nhis", 0)),
        "All tracked non-human identities",
    )
    inv_table.add_row(
        "Active NHIs", str(summary.get("active_nhis", 0)), "Currently active / non-expired"
    )
    inv_table.add_row(
        "Dormant / Orphan NHIs",
        str(summary.get("dormant_or_orphan_nhis", 0)),
        "Reclaimable quota candidates",
    )
    inv_table.add_row(
        "PAM Users", str(by_cat.get("pam_users", 0)), "Rotated / active PAM user accounts"
    )
    inv_table.add_row(
        "PAM Resources", str(by_cat.get("pam_resources", 0)), "PAM machines, databases, directories"
    )
    inv_table.add_row("PAM Gateways", str(by_cat.get("pam_gateways", 0)), "Keeper PAM Gateways")
    inv_table.add_row(
        "KSM Applications",
        str(by_cat.get("ksm_applications", 0)),
        "Secrets Manager apps (bridged beyond nhi-report)",
    )
    inv_table.add_row(
        "AI & MCP Agents",
        str(by_cat.get("ai_and_mcp_agents", 0)),
        "NHI agents, AI agents, MCP servers, skills",
    )
    inv_table.add_row(
        "SCIM & Enterprise API Keys",
        str(by_cat.get("scim_and_api_keys", 0)),
        "Provisioning & automation tokens",
    )
    inv_table.add_row(
        "Access Tiers (AI-388)",
        f"RO={by_tier.get('read_only', 0)} / MOD={by_tier.get('modifies', 0)} / HIGH={by_tier.get('high_risk', 0)}",
        "read_only / modifies / high_risk",
    )
    console.print(inv_table)

    opt_table = Table(title="Tier Compliance & License Optimization")
    opt_table.add_column("Field")
    opt_table.add_column("Value")
    opt_table.add_row(
        "Current Tier / Limit",
        f"{optimization.get('current_tier')} ({optimization.get('tier_limit')} NHIs)",
    )
    opt_table.add_row(
        "Current Utilization",
        f"{optimization.get('current_utilization_pct')}% (headroom: {optimization.get('headroom_nhis')} NHIs)",
    )
    opt_table.add_row("Reclaimable NHIs", str(optimization.get("reclaimable_nhis_count", 0)))
    opt_table.add_row(
        "Optimized NHI Count / Tier",
        f"{optimization.get('optimized_nhi_count', 0)} NHIs -> {optimization.get('recommended_tier')} ({optimization.get('optimized_utilization_pct')}%)",
    )
    opt_table.add_row(
        "Compliance Score",
        f"{compliance.get('compliance_score_pct', 100.0)}% ({compliance.get('compliant_nhis', 0)}/{compliance.get('total_evaluated', 0)} compliant)",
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
                    str(f.get("rule_id") or ""),
                    str(f.get("severity") or ""),
                    str(f.get("nhi_id") or ""),
                    str(f.get("access_tier") or ""),
                    str(f.get("message") or ""),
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
                    str(rec.get("action") or ""),
                    str(rec.get("estimated_nhis_saved") or 0),
                    str(rec.get("reason") or ""),
                )
        console.print(r_table)

    return console.export_text()
