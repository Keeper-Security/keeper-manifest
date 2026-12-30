"""NHI collection and manifest extraction helpers for NHI audit reporting."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import (
    is_commander_cli_provider,
    mapping_error_reason,
    normalize_report_bool,
    provider_report_source,
)
from keeper_manifest.cli._report.ksm_usage import run_ksm_usage_report

_NHI_REPORT_COMMAND = ["nhi-report", "--format", "json"]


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
                    "requires_human_approval": normalize_report_bool(
                        item.get("requires_human_approval")
                    ),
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
    from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
        import_commander_module,
    )

    try:
        nhi_mod: Any = import_commander_module("keepercommander.commands.nhi_report")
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
