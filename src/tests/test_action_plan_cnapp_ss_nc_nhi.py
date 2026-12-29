"""Unit tests for the 4-point Concrete Action Plan:
1. Wire cspm-remediation.v1 to Commander pam cnapp (KC-1290) + Keeper Encrypter
2. Bridge Keeper Secrets Scanner (ss / keeper-ss) -> migrate & secret-scanner-bridge.v1
3. Wire Commander 18.1.9 Notification Center Approvals (KA-7597) & pam project cyberark-import (KC-1246/MM-18)
4. Align NHI & AI Governance Schemas with Admin Console 17.8.4/17.9.0 & KEPM v2.0-2.2 (KPAM-1776, KPAM-1668, AI-388)
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.cmd_migrate import migrate_group
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.ai.models_agentic_skill_policy import (
    load_agentic_skill_policy_manifest,
)
from keeper_manifest.core.domains.ai.models_nhi import load_nhi_manifest
from keeper_manifest.core.domains.compliance.cspm_diff import compute_cspm_diff
from keeper_manifest.core.domains.compliance.models_cspm import CspmRemediationManifestV1
from keeper_manifest.core.domains.integrations.models_mcp_allowlist import (
    load_mcp_allowlist_manifest,
)
from keeper_manifest.core.domains.pam.models_secret_scanner import SecretScannerBridgeManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.migrate.from_cyberark import (
    build_cyberark_import_kwargs,
    delegate_cyberark_pam_import,
)
from keeper_manifest.migrate.from_keeper_ss import (
    build_secret_scanner_bridge_manifest,
    load_keeper_ss_findings,
)
from keeper_manifest.providers._commander_mixins.device_approval import (
    approve_or_deny_notification,
    discover_notification_center_approvals,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_cspm_plan,
    apply_secret_scanner_plan,
    discover_cspm,
    discover_nhi,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    apply_workflow_gate_plan,
)


class _DummyProvider:
    def __init__(self, params: Any = None) -> None:
        self._params = params if params is not None else types.SimpleNamespace(record_cache={})
        self._manifest_source: dict[str, Any] = {}

    def _get_keeper_params(self) -> Any:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any) -> Any:
        return fn()


# ---------------------------------------------------------------------------
# Item 1: cspm-remediation.v1 -> Commander pam cnapp (KC-1290)
# ---------------------------------------------------------------------------


def test_cspm_cnapp_schema_and_diff_emit_config_and_queue_changes() -> None:
    doc = {
        "schema": "cspm-remediation.v1",
        "name": "acme-wiz-cnapp",
        "cnapp": {
            "uid_ref": "cnapp.wiz.prod",
            "network_uid": "NetUid1234567890abcdef",
            "provider": "wiz",
            "client_id": "wiz-client-id",
            "api_endpoint_url": "https://api.us1.app.wiz.io/graphql",
            "cnapp_config_record_uid": "EncRecUid1234567890abc",
            "queue_items": [
                {
                    "queue_id": 42,
                    "record_uid_ref": "PamRecUid1234567890abc",
                    "action": "rotate_credentials",
                }
            ],
        },
    }
    assert validate_manifest(doc) == "cspm-remediation.v1"
    manifest = CspmRemediationManifestV1.model_validate(doc)
    changes = compute_cspm_diff(manifest)
    assert len(changes) == 2
    assert changes[0].resource_type == "cspm_cnapp_config"
    assert changes[0].uid_ref == "cnapp.wiz.prod"
    assert changes[1].resource_type == "cspm_cnapp_queue_item"
    assert changes[1].after["queue_id"] == 42


def test_cspm_discover_and_apply_wire_to_pam_cnapp_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class FakeConfigSet:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("config_set", kwargs))

    class FakeConfigRead:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("config_read", kwargs))
            print(
                json.dumps(
                    {
                        "networkUid": kwargs.get("network_uid"),
                        "provider": "CNAPP_PROVIDER_WIZ",
                        "clientId": "wiz-client",
                        "cnappConfigRecordUid": "EncRecUid1234567890abc",
                    }
                )
            )

    class FakeConfigDelete:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("config_delete", kwargs))

    class FakeQueueList:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("queue_list", kwargs))
            print(json.dumps({"items": [{"cnappQueueId": 42}], "hasMore": False}))

    class FakeQueueAssociate:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("queue_associate", kwargs))

    class FakeQueueRemediate:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("queue_remediate", kwargs))

    fake_mod = types.ModuleType("keepercommander.commands.pam.cnapp_commands")
    fake_mod.PAMCnappConfigSetCommand = FakeConfigSet  # type: ignore[attr-defined]
    fake_mod.PAMCnappConfigReadCommand = FakeConfigRead  # type: ignore[attr-defined]
    fake_mod.PAMCnappConfigDeleteCommand = FakeConfigDelete  # type: ignore[attr-defined]
    fake_mod.PAMCnappQueueListCommand = FakeQueueList  # type: ignore[attr-defined]
    fake_mod.PAMCnappQueueAssociateCommand = FakeQueueAssociate  # type: ignore[attr-defined]
    fake_mod.PAMCnappQueueRemediateCommand = FakeQueueRemediate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.cnapp_commands", fake_mod)
    monkeypatch.setenv("KEEPER_CNAPP_CLIENT_SECRET", "top-secret-wiz")

    provider = _DummyProvider()
    discovered = discover_cspm(
        provider,
        {"cnapp": {"network_uid": "NetUid1234567890abcdef", "provider": "wiz"}},
    )
    assert discovered["cnapp"][0]["cnapp_config_record_uid"] == "EncRecUid1234567890abc"
    assert discovered["cnapp"][0]["provider"] == "wiz"
    assert discovered["cnapp_queue"][0]["cnappQueueId"] == 42
    assert discovered["cnapp_queue"][0]["queue_id"] == 42

    # Verify live-readback diff: matching config -> NOOP, drifted config -> UPDATE
    manifest_for_diff = CspmRemediationManifestV1.model_validate(
        {
            "schema": "cspm-remediation.v1",
            "name": "acme-wiz-cnapp",
            "cnapp": {
                "uid_ref": "cnapp.wiz.prod",
                "network_uid": "NetUid1234567890abcdef",
                "provider": "wiz",
                "client_id": "wiz-client",
                "api_endpoint_url": "https://api.us1.app.wiz.io/graphql",
                "cnapp_config_record_uid": "EncRecUid1234567890abc",
            },
        }
    )
    live_matching = dict(discovered)
    live_matching["cnapp"] = [
        dict(
            discovered["cnapp"][0],
            api_endpoint_url="https://api.us1.app.wiz.io/graphql",
            client_secret_env="KEEPER_CNAPP_CLIENT_SECRET",  # pragma: allowlist secret
            queue_items=[],
        )
    ]
    noop_changes = compute_cspm_diff(manifest_for_diff, live_matching)
    assert len(noop_changes) == 1
    assert noop_changes[0].kind == ChangeKind.NOOP

    live_drifted = dict(discovered)
    live_drifted["cnapp"] = [dict(live_matching["cnapp"][0], client_id="drifted-client")]
    update_changes = compute_cspm_diff(manifest_for_diff, live_drifted)
    assert len(update_changes) == 1
    assert update_changes[0].kind == ChangeKind.UPDATE

    plan = Plan(
        "acme-wiz-cnapp",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="cnapp.wiz.prod",
                resource_type="cspm_cnapp_config",
                title="cnapp:wiz",
                after={
                    "network_uid": "NetUid1234567890abcdef",
                    "provider": "wiz",
                    "client_id": "wiz-client",
                    "api_endpoint_url": "https://api.us1.app.wiz.io/graphql",
                    "cnapp_config_record_uid": "EncRecUid1234567890abc",
                    "queue_items": [
                        {
                            "queue_id": 42,
                            "record_uid_ref": "keeper-vault:records:PamRecUid1234567890abc",
                            "action": "rotate_credentials",
                        }
                    ],
                },
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="cnapp.wiz.old",
                resource_type="cspm_cnapp_config",
                title="cnapp:old",
                before={"network_uid": "OldNetUid1234567890abc"},
            ),
        ],
        ["cnapp.wiz.prod", "cnapp.wiz.old"],
    )
    outcomes = apply_cspm_plan(provider, plan, dry_run=False)
    assert len(outcomes) == 2
    assert outcomes[0].details["remediated_queue_ids"] == [42]
    verb_names = [name for name, _ in calls]
    assert "config_set" in verb_names
    assert "queue_associate" in verb_names
    assert "queue_remediate" in verb_names
    assert "config_delete" in verb_names


# ---------------------------------------------------------------------------
# Item 2: Keeper Secrets Scanner (ss / keeper-ss) -> migrate & bridge
# ---------------------------------------------------------------------------


def test_keeper_ss_sarif_ingest_and_migrate_plan_flag(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        # pragma: allowlist nextline secret - Public AWS documentation example in scanner fixture.
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
    )  # pragma: allowlist secret

    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "keeper-ss", "version": "1.0.0"}},
                "results": [
                    {
                        "ruleId": "aws_secret_access_key",
                        "level": "error",
                        "message": {"text": "Hardcoded credential detected: AWS_SECRET_ACCESS_KEY"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": ".env"},
                                    "region": {"startLine": 1, "startColumn": 1},
                                }
                            }
                        ],
                        "properties": {
                            "liveness_verified": True,
                            "ai_triage_verdict": "true_positive",
                            "confidence": 0.98,
                        },
                    },
                    {
                        "ruleId": "generic_secret",
                        "level": "warning",
                        "message": {"text": "Test fixture credential"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": ".env"},
                                    "region": {"startLine": 1, "startColumn": 1},
                                }
                            }
                        ],
                        "properties": {
                            "liveness_verified": False,
                            "ai_triage_verdict": "false_positive",
                            "confidence": 0.2,
                        },
                    },
                ],
            }
        ],
    }
    sarif_path = tmp_path / "findings.sarif"
    sarif_path.write_text(json.dumps(sarif_doc), encoding="utf-8")

    candidates, bridge_meta = load_keeper_ss_findings(
        sarif_path,
        source_root=tmp_path,
        require_liveness_verified=True,
    )
    assert len(candidates) == 1
    assert candidates[0].key_name == "AWS_SECRET_ACCESS_KEY"
    bridge_doc = build_secret_scanner_bridge_manifest(
        bridge_meta,
        name="acme-ss-bridge",
        findings_file=str(sarif_path),
        require_liveness_verified=True,
    )
    assert validate_manifest(bridge_doc) == "secret-scanner-bridge.v1"
    validated = SecretScannerBridgeManifestV1.model_validate(bridge_doc)
    assert str(validated.source) == "keeper_ss"
    assert validated.mappings[0].liveness_verified is True

    out_dir = tmp_path / "migration-out"
    runner = CliRunner()
    res = runner.invoke(
        migrate_group,
        [
            "plan",
            str(tmp_path),
            "--from-keeper-ss",
            str(sarif_path),
            "--require-liveness-verified",
            "--output",
            str(out_dir),
            "--app-name",
            "acme",
        ],
    )
    assert res.exit_code == 0, res.output
    assert (out_dir / "vault-import.yaml").is_file()
    assert (out_dir / "secret-scanner-bridge.yaml").is_file()

    # One-step pipeline: `ss scan --output sarif` -> `keeper-manifest migrate apply --from-keeper-ss`
    one_step_dir = tmp_path / "one-step-migration"
    apply_res = runner.invoke(
        migrate_group,
        [
            "apply",
            str(one_step_dir),
            "--from-keeper-ss",
            str(sarif_path),
            "--require-liveness-verified",
            "--project-root",
            str(tmp_path),
            "--app-name",
            "acme",
            "--no-dry-run",
        ],
    )
    assert apply_res.exit_code == 0, apply_res.output
    assert (one_step_dir / "vault-import.yaml").is_file()
    assert (one_step_dir / "secret-scanner-bridge.yaml").is_file()
    rewritten_env = env_file.read_text(encoding="utf-8")
    assert "keeper://vault.migrated.aws-secret-access-key/field/password" in rewritten_env

    # Verify apply_secret_scanner_plan ingests findings_file and attaches rotation targets
    ss_plan = Plan(
        "acme-ss-bridge",
        (
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="acme-ss-bridge",
                resource_type="secret_scanner_bridge",
                title="acme-ss-bridge",
                before={},
                after=bridge_doc,
            ),
        ),
        ("acme-ss-bridge",),
    )
    ss_outcomes = apply_secret_scanner_plan(_DummyProvider(object()), ss_plan, dry_run=True)
    assert len(ss_outcomes) == 1
    assert ss_outcomes[0].details is not None
    assert ss_outcomes[0].details["ingested_findings"] == 1
    assert "vault.migrated.aws-secret-access-key" in ss_outcomes[0].details["rotation_targets"]


# ---------------------------------------------------------------------------
# Item 3: Notification Center Approvals (KA-7597) & CyberArk Import (MM-18)
# ---------------------------------------------------------------------------


def test_notification_center_discover_approve_deny_and_workflow_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nc_calls: list[tuple[str, dict[str, Any]]] = []

    class FakeNotificationListCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            nc_calls.append(("list", kwargs))
            return json.dumps(
                [
                    {
                        "uid": "NotifUid1234567890abcd",
                        "type": "approval_request",
                        "status": "pending",
                        "summary": "JIT workflow request",
                    }
                ]
            )

    class FakeNotificationApproveCommand:
        def execute(self, params: Any, **kwargs: Any) -> None:
            nc_calls.append(("approve", kwargs))

    class FakeNotificationDenyCommand:
        def execute(self, params: Any, **kwargs: Any) -> None:
            nc_calls.append(("deny", kwargs))

    fake_notif_mod = types.ModuleType("keepercommander.commands.notification")
    fake_notif_mod.NotificationListCommand = FakeNotificationListCommand  # type: ignore[attr-defined]
    fake_notif_mod.NotificationApproveCommand = FakeNotificationApproveCommand  # type: ignore[attr-defined]
    fake_notif_mod.NotificationDenyCommand = FakeNotificationDenyCommand  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.notification", fake_notif_mod)

    params = object()
    pending = discover_notification_center_approvals(params, notification_type="approval_request")
    assert len(pending) == 1
    assert pending[0]["uid"] == "NotifUid1234567890abcd"

    app_res = approve_or_deny_notification(params, "NotifUid1234567890abcd", action="approve")
    assert app_res["decision"] == "approved"
    deny_res = approve_or_deny_notification(
        params, "NotifUid1234567890abcd", action="deny", reason="policy violation"
    )
    assert deny_res["decision"] == "denied"

    provider = _DummyProvider(params)
    wf_plan = Plan(
        "wf-gate-nc",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.prod.db",
                resource_type="workflow_gate",
                title="Prod DB Gate",
                after={
                    "notification_uid": "NotifUid1234567890abcd",
                    "approval_decision": "approve",
                },
            )
        ],
        ["gate.prod.db"],
    )
    outcomes = apply_workflow_gate_plan(provider, wf_plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].details["decision"] == "approved"


def test_cyberark_import_delegation_and_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    executed_kwargs: list[dict[str, Any]] = []

    class FakeCyberArkPAMImportCommand:
        def execute(self, params: Any, **kwargs: Any) -> dict[str, Any]:
            executed_kwargs.append(kwargs)
            return {"imported_resources": 5}

    fake_ca_mod = types.ModuleType("keepercommander.commands.pam_import.cyberark_import")
    fake_ca_mod.CyberArkPAMImportCommand = FakeCyberArkPAMImportCommand  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.pam_import.cyberark_import", fake_ca_mod
    )
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(2, 1, 6, "", ("10.20.30.40", 443))],
    )

    kwargs = build_cyberark_import_kwargs(
        server="pvwa.acme.internal",
        username="admin",
        # pragma: allowlist nextline secret - Synthetic credential for mocked CyberArk command.
        password="synthetic-credential",
        gateway="PamGwUid1234567890abcd",
        folder_mode="per_safe",
        dry_run=True,
    )
    res = delegate_cyberark_pam_import(object(), **kwargs)
    assert res["server"] == "pvwa.acme.internal"
    assert executed_kwargs[0]["folder_mode"] == "safe"
    assert "username" not in executed_kwargs[0]
    assert "password" not in executed_kwargs[0]

    out_manifest = tmp_path / "cyberark-pam.yaml"
    runner = CliRunner()
    cli_res = runner.invoke(
        migrate_group,
        [
            "from-cyberark",
            "--server",
            "pvwa.acme.internal",
            "--config",
            "PamCfgUid1234567890abc",
            "--dry-run",
            "--output",
            str(out_manifest),
            "--json",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert out_manifest.is_file()


# ---------------------------------------------------------------------------
# Item 4: Align NHI & AI Governance Schemas (KPAM-1776, KPAM-1668, AI-388)
# ---------------------------------------------------------------------------


def test_nhi_inventory_mrd_fields_and_nhi_report_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nhi_doc = {
        "schema": "nhi-agent.v1",
        "resources": [
            {
                "uid_ref": "nhi.pam.db.user",
                "name": "prod-postgres-rotator",
                "type": "pam_user",
                "nhi_type": "pam_user",
                "source_provider": "keeper_pam",
                "owner_email": "secops@acme.com",
                "secret_age_days": 14,
                "rotation_status": "compliant",
                "risk_level": "high",
                "inventory_source": "nhi_report",
                "credential_ref": "NhPamUserUid1234567890",
            }
        ],
    }
    parsed = load_nhi_manifest(nhi_doc)
    assert parsed.resources[0].type == "pam_user"
    assert parsed.resources[0].rotation_status == "compliant"

    class FakeNhiReportCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return json.dumps(
                {
                    "all": [{"identifier": "NhPamUserUid1234567890", "type": "PAM User"}],
                    "pam_users": [{"identifier": "NhPamUserUid1234567890", "type": "PAM User"}],
                    "pam_resources": [],
                    "gateways": [],
                }
            )

    fake_nhi_mod = types.ModuleType("keepercommander.commands.nhi_report")
    fake_nhi_mod.NhiReportCommand = FakeNhiReportCommand  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.nhi_report", fake_nhi_mod)

    provider = _DummyProvider()
    discovered = discover_nhi(provider, nhi_doc)
    assert discovered is not None
    assert discovered["resources"][0]["record_uid"] == "NhPamUserUid1234567890"
    assert discovered["resources"][0]["nhi_type"] == "pam_user"
    assert discovered["resources"][0]["inventory_source"] == "nhi_report"


def test_mcp_allowlist_and_agentic_skill_policy_ai388_and_kepm_fields() -> None:
    mcp_doc = {
        "schema": "mcp-server-allowlist.v1",
        "name": "acme-desktop-mcp",
        "servers": [
            {
                "uid_ref": "mcp.keeper.vault",
                "name": "Keeper Vault MCP",
                "server_uri": "stdio://keeper-mcp",
                "transport": "stdio",
                "permission_tier": "modifies",
                "tool_tiers": {
                    "list_records": "read_only",
                    "rotate_credential": "high_risk",
                },
                "requires_per_call_approval": True,
                "kepm_enforcement_mode": "prompt",
                "approval_channel": "notification_center",
            }
        ],
    }
    mcp_manifest = load_mcp_allowlist_manifest(mcp_doc)
    assert mcp_manifest.servers[0].permission_tier == "modifies"
    assert mcp_manifest.servers[0].tool_tiers["rotate_credential"] == "high_risk"
    assert mcp_manifest.servers[0].kepm_enforcement_mode == "prompt"

    skill_doc = {
        "schema": "agentic-skill-policy.v1",
        "name": "acme-agent-skills",
        "skills": [
            {
                "uid_ref": "skill.keeper.pam",
                "name": "Keeper PAM Skill",
                "skill_id": "keeper-pam",
                "platform": "claude",
                "permission_tier": "high_risk",
                "tool_tiers": {"pam_rotate": "high_risk"},
                "kepm_enforcement_mode": "enforce",
                "approval_channel": "notification_center",
            }
        ],
        "role_policies": [
            {
                "uid_ref": "role.sre",
                "role_name": "sre-agent",
                "allowed_skill_refs": ["skill.keeper.pam"],
                "max_permission_tier": "high_risk",
                "kepm_policy_ref": "epm.policy.sre",
            }
        ],
    }
    skill_manifest = load_agentic_skill_policy_manifest(skill_doc)
    assert skill_manifest.skills[0].permission_tier == "high_risk"
    assert skill_manifest.role_policies[0].max_permission_tier == "high_risk"


@pytest.mark.parametrize("sarif", [False, True])
def test_scanner_optional_root_rejects_escaping_source(tmp_path: Path, sarif: bool) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.env"
    outside.write_text("DB_PASSWORD=synthetic-canary\n")
    if sarif:
        payload = {
            "runs": [
                {
                    "results": [
                        {
                            "properties": {"liveness_verified": True},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": str(outside)},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ]
                }
            ]
        }
    else:
        payload = {"findings": [{"file": str(outside), "key": "DB_PASSWORD"}]}
    findings = workspace / "findings.json"
    findings.write_text(json.dumps(payload))
    # Ordinary CLI migration still permits its explicitly selected absolute source.
    with pytest.raises(ValueError, match="outside"):
        load_keeper_ss_findings(findings)
    assert len(load_keeper_ss_findings(findings, source_root=tmp_path)[0]) == 1
    with pytest.raises(ValueError, match="outside"):
        load_keeper_ss_findings(findings, allowed_root=workspace, max_bytes=4096)


def test_scanner_metadata_plan_can_omit_unused_source_transformers(
    tmp_path: Path, monkeypatch
) -> None:
    from keeper_manifest.migrate import plan

    source = tmp_path / "source.env"
    source.write_text("DB_PASSWORD=synthetic-canary\n")
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({"findings": [{"file": str(source), "key": "DB_PASSWORD"}]}))
    candidates, _ = load_keeper_ss_findings(findings)
    calls = []
    original = plan._build_file_plan

    def record_file_plan(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(plan, "_build_file_plan", record_file_plan)
    metadata = plan.build_plan(candidates, tmp_path, include_file_plans=False)
    assert metadata.total_credentials == 1
    assert metadata.file_plans == []
    assert calls == []
    assert len(plan.build_plan(candidates, tmp_path).file_plans) == 1
