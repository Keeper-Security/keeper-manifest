"""Targeted coverage for small offline core diff modules."""

from __future__ import annotations

import pytest

from keeper_manifest.core.agent_kit_diff import compute_agent_kit_diff
from keeper_manifest.core.agent_memory_policy_diff import compute_agent_memory_policy_diff
from keeper_manifest.core.agentic_skill_policy_diff import compute_agentic_skill_policy_diff
from keeper_manifest.core.ai_act_diff import compute_ai_act_diff
from keeper_manifest.core.ai_agent_diff import compute_ai_agent_diff
from keeper_manifest.core.ai_policy_diff import compute_ai_policy_diff
from keeper_manifest.core.ai_token_diff import compute_ai_token_diff
from keeper_manifest.core.cloud_jit_diff import compute_cloud_jit_diff
from keeper_manifest.core.cspm_diff import compute_cspm_diff
from keeper_manifest.core.db_access_diff import compute_db_access_diff
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.itsm_gate_diff import compute_itsm_gate_diff
from keeper_manifest.core.keeper_drive_diff import compute_keeper_drive_diff
from keeper_manifest.core.mcp_allowlist_diff import compute_mcp_allowlist_diff
from keeper_manifest.core.mcp_diff import compute_mcp_diff
from keeper_manifest.core.models_agent_kit import AgentKitManifestV1
from keeper_manifest.core.models_agent_memory_policy import AgentMemoryPolicyManifest
from keeper_manifest.core.models_agentic_skill_policy import AgenticSkillPolicyManifest
from keeper_manifest.core.models_ai_act import AiActProfileManifestV1
from keeper_manifest.core.models_ai_agent import AiAgentManifest
from keeper_manifest.core.models_ai_policy import AiPolicyManifestV1
from keeper_manifest.core.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1
from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
from keeper_manifest.core.models_db_access import DbAccessPolicyManifestV1
from keeper_manifest.core.models_itsm_gate import ItsmApprovalGateManifestV1
from keeper_manifest.core.models_keeper_drive import KeeperDriveManifestV1
from keeper_manifest.core.models_mcp import McpSecretsBindingManifestV1
from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest
from keeper_manifest.core.models_nhi import NhiAgentManifest
from keeper_manifest.core.models_pipeline_env import PipelineEphemeralManifestV1
from keeper_manifest.core.models_pqc import PqcPolicyManifestV1
from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1
from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1
from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1
from keeper_manifest.core.models_trust_chain import TrustChainManifestV1
from keeper_manifest.core.nhi_diff import compute_nhi_diff
from keeper_manifest.core.pipeline_env_diff import compute_pipeline_env_diff
from keeper_manifest.core.pqc_diff import compute_pqc_diff
from keeper_manifest.core.secret_scanner_diff import compute_secret_scanner_diff
from keeper_manifest.core.slack_gate_diff import compute_slack_gate_diff
from keeper_manifest.core.spiffe_diff import compute_spiffe_diff
from keeper_manifest.core.trust_chain_diff import compute_trust_chain_diff


def test_small_offline_diff_modules_return_empty_for_zero_declared_resources() -> None:
    cases = [
        (
            compute_agent_memory_policy_diff,
            AgentMemoryPolicyManifest.model_validate(
                {"schema": "agent-memory-policy.v1", "name": "memory"}
            ),
        ),
        (
            compute_agentic_skill_policy_diff,
            AgenticSkillPolicyManifest.model_validate(
                {"schema": "agentic-skill-policy.v1", "name": "skills"}
            ),
        ),
        (
            compute_ai_act_diff,
            AiActProfileManifestV1.model_validate({"schema": "ai-act-profile.v1", "name": "act"}),
        ),
        (
            compute_db_access_diff,
            DbAccessPolicyManifestV1.model_validate(
                {"schema": "db-access-policy.v1", "name": "db"}
            ),
        ),
        (
            compute_keeper_drive_diff,
            KeeperDriveManifestV1.model_validate({"schema": "keeper-drive.v1"}),
        ),
        (
            compute_mcp_diff,
            McpSecretsBindingManifestV1.model_validate(
                {"schema": "mcp-secrets-binding.v1", "name": "mcp"}
            ),
        ),
        (
            compute_cloud_jit_diff,
            CloudJitManifestV1.model_validate({"schema": "cloud-jit.v1", "name": "cloud"}),
        ),
        (
            compute_pipeline_env_diff,
            PipelineEphemeralManifestV1.model_validate(
                {"schema": "pipeline-ephemeral-environment.v1", "name": "pipeline"}
            ),
        ),
        (
            compute_pqc_diff,
            PqcPolicyManifestV1.model_validate({"schema": "pqc-policy.v1", "name": "pqc"}),
        ),
        (
            compute_secret_scanner_diff,
            SecretScannerBridgeManifestV1.model_validate(
                {"schema": "secret-scanner-bridge.v1", "name": "scanner"}
            ),
        ),
        (
            compute_agent_kit_diff,
            AgentKitManifestV1.model_validate({"schema": "keeper-agent-kit.v1", "name": "sak"}),
        ),
        (
            compute_ai_agent_diff,
            AiAgentManifest.model_validate({"schema": "ai-agent.v1"}),
        ),
        (
            compute_nhi_diff,
            NhiAgentManifest.model_validate({"schema": "nhi-agent.v1"}),
        ),
        (
            compute_itsm_gate_diff,
            ItsmApprovalGateManifestV1.model_validate(
                {"schema": "itsm-approval-gate.v1", "name": "itsm"}
            ),
        ),
        (
            compute_mcp_allowlist_diff,
            McpAllowlistManifest.model_validate(
                {"schema": "mcp-server-allowlist.v1", "name": "mcp-allow"}
            ),
        ),
        (
            compute_slack_gate_diff,
            SlackApprovalGateManifestV1.model_validate(
                {"schema": "slack-approval-gate.v1", "name": "slack"}
            ),
        ),
        (
            compute_spiffe_diff,
            SpiffeBindingManifestV1.model_validate(
                {"schema": "spiffe-binding.v1", "name": "spiffe", "trust_domain": "acme.test"}
            ),
        ),
        (
            compute_trust_chain_diff,
            TrustChainManifestV1.model_validate(
                {"schema": "ai-agent-trust-chain.v1", "name": "trust"}
            ),
        ),
    ]

    for compute, manifest in cases:
        assert compute(manifest) == []


def test_small_offline_diff_modules_emit_create_rows_and_reject_live_snapshots() -> None:
    cases = [
        (
            compute_agent_memory_policy_diff,
            AgentMemoryPolicyManifest.model_validate(
                {
                    "schema": "agent-memory-policy.v1",
                    "name": "memory",
                    "policies": [{"uid_ref": "mem.session", "name": "Session memory"}],
                }
            ),
            "mem.session",
            "agent_memory_policy",
            "Session memory",
        ),
        (
            compute_agentic_skill_policy_diff,
            AgenticSkillPolicyManifest.model_validate(
                {
                    "schema": "agentic-skill-policy.v1",
                    "name": "skills",
                    "skills": [
                        {
                            "uid_ref": "skill.codex",
                            "name": "Codex",
                            "skill_id": "codex",
                            "platform": "codex",
                        }
                    ],
                    "role_policies": [
                        {
                            "uid_ref": "role.worker",
                            "role_name": "worker",
                            "allowed_skill_refs": ["skill.codex"],
                        }
                    ],
                }
            ),
            "skill.codex",
            "agentic_skill",
            "Codex",
        ),
        (
            compute_ai_act_diff,
            AiActProfileManifestV1.model_validate(
                {
                    "schema": "ai-act-profile.v1",
                    "name": "act",
                    "logging_requirements": [{"uid_ref": "ai.system", "retain_days": 90}],
                }
            ),
            "ai.system",
            "ai_act_logging_req",
            "ai.system",
        ),
        (
            compute_db_access_diff,
            DbAccessPolicyManifestV1.model_validate(
                {
                    "schema": "db-access-policy.v1",
                    "name": "db",
                    "rules": [{"uid_ref": "db.prod", "db_engine": "postgresql"}],
                }
            ),
            "db.prod",
            "db_access_rule",
            "db.prod",
        ),
        (
            compute_keeper_drive_diff,
            KeeperDriveManifestV1.model_validate(
                {
                    "schema": "keeper-drive.v1",
                    "folders": [{"uid_ref": "folder.eng", "name": "Engineering"}],
                }
            ),
            "folder.eng",
            "keeper_drive_folder",
            "Engineering",
        ),
        (
            compute_mcp_diff,
            McpSecretsBindingManifestV1.model_validate(
                {
                    "schema": "mcp-secrets-binding.v1",
                    "name": "mcp",
                    "servers": [{"name": "github", "mcp_server_id": "github"}],
                }
            ),
            "mcp-test.servers.0",
            "mcp_server_binding",
            "github",
        ),
        (
            compute_cloud_jit_diff,
            CloudJitManifestV1.model_validate(
                {
                    "schema": "cloud-jit.v1",
                    "name": "cloud",
                    "policies": [
                        {
                            "name": "AWS break-glass",
                            "provider": "aws",
                            "keeper_pam_uid_ref": "pam.aws",
                            "aws": {
                                "account_id": "123456789012",
                                "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins/ps",
                                "identity_store_id": "d-123",
                            },
                        }
                    ],
                }
            ),
            "mcp-test.policies.0",
            "cloud_jit_policy",
            "AWS break-glass",
        ),
        (
            compute_cspm_diff,
            CspmRemediationManifestV1.model_validate(
                {
                    "schema": "cspm-remediation.v1",
                    "name": "cspm",
                    "webhook": {
                        "source": "wiz",
                        "finding_rules": [
                            {
                                "finding_type": "EXPOSED_VM",
                                "action": "add_pam_gateway",
                            }
                        ],
                    },
                }
            ),
            "mcp-test.webhook",
            "cspm_webhook",
            "mcp-test.webhook",
        ),
        (
            compute_pipeline_env_diff,
            PipelineEphemeralManifestV1.model_validate(
                {
                    "schema": "pipeline-ephemeral-environment.v1",
                    "name": "pipeline",
                    "environments": [
                        {
                            "name": "PR database",
                            "resources": [{"uid_ref": "pam.db", "credential_scope": "write"}],
                        }
                    ],
                }
            ),
            "mcp-test.environments.0",
            "pipeline_ephemeral_env",
            "PR database",
        ),
        (
            compute_pqc_diff,
            PqcPolicyManifestV1.model_validate(
                {
                    "schema": "pqc-policy.v1",
                    "name": "pqc",
                    "requirements": [
                        {"uid_ref": "vault.db-password", "required_algorithm": "kyber-768"}
                    ],
                }
            ),
            "vault.db-password",
            "pqc_requirement",
            "mcp-test.req.0",
        ),
        (
            compute_secret_scanner_diff,
            SecretScannerBridgeManifestV1.model_validate(
                {
                    "schema": "secret-scanner-bridge.v1",
                    "name": "scanner",
                    "repos": ["acme/backend"],
                }
            ),
            "mcp-test.repos.0",
            "secret_scanner_repo",
            "acme/backend",
        ),
        (
            compute_agent_kit_diff,
            AgentKitManifestV1.model_validate(
                {
                    "schema": "keeper-agent-kit.v1",
                    "name": "sak",
                    "policies": [{"uid_ref": "sak.codex", "enabled_agents": ["codex"]}],
                }
            ),
            "sak.codex",
            "agent_kit_policy",
            "sak.codex",
        ),
        (
            compute_ai_agent_diff,
            AiAgentManifest.model_validate(
                {
                    "schema": "ai-agent.v1",
                    "resources": [
                        {
                            "uid_ref": "agent.build",
                            "name": "Build agent",
                            "purpose": "CI",
                        }
                    ],
                }
            ),
            "agent.build",
            "ai_agent",
            "Build agent",
        ),
        (
            compute_nhi_diff,
            NhiAgentManifest.model_validate(
                {
                    "schema": "nhi-agent.v1",
                    "resources": [
                        {
                            "uid_ref": "nhi.build",
                            "name": "Build service",
                            "type": "service_account",
                        }
                    ],
                }
            ),
            "nhi.build",
            "nhi_agent",
            "Build service",
        ),
        (
            compute_itsm_gate_diff,
            ItsmApprovalGateManifestV1.model_validate(
                {
                    "schema": "itsm-approval-gate.v1",
                    "name": "itsm",
                    "gates": [{"name": "CAB approval"}],
                }
            ),
            "mcp-test.gates.0",
            "itsm_gate",
            "CAB approval",
        ),
        (
            compute_mcp_allowlist_diff,
            McpAllowlistManifest.model_validate(
                {
                    "schema": "mcp-server-allowlist.v1",
                    "name": "mcp-allow",
                    "servers": [
                        {
                            "uid_ref": "mcp.github",
                            "name": "GitHub",
                            "server_uri": "https://mcp.github.example",
                            "transport": "http",
                        }
                    ],
                }
            ),
            "mcp.github",
            "mcp_server_allowlist",
            "GitHub",
        ),
        (
            compute_slack_gate_diff,
            SlackApprovalGateManifestV1.model_validate(
                {
                    "schema": "slack-approval-gate.v1",
                    "name": "slack",
                    "gates": [{"name": "Security approve", "channel": "C01234567"}],
                }
            ),
            "mcp-test.gates.0",
            "slack_gate",
            "Security approve",
        ),
        (
            compute_spiffe_diff,
            SpiffeBindingManifestV1.model_validate(
                {
                    "schema": "spiffe-binding.v1",
                    "name": "spiffe",
                    "trust_domain": "acme.test",
                    "rules": [
                        {
                            "spiffe_id": "spiffe://acme.test/ns/prod/sa/api",
                            "trust_domain": "acme.test",
                        }
                    ],
                }
            ),
            "mcp-test.rules.0",
            "spiffe_rule",
            "mcp-test.rules.0",
        ),
        (
            compute_trust_chain_diff,
            TrustChainManifestV1.model_validate(
                {
                    "schema": "ai-agent-trust-chain.v1",
                    "name": "trust",
                    "rules": [
                        {
                            "name": "orchestrator to worker",
                            "orchestrator_uid_ref": "nhi.orchestrator",
                        }
                    ],
                }
            ),
            "mcp-test.rules.0",
            "trust_chain_rule",
            "orchestrator to worker",
        ),
    ]

    for compute, manifest, uid_ref, resource_type, title in cases:
        changes = compute(manifest, manifest_name="mcp-test")
        assert changes[0].kind is ChangeKind.CREATE
        assert changes[0].uid_ref == uid_ref
        assert changes[0].resource_type == resource_type
        assert changes[0].title == title

        with pytest.raises(NotImplementedError):
            compute(manifest, live={"rows": [{"name": "live"}]})


def test_ai_policy_diff_create_noop_and_update_paths() -> None:
    manifest = AiPolicyManifestV1.model_validate(
        {
            "schema": "keeper-ai-policy.v1",
            "name": "ai-policy",
            "policies": [
                {
                    "name": "Session guard",
                    "recording_required": True,
                    "anomaly_rules": [{"name": "Off hours", "pattern": "unusual_hour"}],
                }
            ],
        }
    )

    creates = compute_ai_policy_diff(manifest, live=None, manifest_name="ai-policy-test")
    assert creates[0].kind is ChangeKind.CREATE
    assert creates[0].uid_ref == "ai-policy-test.0"

    live_same = {"policies": [manifest.policies[0].model_dump(mode="python", exclude_none=True)]}
    noops = compute_ai_policy_diff(manifest, live=live_same)
    assert noops[0].kind is ChangeKind.NOOP
    assert noops[0].reason == "no drift"

    updates = compute_ai_policy_diff(
        manifest,
        live={"policies": [{"name": "Session guard", "recording_required": False}]},
    )
    assert updates[0].kind is ChangeKind.UPDATE
    assert updates[0].before["recording_required"] is False
    assert updates[0].after["recording_required"] is True


def test_ai_token_diff_create_noop_and_update_paths() -> None:
    manifest = AiTokenManifestV1.model_validate(
        {
            "schema": "ai-token.v1",
            "name": "tokens",
            "tokens": [
                {
                    "name": "Build agent",
                    "agent_uid_ref": "agent.build",
                    "resources": [{"uid_ref": "pam.db", "scope": "read"}],
                }
            ],
        }
    )

    creates = compute_ai_token_diff(manifest, live=None, manifest_name="token-test")
    assert creates[0].kind is ChangeKind.CREATE
    assert creates[0].uid_ref == "token-test.0"

    live_same = {"tokens": [manifest.tokens[0].model_dump(mode="python", exclude_none=True)]}
    noops = compute_ai_token_diff(manifest, live=live_same)
    assert noops[0].kind is ChangeKind.NOOP
    assert noops[0].reason == "no drift"

    updates = compute_ai_token_diff(
        manifest,
        live={"tokens": [{"name": "Build agent", "agent_uid_ref": "agent.build"}]},
    )
    assert updates[0].kind is ChangeKind.UPDATE
    resource = updates[0].after["resources"][0]
    assert resource["uid_ref"] == "pam.db"
    assert resource["scope"] == "read"
    assert resource["allow_secret_fetch"] is True
    assert resource["allow_connection"] is False


def test_ai_act_diff_emits_logging_oversight_and_control_rows() -> None:
    manifest = AiActProfileManifestV1.model_validate(
        {
            "schema": "ai-act-profile.v1",
            "name": "act",
            "logging_requirements": [{"uid_ref": "ai.system", "retain_days": 90}],
            "oversight_gates": [
                {
                    "name": "Human review",
                    "ai_system_uid_ref": "ai.system",
                    "approval_gate_ref": "gate.review",
                }
            ],
            "controls": [
                {
                    "article": "art-14",
                    "obligation": "Human oversight",
                    "status": "compliant",
                }
            ],
        }
    )

    changes = compute_ai_act_diff(manifest, manifest_name="act-profile")

    assert [(change.uid_ref, change.resource_type, change.title) for change in changes] == [
        ("ai.system", "ai_act_logging_req", "ai.system"),
        ("act-profile.0", "ai_act_oversight_gate", "act-profile.0"),
        ("act-profile.0", "ai_act_control", "art-14"),
    ]
