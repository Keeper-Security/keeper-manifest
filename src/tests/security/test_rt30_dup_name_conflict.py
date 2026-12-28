"""Regression and normal-use tests for RT-30 (duplicate live name/title -> CONFLICT)."""

from __future__ import annotations

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.ai.ai_token_diff import compute_ai_token_diff
from keeper_manifest.core.domains.ai.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.domains.pam.models_saas_rotation import SaaSRotationManifestV1
from keeper_manifest.core.domains.pam.models_tunnel import TunnelManifestV1
from keeper_manifest.core.domains.pam.saas_rotation_diff import compute_saas_rotation_diff
from keeper_manifest.core.domains.pam.tunnel_diff import compute_tunnel_diff


def test_rt30_tunnel_diff_emits_conflict_on_duplicate_title_and_uid() -> None:
    manifest = TunnelManifestV1.model_validate(
        {
            "schema": "keeper-tunnel.v1",
            "tunnels": [
                {"uid_ref": "tun.edge", "name": "edge", "protocol": "ssh", "enabled": True}
            ],
        }
    )
    dup_title = compute_tunnel_diff(
        manifest,
        {
            "U1": {"keeper_uid": "U1", "name": "edge", "protocol": "ssh", "enabled": True},
            "U2": {"keeper_uid": "U2", "name": "edge", "protocol": "rdp", "enabled": True},
        },
    )
    assert len(dup_title) == 1
    assert dup_title[0].kind is ChangeKind.CONFLICT
    assert "title" in (dup_title[0].reason or "").lower()

    dup_uid = compute_tunnel_diff(
        manifest,
        {
            "A": {"keeper_uid": "tun.edge", "name": "edge", "protocol": "ssh", "enabled": True},
            "B": {"keeper_uid": "tun.edge", "name": "edge-2", "protocol": "ssh", "enabled": True},
        },
    )
    assert dup_uid[0].kind is ChangeKind.CONFLICT
    assert "uid" in (dup_uid[0].reason or "").lower()

    unique = compute_tunnel_diff(
        manifest,
        {
            "U1": {"keeper_uid": "U1", "name": "edge", "protocol": "ssh", "enabled": True},
            "U2": {"keeper_uid": "U2", "name": "other", "protocol": "tcp", "enabled": True},
        },
    )
    assert unique[0].kind is ChangeKind.NOOP
    assert unique[0].keeper_uid == "U1"


def test_rt30_saas_rotation_diff_emits_conflict_on_duplicate_name_provider_and_uid() -> None:
    manifest = SaaSRotationManifestV1.model_validate(
        {
            "schema": "keeper-saas-rotation.v1",
            "rotations": [
                {
                    "uid_ref": "rot.okta",
                    "name": "okta-rot",
                    "provider": "okta",
                    "gateway_uid_ref": "gw.main",
                }
            ],
        }
    )
    dup_np = compute_saas_rotation_diff(
        manifest,
        {
            "S1": {"keeper_uid": "S1", "name": "okta-rot", "provider": "okta"},
            "S2": {"keeper_uid": "S2", "name": "okta-rot", "provider": "okta"},
        },
    )
    assert dup_np[0].kind is ChangeKind.CONFLICT
    assert "name/provider" in (dup_np[0].reason or "").lower()

    dup_uid = compute_saas_rotation_diff(
        manifest,
        {
            "A": {"keeper_uid": "rot.okta", "name": "okta-rot", "provider": "okta"},
            "B": {"keeper_uid": "rot.okta", "name": "okta-rot-2", "provider": "okta"},
        },
    )
    assert dup_uid[0].kind is ChangeKind.CONFLICT
    assert "uid" in (dup_uid[0].reason or "").lower()

    unique = compute_saas_rotation_diff(
        manifest,
        {"S1": {"keeper_uid": "S1", "name": "okta-rot", "provider": "okta"}},
    )
    assert unique[0].kind is ChangeKind.NOOP
    assert unique[0].keeper_uid == "S1"


def test_rt30_ai_token_diff_emits_conflict_on_duplicate_name() -> None:
    manifest = AiTokenManifestV1.model_validate(
        {
            "schema": "ai-token.v1",
            "name": "ai-test",
            "tokens": [
                {
                    "name": "Build agent",
                    "agent_uid_ref": "agent.build",
                    "resources": [
                        {
                            "uid_ref": "pam.db",
                            "scope": "read",
                            "allow_secret_fetch": True,
                            "allow_connection": False,
                        }
                    ],
                }
            ],
        }
    )
    dup = compute_ai_token_diff(
        manifest,
        {
            "tokens": [
                {"name": "Build agent", "agent_uid_ref": "agent.build"},
                {"name": "Build agent", "agent_uid_ref": "agent.other"},
            ]
        },
    )
    assert len(dup) == 1
    assert dup[0].kind is ChangeKind.CONFLICT
    assert "ambiguous" in (dup[0].reason or "").lower()

    unique = compute_ai_token_diff(
        manifest,
        {
            "tokens": [
                {"name": "Build agent", "agent_uid_ref": "agent.build"},
                {"name": "Other agent", "agent_uid_ref": "agent.other"},
            ]
        },
    )
    assert unique[0].kind is ChangeKind.UPDATE
