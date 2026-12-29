"""Regression tests for manifest_repos enforcement in secret_scanner_bridge."""

from __future__ import annotations

import hashlib
import hmac
import json
from unittest.mock import patch

import pytest

from keeper_manifest.integrations import secret_scanner_bridge


def _signed(repo: str, secret: str, *, number: int = 1) -> tuple[bytes, str]:
    payload = json.dumps(
        {
            "alert": {
                "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                "state": "open",
                "html_url": f"https://example.test/alert/{number}",
                "number": number,
            },
            "repository": {"full_name": repo},
        }
    ).encode()
    sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return payload, sig


def test_handle_alert_enforces_manifest_repos_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "synthetic-webhook-secret"  # pragma: allowlist secret
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", secret)
    monkeypatch.delenv("SECRET_SCANNER_ALLOWED_REPOS", raising=False)
    mappings = [
        {
            "secret_type": "aws_access_key_id",  # pragma: allowlist secret
            "keeper_uid_ref": "res.prod-aws",
            "auto_rotate": True,
        }
    ]

    foreign_payload, foreign_sig = _signed("foreign/repo", secret)
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="manifest repos"),
    ):
        secret_scanner_bridge.handle_alert(
            foreign_payload,
            foreign_sig,
            mappings,
            dry_run=False,
            manifest_repos=["acme/backend"],
        )
    mock_rot.assert_not_called()

    allowed_payload, allowed_sig = _signed("acme/backend", secret)
    with patch.object(
        secret_scanner_bridge,
        "trigger_rotation",
        return_value={"triggered": False, "supported": False, "reason": "unsupported"},
    ) as mock_rot:
        result = secret_scanner_bridge.handle_alert(
            allowed_payload,
            allowed_sig,
            mappings,
            dry_run=False,
            manifest_repos=["acme/backend"],
        )
    assert result["action"] == "rotation_unsupported"
    mock_rot.assert_called_once()


def test_handle_alert_and_find_mapping_fail_closed_when_unpinned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "synthetic-webhook-secret"  # pragma: allowlist secret
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", secret)
    monkeypatch.delenv("SECRET_SCANNER_ALLOWED_REPOS", raising=False)
    unpinned_mappings = [
        {
            "secret_type": "aws_access_key_id",  # pragma: allowlist secret
            "keeper_uid_ref": "res.prod-aws",
            "auto_rotate": True,
        }
    ]

    # Unpinned mapping with no manifest_repos and no env allowlist must fail closed.
    payload, sig = _signed("foreign/repo", secret)
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="no explicit repository"),
    ):
        secret_scanner_bridge.handle_alert(payload, sig, unpinned_mappings, dry_run=False)
    mock_rot.assert_not_called()

    # Empty repository.full_name must fail closed even when mapping is pinned.
    empty_payload, empty_sig = _signed("", secret)
    pinned_mappings = [{**unpinned_mappings[0], "repositories": ["acme/backend"]}]
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="missing repository"),
    ):
        secret_scanner_bridge.handle_alert(empty_payload, empty_sig, pinned_mappings, dry_run=False)
    mock_rot.assert_not_called()

    # Intersection: repo allowed by env + mapping but not manifest_repos is rejected.
    monkeypatch.setenv("SECRET_SCANNER_ALLOWED_REPOS", "acme/backend,acme/other")
    other_payload, other_sig = _signed("acme/other", secret)
    both_mappings = [{**unpinned_mappings[0], "repositories": ["acme/backend", "acme/other"]}]
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="manifest repos"),
    ):
        secret_scanner_bridge.handle_alert(
            other_payload,
            other_sig,
            both_mappings,
            dry_run=False,
            manifest_repos=["acme/backend"],
        )
    mock_rot.assert_not_called()

    # Direct find_mapping with require_repo_binding=True rejects unpinned mapping.
    with pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="no explicit repository"):
        secret_scanner_bridge.find_mapping(
            "aws_access_key_id",
            unpinned_mappings,
            repo="acme/backend",
            require_repo_binding=True,
        )


def test_model_validator_requires_mapping_repos_subset_of_root() -> None:
    from pydantic import ValidationError

    from keeper_manifest.core.domains.pam.models_secret_scanner import (
        SecretScannerBridgeManifestV1,
    )

    with pytest.raises(ValidationError, match="subset of root repos"):
        SecretScannerBridgeManifestV1.model_validate(
            {
                "schema": "secret-scanner-bridge.v1",
                "name": "scanner-test",
                "repos": ["acme/allowed"],
                "mappings": [
                    {
                        "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                        "keeper_uid_ref": "res.prod-aws",
                        "repositories": ["foreign/repo"],
                    }
                ],
            }
        )

    with pytest.raises(ValidationError, match="subset of root repos"):
        SecretScannerBridgeManifestV1.model_validate(
            {
                "schema": "secret-scanner-bridge.v1",
                "name": "scanner-test",
                "repos": ["acme/allowed"],
                "mappings": [
                    {
                        "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                        "keeper_uid_ref": "res.prod-aws",
                        "repositories": ["acme/allowed", "foreign/repo"],
                    }
                ],
            }
        )

    valid_subset = SecretScannerBridgeManifestV1.model_validate(
        {
            "schema": "secret-scanner-bridge.v1",
            "name": "scanner-test",
            "repos": ["acme/allowed"],
            "mappings": [
                {
                    "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                    "keeper_uid_ref": "res.prod-aws",
                    "repositories": ["Acme/Allowed"],
                },
                {
                    "secret_type": "github_token",  # pragma: allowlist secret
                    "keeper_uid_ref": "res.prod-gh",
                },
            ],
        }
    )
    assert valid_subset.repos == ["acme/allowed"]

    valid_empty_root = SecretScannerBridgeManifestV1.model_validate(
        {
            "schema": "secret-scanner-bridge.v1",
            "name": "scanner-test",
            "repos": [],
            "mappings": [
                {
                    "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                    "keeper_uid_ref": "res.prod-aws",
                    "repositories": ["acme/backend"],
                }
            ],
        }
    )
    assert valid_empty_root.repos == []


def test_non_dry_run_handle_alert_requires_root_allowlist_and_blocks_foreign_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "synthetic-webhook-secret"  # pragma: allowlist secret
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", secret)
    monkeypatch.delenv("SECRET_SCANNER_ALLOWED_REPOS", raising=False)
    foreign_mappings = [
        {
            "secret_type": "aws_access_key_id",  # pragma: allowlist secret
            "keeper_uid_ref": "res.prod-aws",
            "auto_rotate": True,
            "repositories": ["foreign/repo"],
        }
    ]

    # Legacy 3-arg non-dry-run call omitting manifest_repos refuses even if mapping lists repo.
    p1, s1 = _signed("foreign/repo", secret, number=101)
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="no explicit repository"),
    ):
        secret_scanner_bridge.handle_alert(p1, s1, foreign_mappings, dry_run=False)
    mock_rot.assert_not_called()

    # Explicit empty manifest_repos=[] also fails closed for non-dry-run alerts.
    p2, s2 = _signed("foreign/repo", secret, number=102)
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="no explicit repository"),
    ):
        secret_scanner_bridge.handle_alert(
            p2, s2, foreign_mappings, dry_run=False, manifest_repos=[]
        )
    mock_rot.assert_not_called()

    # Non-dry-run call with manifest_repos=["acme/allowed"] refuses foreign/repo
    # even when the raw mapping explicitly lists foreign/repo.
    p3, s3 = _signed("foreign/repo", secret, number=103)
    with (
        patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot,
        pytest.raises(secret_scanner_bridge.ScannerBridgeError, match="manifest repos"),
    ):
        secret_scanner_bridge.handle_alert(
            p3, s3, foreign_mappings, dry_run=False, manifest_repos=["acme/allowed"]
        )
    mock_rot.assert_not_called()
