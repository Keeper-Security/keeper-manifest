from __future__ import annotations

import json

from click.testing import CliRunner

import keeper_manifest.cli.cmd_orphan_detect as cmd_orphan_detect
from keeper_manifest.cli.main import main


def test_orphan_detect_finds_unlisted_vault_record(tmp_path, monkeypatch) -> None:
    (tmp_path / "manifest.yaml").write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: listed
    keeper_uid: UID_LISTED
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cmd_orphan_detect,
        "discover_live_resources",
        lambda _resource_type: [
            {
                "uid": "UID_LISTED",
                "name": "Listed",
                "resource_type": "vault",
                "active_sessions": False,
            },
            {
                "uid": "UID_ORPHAN",
                "name": "Orphan",
                "resource_type": "vault",
                "active_sessions": False,
            },
        ],
    )

    result = CliRunner().invoke(
        main,
        ["orphan-detect", "--manifest-dir", str(tmp_path), "--resource-type", "vault"],
    )

    assert result.exit_code == 0, result.output
    assert "UID_ORPHAN" in result.output
    assert "safe_to_delete=YES" in result.output
    assert "UID_LISTED" not in result.output


def test_orphan_detect_no_orphans_when_all_referenced(tmp_path, monkeypatch) -> None:
    (tmp_path / "manifest.yaml").write_text(
        """
schema: pam-environment.v1
resources:
  - uid_ref: pam.database
    keeper_uid: UID_PAM
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cmd_orphan_detect,
        "discover_live_resources",
        lambda _resource_type: [
            {
                "uid": "UID_PAM",
                "name": "PAM DB",
                "resource_type": "pam",
                "active_sessions": True,
            }
        ],
    )

    result = CliRunner().invoke(
        main,
        ["orphan-detect", "--manifest-dir", str(tmp_path), "--resource-type", "pam"],
    )

    assert result.exit_code == 0, result.output
    assert "No orphans found" in result.output


def test_orphan_detect_json_output_structure(tmp_path, monkeypatch) -> None:
    (tmp_path / "manifest.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n")
    monkeypatch.setattr(
        cmd_orphan_detect,
        "discover_live_resources",
        lambda _resource_type: [
            {
                "uid": "UID_JSON",
                "name": "JSON Orphan",
                "resource_type": "vault",
                "active_sessions": True,
            }
        ],
    )

    result = CliRunner().invoke(
        main,
        ["orphan-detect", "--manifest-dir", str(tmp_path), "--format", "json"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["count"] == 1
    assert payload["orphans"]["vault"][0]["uid"] == "UID_JSON"
    assert payload["orphans"]["vault"][0]["safe_to_delete"] == "NO"
