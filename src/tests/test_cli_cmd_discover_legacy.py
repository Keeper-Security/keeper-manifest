"""Coverage for legacy ``keeper_manifest.cli.cmd_discover`` helpers."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import yaml
from click.testing import CliRunner

from keeper_manifest.cli import cmd_discover as legacy_discover


def test_legacy_discover_run_pam_list_filters_dict_rows(monkeypatch) -> None:
    calls: list[list[str]] = []
    child_cwds: list[str] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        child_cwds.append(str(kwargs["cwd"]))
        assert Path(str(kwargs["cwd"])).is_dir()
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout='[{"uid": "U1"}, 42, {"record_uid": "U2"}]',
            stderr="",
        )

    monkeypatch.setattr(legacy_discover.subprocess, "run", fake_run)
    monkeypatch.setattr(legacy_discover.shutil, "which", lambda _name: "/usr/bin/keeper")

    assert legacy_discover._run_pam_list("machine") == [
        {"uid": "U1"},
        {"record_uid": "U2"},
    ]
    assert calls == [["/usr/bin/keeper", "pam", "machine", "list", "--json"]]
    assert child_cwds[0] != str(Path.cwd())
    assert not Path(child_cwds[0]).exists()

    monkeypatch.setattr(
        legacy_discover.subprocess,
        "run",
        lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 3, stdout="[]", stderr=""),
    )

    assert legacy_discover._run_pam_list("database") == []


def test_legacy_discover_extracts_managed_uids_and_serializes_stub(tmp_path: Path) -> None:
    manifest_path = tmp_path / "managed.yaml"
    manifest_path.write_text(
        yaml.safe_dump(
            {
                "schema": "pam-environment.v1",
                "resources": [{"keeper_uid": "REC1"}],
                "machines": [{"keeper_uid": "MACH1"}],
                "gateways": [{}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    stub = legacy_discover._generate_stub(
        {"record_uid": "ABCDEF123456", "name": "Prod DB"},
        "database",
    )
    output_manifest = legacy_discover._discovery_output_manifest([stub])

    assert legacy_discover._extract_managed_uids(str(manifest_path)) == {"REC1", "MACH1"}
    assert legacy_discover._resource_type_list("machine, database") == ["machine", "database"]
    assert stub == {
        "uid_ref": "discovered.abcdef12",
        "title": "Prod DB",
        "keeper_uid": "ABCDEF123456",
        "# next_action": "review and adopt this resource with: keeper-manifest import <manifest>",
    }
    assert json.loads(legacy_discover._serialize_discovery_output(output_manifest, emit_json=True))[
        "resources"
    ] == [stub]
    assert "pam-environment.v1" in legacy_discover._serialize_discovery_output(
        output_manifest,
        emit_json=False,
    )


def test_legacy_discover_command_writes_only_unmanaged_json(
    tmp_path: Path,
    monkeypatch,
) -> None:
    managed_manifest = tmp_path / "managed.yaml"
    managed_manifest.write_text(
        yaml.safe_dump(
            {
                "schema": "pam-environment.v1",
                "resources": [{"keeper_uid": "MANAGED"}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    output_path = tmp_path / "stubs.json"

    def fake_pam_list(resource_type: str) -> list[dict[str, str]]:
        if resource_type == "machine":
            return [
                {"uid": "MANAGED", "title": "Already managed"},
                {"uid": "UNMANAGED123456", "title": "Needs adoption"},
            ]
        return []

    monkeypatch.setattr(legacy_discover, "_run_pam_list", fake_pam_list)

    result = CliRunner().invoke(
        legacy_discover.cmd_discover,
        [
            str(managed_manifest),
            "--resource-types",
            "machine,database",
            "--json",
            "--output",
            str(output_path),
        ],
        catch_exceptions=False,
    )

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert result.exit_code == 2
    assert "machine: 2 found in Commander" in result.output
    assert "database: 0 found in Commander" in result.output
    assert payload["resources"] == [
        {
            "uid_ref": "discovered.unmanage",
            "title": "Needs adoption",
            "keeper_uid": "UNMANAGED123456",
            "# next_action": "review and adopt this resource with: keeper-manifest import <manifest>",
            "resource_type": "machine",
        }
    ]
