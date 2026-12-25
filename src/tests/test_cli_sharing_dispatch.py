"""CLI dispatch tests for keeper-vault-sharing.v1."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_CHANGES, EXIT_SCHEMA
from keeper_manifest.core import load_declarative_manifest, load_manifest
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.sharing_models import (
    SHARING_FAMILY,
    SharingManifestV1,
    load_sharing_manifest,
)
from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
from keeper_manifest.providers import MockProvider
from tests.sharing_native_fixtures import install_mock_sharing_native_proof

cli_main_module = importlib.import_module("keeper_manifest.cli.main")

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = REPO_ROOT / "examples" / "sharing.example.yaml"
SHARING_SCHEMA = (
    REPO_ROOT
    / "src"
    / "keeper_manifest"
    / "core"
    / "schemas"
    / "keeper-vault-sharing"
    / "keeper-vault-sharing.v1.schema.json"
)


def _run(args: list[str]):
    return CliRunner().invoke(main, args, catch_exceptions=False)


def _copy_example(tmp_path: Path) -> Path:
    path = tmp_path / "sharing.yaml"
    path.write_text(EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    return path


def _prove_created_mock_sharing_folders(provider: MockProvider) -> None:
    """The new mock vault started empty; only successful creates get proof."""
    install_mock_sharing_native_proof(
        provider,
        (
            row.keeper_uid
            for row in provider.discover()
            if row.resource_type in {"sharing_folder", "sharing_shared_folder"}
        ),
    )


def test_mock_discovery_proof_only_for_created_folder_not_seeded_marker() -> None:
    provider = MockProvider("sharing")
    manifest = load_sharing_manifest(
        {"schema": SHARING_FAMILY, "folders": [{"uid_ref": "owned", "path": "/Owned"}]}
    )
    plan = build_vault_sharing_plan(manifest, provider.discover(), manifest_name="sharing")
    created = provider.apply_plan(plan)[0].keeper_uid
    provider.seed(
        [
            LiveRecord(
                keeper_uid="seeded",
                title="/Foreign",
                resource_type="sharing_folder",
                payload={"uid_ref": "foreign", "path": "/Foreign"},
                marker=encode_marker(
                    uid_ref="foreign", manifest="sharing", resource_type="sharing_folder"
                ),
            )
        ]
    )

    install_mock_sharing_native_proof(provider, [created])
    rows = {row.keeper_uid: row for row in provider.discover()}
    assert rows[created].payload["_native_owner_verified"] is True
    assert rows["seeded"].payload["_native_owner_verified"] is False
    assert "_native_owner_verified" not in provider._records[created].payload
    assert "_native_owner_verified" not in provider._records["seeded"].payload


def test_validate_sharing_example_mentions_family() -> None:
    result = _run(["validate", str(EXAMPLE)])

    assert result.exit_code == 0, result.output
    assert SHARING_FAMILY in result.output


def test_validate_sharing_rejects_unknown_field(tmp_path: Path) -> None:
    path = tmp_path / "bad-sharing.yaml"
    path.write_text(f"schema: {SHARING_FAMILY}\nunexpected: true\n", encoding="utf-8")

    result = _run(["validate", str(path)])

    assert result.exit_code == EXIT_SCHEMA, result.output
    assert "validation failed" in result.output


def test_plan_sharing_example_mock_creates_all_blocks() -> None:
    result = _run(["plan", str(EXAMPLE), "--provider", "mock", "--json"])

    assert result.exit_code == EXIT_CHANGES, result.output
    plan = json.loads(result.output)
    assert plan["summary"]["create"] == 4
    assert {change["resource_type"] for change in plan["changes"]} == {
        "sharing_folder",
        "sharing_shared_folder",
        "sharing_record_share",
        "sharing_share_folder",
    }


def test_apply_sharing_example_mock_yes_succeeds(tmp_path: Path) -> None:
    path = _copy_example(tmp_path)
    result = _run(["apply", str(path), "--provider", "mock", "--yes"])

    assert result.exit_code == 0, result.output
    assert "create" in result.output.lower()


def test_apply_then_plan_sharing_mock_is_clean(
    tmp_path: Path,
    monkeypatch,
) -> None:
    path = _copy_example(tmp_path)
    provider = MockProvider(path.stem)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    apply_result = _run(["apply", str(path), "--provider", "mock", "--yes"])
    assert apply_result.exit_code == 0, apply_result.output

    _prove_created_mock_sharing_folders(provider)
    plan_result = _run(["plan", str(path), "--provider", "mock", "--json"])
    assert plan_result.exit_code == 0, plan_result.output
    plan = json.loads(plan_result.output)
    assert plan["summary"] == {
        "create": 0,
        "update": 0,
        "delete": 0,
        "conflict": 0,
        "noop": 0,
        "skip": 0,
    }
    assert plan["changes"] == []


def test_clean_sharing_plan_allow_delete_stays_clean(
    tmp_path: Path,
    monkeypatch,
) -> None:
    path = _copy_example(tmp_path)
    provider = MockProvider(path.stem)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    apply_result = _run(["apply", str(path), "--provider", "mock", "--yes"])
    assert apply_result.exit_code == 0, apply_result.output

    _prove_created_mock_sharing_folders(provider)
    plan_result = _run(["plan", str(path), "--provider", "mock", "--allow-delete", "--json"])
    assert plan_result.exit_code == 0, plan_result.output
    plan = json.loads(plan_result.output)
    assert plan["summary"]["create"] == 0
    assert plan["summary"]["delete"] == 0
    assert plan["changes"] == []


def test_empty_sharing_manifest_after_apply_skips_or_deletes(
    tmp_path: Path,
    monkeypatch,
) -> None:
    path = _copy_example(tmp_path)
    provider = MockProvider(path.stem)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    apply_result = _run(["apply", str(path), "--provider", "mock", "--yes"])
    assert apply_result.exit_code == 0, apply_result.output
    _prove_created_mock_sharing_folders(provider)
    path.write_text(f"schema: {SHARING_FAMILY}\n", encoding="utf-8")

    skip_result = _run(["plan", str(path), "--provider", "mock", "--json"])
    assert skip_result.exit_code == 0, skip_result.output
    skip_plan = json.loads(skip_result.output)
    assert [change["kind"] for change in skip_plan["changes"]] == ["skip"] * 4

    delete_result = _run(["plan", str(path), "--provider", "mock", "--allow-delete", "--json"])
    assert delete_result.exit_code == EXIT_CHANGES, delete_result.output
    delete_plan = json.loads(delete_result.output)
    assert delete_plan["summary"]["delete"] == 4
    assert [change["kind"] for change in delete_plan["changes"]] == ["delete"] * 4


def test_load_declarative_manifest_returns_sharing_model(tmp_path: Path) -> None:
    path = _copy_example(tmp_path)

    manifest = load_declarative_manifest(path)

    assert isinstance(manifest, SharingManifestV1)
    assert manifest.vault_schema == SHARING_FAMILY


def test_load_manifest_rejects_sharing_entrypoint(tmp_path: Path) -> None:
    path = _copy_example(tmp_path)

    try:
        load_manifest(path)
    except ManifestError as exc:
        assert "typed manifest load supports pam-environment.v1 only" in exc.reason
    else:  # pragma: no cover
        raise AssertionError("load_manifest accepted keeper-vault-sharing.v1")


def test_sharing_schema_live_proof_status_live_proven() -> None:
    schema = json.loads(SHARING_SCHEMA.read_text(encoding="utf-8"))

    assert schema["x-keeper-live-proof"]["status"] == "live-proven"
