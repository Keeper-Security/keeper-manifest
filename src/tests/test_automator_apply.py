"""keeper-automator.v1 - schema, diff, mock apply, and CLI tests."""

from __future__ import annotations

import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import ChangeKind, build_plan
from keeper_manifest.core.automator_diff import (
    _normalise_row,
    compute_automator_diff,
)
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_automator import AutomatorEntry, AutomatorManifestV1
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.providers._commander_handlers.automator import AutomatorHandler
from keeper_manifest.providers.mock import MockProvider

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_PATH = REPO_ROOT / "examples" / "automator" / "acme-automator.yaml"
_SCHEMA_PATH = (
    REPO_ROOT
    / "src"
    / "keeper_manifest"
    / "core"
    / "schemas"
    / "keeper-automator"
    / "keeper-automator.v1.schema.json"
)


# ---------------------------------------------------------------------------
# helpers


def _manifest(automators: list[dict[str, Any]] | None = None) -> AutomatorManifestV1:
    if automators is None:
        automators = [
            {
                "uid_ref": "auto.device",
                "name": "Device Automator",
                "node_id": 100,
                "url": "https://example.com/api",
                "enabled": True,
                "skills": ["device"],
            }
        ]
    return AutomatorManifestV1.model_validate(
        {"schema": "keeper-automator.v1", "automators": automators}
    )


def _pinned_manifest(automator_id: int = 99) -> AutomatorManifestV1:
    return _manifest(
        [
            {
                "uid_ref": "auto.device",
                "automator_id": automator_id,
                "name": "Device Automator",
                "node_id": 100,
                "url": "https://example.com/api",
                "enabled": True,
                "skills": ["device"],
            }
        ]
    )


def _live_row(**kwargs: Any) -> dict[str, Any]:
    base = {
        "automator_id": "99",
        "name": "Device Automator",
        "node_id": 100,
        "url": "https://example.com/api",
        "enabled": True,
        "skills": ["device"],
    }
    base.update(kwargs)
    return base


def _plan(changes: list[Any]) -> Any:
    return build_plan("auto-test", changes, [c.uid_ref or c.title for c in changes])


# ---------------------------------------------------------------------------
# schema validation


def test_automator_schema_file_exists() -> None:
    assert _SCHEMA_PATH.exists(), f"Schema file not found: {_SCHEMA_PATH}"


def test_automator_schema_validates_valid_document() -> None:
    document = {
        "schema": "keeper-automator.v1",
        "automators": [
            {
                "uid_ref": "auto.device",
                "name": "Device Automator",
                "node_id": 100,
            }
        ],
    }
    family = validate_manifest(document)
    assert family == "keeper-automator.v1"


def test_automator_schema_rejects_missing_required_fields() -> None:
    from keeper_manifest.core.errors import SchemaError

    with pytest.raises(SchemaError):
        validate_manifest({"schema": "keeper-automator.v1", "automators": [{"uid_ref": "x"}]})


# ---------------------------------------------------------------------------
# model validation


def test_automator_model_validates_minimal() -> None:
    m = AutomatorManifestV1.model_validate(
        {
            "schema": "keeper-automator.v1",
            "automators": [{"uid_ref": "auto.1", "name": "My Automator", "node_id": 42}],
        }
    )
    assert len(m.automators) == 1
    assert m.automators[0].enabled is True
    assert m.automators[0].skills == []


def test_automator_model_rejects_duplicate_uid_refs() -> None:
    with pytest.raises(ValueError, match="uid_ref"):
        AutomatorManifestV1.model_validate(
            {
                "schema": "keeper-automator.v1",
                "automators": [
                    {"uid_ref": "dup", "name": "A", "node_id": 1},
                    {"uid_ref": "dup", "name": "B", "node_id": 1},
                ],
            }
        )


def test_automator_model_skills_enum() -> None:
    entry = AutomatorEntry(uid_ref="x", name="X", node_id=1, skills=["device", "team"])
    assert "device" in entry.skills
    assert "team" in entry.skills


# ---------------------------------------------------------------------------
# diff: create / noop / update / delete


def test_automator_diff_create_when_no_live() -> None:
    m = _manifest()
    changes = compute_automator_diff(m, live=None)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CREATE
    assert changes[0].uid_ref == "auto.device"


def test_automator_diff_noop_when_live_matches() -> None:
    m = _pinned_manifest()
    changes = compute_automator_diff(m, live=[_live_row()])
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP


def test_automator_diff_update_when_url_drifts() -> None:
    m = _pinned_manifest()
    live = [_live_row(url="https://old.example.com/api")]
    changes = compute_automator_diff(m, live=live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE


def test_automator_diff_update_when_enabled_drifts() -> None:
    m = _pinned_manifest()
    live = [_live_row(enabled=False)]
    changes = compute_automator_diff(m, live=live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE


def test_automator_diff_update_when_skills_drift() -> None:
    m = _pinned_manifest()
    live = [_live_row(skills=["team"])]
    changes = compute_automator_diff(m, live=live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE


def test_automator_diff_skip_orphan_by_default() -> None:
    m = AutomatorManifestV1.model_validate({"schema": "keeper-automator.v1", "automators": []})
    live = [_live_row()]
    changes = compute_automator_diff(m, live=live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.SKIP


def test_automator_diff_delete_orphan_with_allow_delete() -> None:
    m = AutomatorManifestV1.model_validate({"schema": "keeper-automator.v1", "automators": []})
    unmarked = compute_automator_diff(m, live=[_live_row()], allow_delete=True)
    assert len(unmarked) == 1
    assert unmarked[0].kind is ChangeKind.SKIP

    live = [
        _live_row(
            marker=encode_marker(
                uid_ref="Device Automator",
                manifest="keeper-automator",
                resource_type="automator",
            )
        )
    ]
    changes = compute_automator_diff(m, live=live, allow_delete=True)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.DELETE


def test_automator_diff_accepts_list_live_input() -> None:
    m = _pinned_manifest()
    live = [_live_row()]
    changes = compute_automator_diff(m, live=live)
    assert changes[0].kind is ChangeKind.NOOP


def test_automator_diff_accepts_dict_live_input() -> None:
    m = _pinned_manifest()
    live = {"automators": [_live_row()]}
    changes = compute_automator_diff(m, live=live)
    assert changes[0].kind is ChangeKind.NOOP


# ---------------------------------------------------------------------------
# normalise_row handles Commander protobuf-style dict


def test_normalise_row_camel_case_fields() -> None:
    row = {
        "automatorId": 42,
        "nodeId": 100,
        "name": "My Auto",
        "url": "https://x.com",
        "enabled": True,
        "automatorSkills": [
            {"skillType": "device_approval"},
        ],
    }
    normalised = _normalise_row(row)
    assert normalised["automator_id"] == "42"
    assert normalised["node_id"] == 100
    assert "device" in normalised["skills"]


def test_automator_handler_discover_normalises_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> dict[str, Any]:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return {
                "automators": [
                    {
                        "automatorId": 42,
                        "nodeId": 100,
                        "name": "My Auto",
                        "automatorSkills": [{"skillType": "device_approval"}],
                    }
                ]
            }

    module = types.ModuleType("keepercommander.commands.automator")
    module.AutomatorListCommand = FakeList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.automator", module)
    handler = AutomatorHandler(
        get_keeper_params=lambda: "PARAMS",
        with_keeper_session_refresh=lambda fn: fn(),
    )

    assert handler.discover_automators()[0]["automator_id"] == "42"


# ---------------------------------------------------------------------------
# mock provider apply


def test_mock_apply_automator_create() -> None:
    m = _manifest()
    changes = compute_automator_diff(m, live=None)
    plan = _plan(changes)
    provider = MockProvider("automator-test")
    outcomes = provider.apply_automator_plan(plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].details.get("mock") is True


def test_mock_apply_automator_dry_run() -> None:
    m = _manifest()
    changes = compute_automator_diff(m, live=None)
    plan = _plan(changes)
    provider = MockProvider("automator-test")
    outcomes = provider.apply_automator_plan(plan, dry_run=True)
    assert outcomes[0].action == "create"
    assert outcomes[0].details.get("dry_run") is True


def test_mock_apply_automator_noop() -> None:
    m = _pinned_manifest()
    changes = compute_automator_diff(m, live=[_live_row()])
    plan = _plan(changes)
    # A fully-NOOP plan is clean; no apply outcomes are produced
    # (the caller checks plan.is_clean before asking to apply).
    assert plan.is_clean
    assert len(plan.noops) == 1
    assert plan.noops[0].kind is ChangeKind.NOOP


def test_mock_apply_automator_delete() -> None:
    m = AutomatorManifestV1.model_validate({"schema": "keeper-automator.v1", "automators": []})
    live = [
        _live_row(
            marker=encode_marker(
                uid_ref="Device Automator",
                manifest="keeper-automator",
                resource_type="automator",
            )
        )
    ]
    changes = compute_automator_diff(m, live=live, allow_delete=True)
    plan = _plan(changes)
    provider = MockProvider("automator-test")
    outcomes = provider.apply_automator_plan(plan, dry_run=False)
    assert outcomes[0].action == "delete"


# ---------------------------------------------------------------------------
# capability_audit discovery


def test_automator_family_has_schema() -> None:
    from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

    assert "keeper-automator.v1" in SCHEMA_RESOURCE_BY_FAMILY


# ---------------------------------------------------------------------------
# CLI integration via subprocess


def test_cli_validate_automator_example() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest", "validate", str(EXAMPLE_PATH)],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, f"validate failed:\n{result.stdout}\n{result.stderr}"


def test_cli_plan_automator_mock() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "plan",
            "--provider",
            "mock",
            str(EXAMPLE_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode in (0, 2), (
        f"Expected exit 0 or 2, got {result.returncode}\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )


def test_cli_apply_automator_mock(tmp_path: Path) -> None:
    manifest_copy = tmp_path / EXAMPLE_PATH.name
    manifest_copy.write_text(EXAMPLE_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "apply",
            "--provider",
            "mock",
            "--yes",
            str(manifest_copy),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, (
        f"Expected exit 0, got {result.returncode}\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )
