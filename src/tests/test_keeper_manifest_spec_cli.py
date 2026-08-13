from __future__ import annotations

import json
import textwrap
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli.main import main


def _write_spec(path: Path, *, inner_name: str) -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            schema: keeper-manifest-spec.v1
            name: cli-spec-delta
            specs:
              - uid_ref: spec.web
                title: Web editable spec
                manifest_yaml: |
                  schema: ai-token.v1
                  name: {inner_name}
                  tokens: []
            """
        ),
        encoding="utf-8",
    )


def test_spec_plan_state_from_identical_exits_zero(tmp_path: Path) -> None:
    desired = tmp_path / "desired.yaml"
    state = tmp_path / "state.yaml"
    _write_spec(desired, inner_name="same")
    _write_spec(state, inner_name="same")

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(desired),
            "--state-from",
            str(state),
            "--json",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"] == {
        "create": 0,
        "update": 0,
        "delete": 0,
        "conflict": 0,
        "noop": 1,
    }
    assert payload["changes"][0]["kind"] == "noop"


def test_spec_plan_state_from_changed_exits_two(tmp_path: Path) -> None:
    desired = tmp_path / "desired.yaml"
    state = tmp_path / "state.yaml"
    _write_spec(desired, inner_name="new-spec")
    _write_spec(state, inner_name="old-spec")

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(desired),
            "--state-from",
            str(state),
            "--json",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["update"] == 1
    assert payload["changes"][0]["kind"] == "update"
    assert "old-spec" in payload["changes"][0]["before"]["manifest_yaml"]
    assert "new-spec" in payload["changes"][0]["after"]["manifest_yaml"]


def test_spec_diff_state_from_changed_uses_standard_redacted_shape(tmp_path: Path) -> None:
    desired = tmp_path / "desired.yaml"
    state = tmp_path / "state.yaml"
    _write_spec(desired, inner_name="new-spec")
    _write_spec(state, inner_name="old-spec")

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "diff",
            str(desired),
            "--state-from",
            str(state),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 2, result.output
    assert "update" in result.output
    assert "keeper_manifest_spec" in result.output
    assert "before:" in result.output
    assert "after:" in result.output
    assert "old-spec" in result.output
    assert "new-spec" in result.output
