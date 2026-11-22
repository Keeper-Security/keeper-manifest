"""CLI coverage for the transitional ``keeper-manifest plan --format`` flag."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_CAPABILITY, EXIT_CHANGES


def _run(args: list[str]):
    return CliRunner().invoke(main, args, catch_exceptions=False)


def test_plan_format_json_routes_to_existing_json_renderer(minimal_manifest_path: Path) -> None:
    result = _run(["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "json"])

    assert result.exit_code == EXIT_CHANGES, result.output
    payload = json.loads(result.output)
    assert payload["manifest_name"] == "acme-lab-minimal"
    assert set(payload["summary"]) == {"create", "update", "delete", "conflict", "noop", "skip"}


def test_plan_format_table_routes_to_existing_table_renderer(minimal_manifest_path: Path) -> None:
    result = _run(["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "table"])

    assert result.exit_code == EXIT_CHANGES, result.output
    assert "create" in result.output
    assert "acme-lab-minimal" in result.output


def test_plan_format_backstage_is_capability_stub(minimal_manifest_path: Path) -> None:
    result = _run(
        ["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "backstage"]
    )

    assert result.exit_code == EXIT_CAPABILITY, result.output
    assert "capability error" in result.output
    assert "plan output format `backstage` is not implemented" in result.output
    assert "--format json" in result.output


def test_plan_format_unknown_string_is_capability_error(minimal_manifest_path: Path) -> None:
    result = _run(
        ["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "not-a-format"]
    )

    assert result.exit_code == EXIT_CAPABILITY, result.output
    assert "not-a-format" in result.output


def test_plan_no_format_flag_defaults_to_table(minimal_manifest_path: Path) -> None:
    result = _run(["plan", str(minimal_manifest_path), "--provider", "mock"])

    assert result.exit_code == EXIT_CHANGES, result.output
    # Table renderer uses Rich table - output must be human-readable, not JSON
    import json

    try:
        json.loads(result.output)
        assert False, "Default output should not be pure JSON"
    except (json.JSONDecodeError, ValueError):
        pass


def test_plan_format_json_and_json_flag_agree(minimal_manifest_path: Path) -> None:
    result_flag = _run(["plan", str(minimal_manifest_path), "--provider", "mock", "--json"])
    result_fmt = _run(
        ["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "json"]
    )

    assert result_flag.exit_code == result_fmt.exit_code
    payload_flag = json.loads(result_flag.output)
    payload_fmt = json.loads(result_fmt.output)
    assert payload_flag["manifest_name"] == payload_fmt["manifest_name"]
    assert payload_flag["summary"] == payload_fmt["summary"]


def test_plan_json_and_format_json_emit_v1_schema_across_clean_change_and_conflict(
    minimal_manifest_path: Path,
    tmp_path: Path,
    monkeypatch,
) -> None:
    import importlib

    from keeper_manifest.cli.main import EXIT_CONFLICT, EXIT_OK
    from keeper_manifest.providers import MockProvider

    mf = tmp_path / "environment.yaml"
    mf.write_bytes(minimal_manifest_path.read_bytes())

    cli_main_mod = importlib.import_module("keeper_manifest.cli.main")
    expected_keys = {"schema", "manifest_name", "summary", "warnings", "order", "changes"}
    provider = MockProvider("acme-lab-minimal")
    monkeypatch.setattr(cli_main_mod, "MockProvider", lambda *_a, **_kw: provider)

    # 1. Change plan (exit 2)
    res_json_chg = _run(["plan", str(mf), "--provider", "mock", "--json"])
    res_fmt_chg = _run(["plan", str(mf), "--provider", "mock", "--format", "json"])
    assert res_json_chg.exit_code == EXIT_CHANGES, res_json_chg.output
    assert res_fmt_chg.exit_code == EXIT_CHANGES, res_fmt_chg.output
    chg_a = json.loads(res_json_chg.output)
    chg_b = json.loads(res_fmt_chg.output)
    assert chg_a == chg_b
    assert set(chg_a) == expected_keys
    assert chg_a["schema"] == "keeper-plan-result.v1"

    # Apply to populate live MockProvider state -> Clean plan (exit 0)
    apply_res = _run(
        ["apply", str(mf), "--provider", "mock", "--yes", "--allow-plaintext-credentials"]
    )
    assert apply_res.exit_code == EXIT_OK, apply_res.output

    res_json_clean = _run(["plan", str(mf), "--provider", "mock", "--json"])
    res_fmt_clean = _run(["plan", str(mf), "--provider", "mock", "--format", "json"])
    assert res_json_clean.exit_code == EXIT_OK, res_json_clean.output
    assert res_fmt_clean.exit_code == EXIT_OK, res_fmt_clean.output
    clean_a = json.loads(res_json_clean.output)
    clean_b = json.loads(res_fmt_clean.output)
    assert clean_a == clean_b
    assert set(clean_a) == expected_keys
    assert clean_a["schema"] == "keeper-plan-result.v1"
    assert clean_a["summary"]["create"] == 0

    # Restamp live records as foreign-owned -> Conflict plan (exit 4)
    provider.restamp_managed_manifest_name("foreign-owner-manifest")
    res_json_conf = _run(["plan", str(mf), "--provider", "mock", "--json"])
    res_fmt_conf = _run(["plan", str(mf), "--provider", "mock", "--format", "json"])
    assert res_json_conf.exit_code == EXIT_CONFLICT, res_json_conf.output
    assert res_fmt_conf.exit_code == EXIT_CONFLICT, res_fmt_conf.output
    conf_a = json.loads(res_json_conf.output)
    conf_b = json.loads(res_fmt_conf.output)
    assert conf_a == conf_b
    assert set(conf_a) == expected_keys
    assert conf_a["schema"] == "keeper-plan-result.v1"
    assert conf_a["summary"]["conflict"] >= 1
