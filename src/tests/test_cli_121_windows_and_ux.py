"""Targeted unit tests for 1.2.1 Windows KEEPER_CONFIG, keeper-run, and CLI UX parity."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from keeper_manifest.auth._config_probe import (
    normalize_commander_config_path,
    resolve_commander_config_env,
)
from keeper_manifest.cli._report import runner as keeper_runner
from keeper_manifest.cli.cmd_misc import _run_argv_from_command
from keeper_manifest.cli.main import cli
from keeper_manifest.core.child_cwd import child_env_for_private_cwd


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ('""', None),
        ("''", None),
        ("  /home/lucas/commander/config.json  ", "/home/lucas/commander/config.json"),
        ('"D:\\keeper\\config.json"', "D:\\keeper\\config.json"),
        ("'D:\\keeper\\config.json' ", "D:\\keeper\\config.json"),
        (" D:/keeper/config.json ", "D:/keeper/config.json"),
        ("C:\\Users\\Lucas\\.keeper\\config.json  ", "C:\\Users\\Lucas\\.keeper\\config.json"),
        ('  "  D:\\my dir\\config.json  "  ', "D:\\my dir\\config.json"),
        # Unmatched single quote is preserved rather than stripped destructively.
        ('"D:\\keeper\\config.json', '"D:\\keeper\\config.json'),
    ],
)
def test_normalize_commander_config_path(raw: str | None, expected: str | None) -> None:
    assert normalize_commander_config_path(raw) == expected


def test_resolve_commander_config_env_prefers_explicit_then_commander_then_keeper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_CONFIG", '  "D:\\cfg-keeper.json"  ')
    monkeypatch.setenv("KEEPER_COMMANDER_CONFIG", "  'D:\\cfg-cmdr.json'  ")
    assert resolve_commander_config_env("  D:\\cfg-explicit.json  ") == "D:\\cfg-explicit.json"
    assert resolve_commander_config_env() == "D:\\cfg-cmdr.json"
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG")
    assert resolve_commander_config_env() == "D:\\cfg-keeper.json"


def test_child_env_for_private_cwd_normalizes_quoted_and_whitespace_paths(
    tmp_path: Path,
) -> None:
    cfg = tmp_path / "config.json"
    env = child_env_for_private_cwd(
        {
            "KEEPER_CONFIG": f'  "{cfg}"  ',
            "KEEPER_COMMANDER_CONFIG": '   ""   ',
            "KEEPER_CONFIG_FILE": f"'{cfg}'",
            "PATH": os.environ.get("PATH", ""),
        }
    )
    assert env["KEEPER_CONFIG"] == os.path.abspath(str(cfg))
    assert "KEEPER_COMMANDER_CONFIG" not in env
    assert env["KEEPER_CONFIG_FILE"] == os.path.abspath(str(cfg))


def test_run_argv_from_command_windows_preserves_backslashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(os, "name", "nt")
    assert _run_argv_from_command(('get "D:\\my dir\\config.json" -f json',)) == [
        "get",
        "D:\\my dir\\config.json",
        "-f",
        "json",
    ]
    assert _run_argv_from_command(("record-add --file D:\\secrets\\app.env",)) == [
        "record-add",
        "--file",
        "D:\\secrets\\app.env",
    ]


def test_run_argv_from_command_posix_keeps_shell_quoting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(os, "name", "posix")
    assert _run_argv_from_command(('get "my record" --format json',)) == [
        "get",
        "my record",
        "--format",
        "json",
    ]


def test_keeper_run_misplaced_provider_flag_emits_clear_hint() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["keeper-run", "--provider", "commander", "whoami"])
    assert result.exit_code == 5
    assert "--provider must appear BEFORE 'keeper-run'" in result.output
    assert "keeper-manifest --provider commander keeper-run" in result.output


def test_keeper_run_passthrough_adds_missing_config_hint_on_login_prompt(
    tmp_path: Path,
) -> None:
    missing_cfg = tmp_path / "does-not-exist" / "config.json"
    fake_res = keeper_runner._BoundedResult(
        args=["keeper", "--batch-mode", "whoami"],
        returncode=1,
        stdout="",
        stderr="Email: not logged in",
    )
    with (
        patch.object(keeper_runner, "resolve_safe_keeper_executable", return_value="/usr/bin/true"),
        patch.object(keeper_runner, "_run_bounded", return_value=fake_res),
    ):
        res = keeper_runner.run_keeper_passthrough(
            ["whoami"],
            keeper_bin=None,
            config_file=f'  "{missing_cfg}"  ',
            password=None,
        )
    assert res.returncode == 1
    assert "configured KEEPER_CONFIG path does not exist" in res.stderr
    assert str(missing_cfg) in res.stderr
    assert 'set "KEEPER_CONFIG=' in res.stderr


def test_keeper_run_passthrough_no_hint_when_config_exists(tmp_path: Path) -> None:
    existing_cfg = tmp_path / "config.json"
    existing_cfg.write_text("{}", encoding="utf-8")
    fake_res = keeper_runner._BoundedResult(
        args=["keeper", "--batch-mode", "whoami"],
        returncode=1,
        stdout="",
        stderr="Email: not logged in",
    )
    with (
        patch.object(keeper_runner, "resolve_safe_keeper_executable", return_value="/usr/bin/true"),
        patch.object(keeper_runner, "_run_bounded", return_value=fake_res),
    ):
        res = keeper_runner.run_keeper_passthrough(
            ["whoami"],
            keeper_bin=None,
            config_file=str(existing_cfg),
            password=None,
        )
    assert res.returncode == 1
    assert "configured KEEPER_CONFIG path does not exist" not in res.stderr


def test_audit_nhi_mock_table_emits_hint_and_json_stays_clean() -> None:
    runner = CliRunner()
    table_res = runner.invoke(cli, ["audit", "nhi"])
    assert table_res.exit_code == 0
    assert "--provider mock" in table_res.output
    assert "--provider commander" in table_res.output

    json_res = runner.invoke(cli, ["audit", "nhi", "--json"])
    assert json_res.exit_code == 0
    parsed = json.loads(json_res.output)
    assert isinstance(parsed, dict)
    assert "--provider mock" not in json_res.output


def test_provider_flag_accepted_after_validate_diff_audit_report(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: rec1\n    type: login\n    title: T\n",
        encoding="utf-8",
    )
    runner = CliRunner()

    # validate accepts --provider after subcommand
    res_val = runner.invoke(cli, ["validate", str(manifest), "--provider", "mock"])
    assert res_val.exit_code == 0, res_val.output

    # diff accepts --provider and --folder-uid after subcommand
    res_diff = runner.invoke(
        cli, ["diff", str(manifest), "--provider", "mock", "--folder-uid", "AAAAAAAAAAAAAAAAAAAAAA"]
    )
    assert res_diff.exit_code in {0, 2}, res_diff.output

    # audit and audit nhi accept --provider after subcommand
    res_audit_grp = runner.invoke(cli, ["audit", "--provider", "mock", "nhi", "--json"])
    assert res_audit_grp.exit_code == 0, res_audit_grp.output

    seen_providers: list[Any] = []

    def fake_run_nhi(**kwargs: Any) -> dict[str, Any]:
        seen_providers.append(type(kwargs.get("provider")).__name__)
        return {
            "summary": {"total_nhis": 0, "active_nhis": 0, "dormant_or_orphan_nhis": 0},
            "tier_compliance": {},
            "tier_optimization": {},
            "nhis": [],
        }

    with patch(
        "keeper_manifest.cli._report.nhi_audit.run_nhi_audit_report",
        side_effect=fake_run_nhi,
    ):
        res_nhi = runner.invoke(cli, ["audit", "nhi", "--provider", "mock", "--json"])
    assert res_nhi.exit_code == 0, res_nhi.output
    assert seen_providers == ["KsmMockProvider"]

    # report accepts --provider both after group and after subcommand
    res_rep_grp = runner.invoke(cli, ["report", "--provider", "mock", "password-report", "--help"])
    assert res_rep_grp.exit_code == 0, res_rep_grp.output
    res_rep_sub = runner.invoke(cli, ["report", "password-report", "--help"])
    assert "--provider" in res_rep_sub.output


def test_run_argv_from_command_windows_embedded_quotes_and_escaped_quotes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import click

    monkeypatch.setattr(os, "name", "nt")
    assert _run_argv_from_command(('record-add --flag="a b" --path=D:\\path\\file.txt',)) == [
        "record-add",
        "--flag=a b",
        "--path=D:\\path\\file.txt",
    ]
    assert _run_argv_from_command(('record-add --title="say \\"hello\\"" ""',)) == [
        "record-add",
        '--title=say "hello"',
        "",
    ]
    with pytest.raises(click.UsageError, match="No closing quotation"):
        _run_argv_from_command(('get "unclosed',))


def test_run_argv_from_command_unclosed_quote_exits_usage_error_via_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(os, "name", "posix")
    result = CliRunner().invoke(cli, ["--provider", "commander", "keeper-run", 'get "unclosed'])
    assert result.exit_code == 2
    assert "No closing quotation" in result.output


def test_doctor_missing_explicit_keeper_config_emits_cross_platform_fix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing_rel = "Users/martin/.keeper/missing-config.json"
    expected_resolved = os.path.abspath(missing_rel)
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG", raising=False)
    monkeypatch.setenv("KEEPER_CONFIG", missing_rel)

    res = CliRunner().invoke(cli, ["doctor"], env={"COLUMNS": "240"})
    assert res.exit_code == 0, res.output
    assert "KEEPER_CONFIG" in res.output
    assert expected_resolved in res.output
    assert 'export KEEPER_CONFIG="/abs/path/to/config.json"' in res.output
    assert "leading /" in res.output
    assert 'set "KEEPER_CONFIG=D:\\path\\to\\config.json"' in res.output
    assert '$env:KEEPER_CONFIG = "D:\\path\\to\\config.json"' in res.output
    assert "C:\\ or D:\\" in res.output


def test_doctor_unset_keeper_config_checks_home_saved_login_and_folder_hint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("KEEPER_CONFIG", raising=False)
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG", raising=False)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

    # 1. Absent ~/.keeper/config.json and unset KEEPER_DECLARATIVE_FOLDER -> still exit 0 with hints
    res_absent = CliRunner().invoke(cli, ["doctor"], env={"COLUMNS": "240"})
    assert res_absent.exit_code == 0, res_absent.output
    assert "keeper shell" in res_absent.output
    assert "this-device persistent-login on" in res_absent.output
    assert "quit" in res_absent.output
    assert "may save config.json in cwd" in res_absent.output
    assert "KEEPER_DECLARATIVE_FOLDER" in res_absent.output
    assert "mkdir -uf my-first-project" in res_absent.output
    assert "ls -l -f" in res_absent.output
    assert "export KEEPER_DECLARATIVE_FOLDER=<22-char-uid>" in res_absent.output

    # 2. ~/.keeper/config.json exists WITHOUT saved login -> still exit 0 with persistent-login hint
    cfg_dir = tmp_path / ".keeper"
    cfg_dir.mkdir(parents=True)
    cfg_file = cfg_dir / "config.json"
    cfg_file.write_text(json.dumps({"user": "alice@example.com"}), encoding="utf-8")
    res_no_login = CliRunner().invoke(cli, ["doctor"], env={"COLUMNS": "240"})
    assert res_no_login.exit_code == 0, res_no_login.output
    assert "no saved login" in res_no_login.output
    assert "this-device persistent-login on" in res_no_login.output

    # 3. ~/.keeper/config.json WITH saved login + valid 22-char KEEPER_DECLARATIVE_FOLDER -> ok / set
    cfg_file.write_text(
        json.dumps(
            {
                "user": "alice@example.com",
                "device_token": "tok",
                "private_key": "pk",  # pragma: allowlist secret
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("KEEPER_DECLARATIVE_FOLDER", "AbCdEfGhIjKlMnOpQrStUv")
    res_ok = CliRunner().invoke(cli, ["doctor"], env={"COLUMNS": "240"})
    assert res_ok.exit_code == 0, res_ok.output
    assert "saved login" in res_ok.output
    assert "AbCdEfGhIjKlMnOpQrStUv" in res_ok.output


def test_vault_folder_ref_schema_validation_emits_actionable_hint(tmp_path: Path) -> None:
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.schema import validate_manifest

    bad_doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "db-admin",
                "type": "login",
                "title": "DB Admin",
                "folder_ref": "AbCdEfGhIjKlMnOpQrStUv",
            }
        ],
    }
    with pytest.raises(SchemaError) as exc_info:
        validate_manifest(bad_doc)
    msg = str(exc_info.value)
    assert "keeper-vault-sharing:folders:<uid_ref>" in msg
    assert "--folder-uid <22-char-uid>" in msg
    assert "KEEPER_DECLARATIVE_FOLDER=<22-char-uid>" in msg

    manifest_path = tmp_path / "bad-folder-ref.yaml"
    manifest_path.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: db-admin\n"
        "    type: login\n"
        "    title: DB Admin\n"
        "    folder_ref: MyFolder\n",
        encoding="utf-8",
    )
    cli_res = CliRunner().invoke(cli, ["validate", str(manifest_path)])
    assert cli_res.exit_code == 2
    assert "keeper-vault-sharing:folders:<uid_ref>" in cli_res.output
    assert "--folder-uid <22-char-uid>" in cli_res.output
    assert "KEEPER_DECLARATIVE_FOLDER=<22-char-uid>" in cli_res.output

    json_res = CliRunner().invoke(cli, ["validate", str(manifest_path), "--json"])
    assert json_res.exit_code == 2
    parsed = json.loads(json_res.output)
    assert parsed["valid"] is False
    assert "KEEPER_DECLARATIVE_FOLDER=<22-char-uid>" in parsed["error"]


def test_missing_keeper_config_diagnostics_in_env_login_helper_and_batch_runner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from types import SimpleNamespace

    from keeper_manifest.auth.helper import EnvLoginHelper, _perform_commander_login
    from keeper_manifest.core.errors import CapabilityError

    missing_cfg = tmp_path / "missing" / "config.json"
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG", raising=False)
    monkeypatch.setenv("KEEPER_CONFIG", str(missing_cfg))
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    monkeypatch.delenv("KEEPER_PASSWORD", raising=False)
    monkeypatch.delenv("KEEPER_TOTP_SECRET", raising=False)

    # 1. EnvLoginHelper.load_keeper_creds surfaces resolved missing KEEPER_CONFIG + POSIX/Windows hints
    with pytest.raises(CapabilityError) as exc_creds:
        EnvLoginHelper().load_keeper_creds()
    creds_msg = str(exc_creds.value)
    assert str(missing_cfg.resolve()) in creds_msg
    assert 'export KEEPER_CONFIG="/abs/path/to/config.json"' in creds_msg
    assert 'set "KEEPER_CONFIG=' in creds_msg

    # 2. _perform_commander_login with mocked Commander: succeeds with synthetic path, emits hint on failure
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_params_class",
        lambda: (
            lambda **kw: SimpleNamespace(
                session_token="tok-ok",
                user="",
                password="",
                server="",
                device_token=None,
                device_private_key=None,
                clone_code=None,
                config={},
                **{k: v for k, v in kw.items() if k != "config"},
            )
        ),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.import_commander_attr",
        lambda mod, name: (
            (lambda *_a, **_kw: None)
            if name == "load_config_properties"
            else type("Dummy", (), {"TwoFactor": "TwoFactor", "Forever": "Forever"})
        ),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(login=lambda *_a, **_kw: None),
    )
    ok_params = _perform_commander_login(
        "alice@example.com",
        "pw",
        "",
        config_path=str(missing_cfg),
        server=None,
    )
    assert ok_params.session_token == "tok-ok"

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(
            login=lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("auth failed"))
        ),
    )
    with pytest.raises(CapabilityError) as exc_login:
        _perform_commander_login(
            "alice@example.com",
            "pw",
            "",
            config_path=str(missing_cfg),
            server=None,
        )
    assert str(missing_cfg.resolve()) in str(exc_login.value)
    assert 'export KEEPER_CONFIG="/abs/path/to/config.json"' in str(exc_login.value)
    assert 'set "KEEPER_CONFIG=' in str(exc_login.value)

    # 3. run_keeper_batch surfaces missing KEEPER_CONFIG diagnostic when command fails
    fake_res = keeper_runner._BoundedResult(
        args=["keeper", "--batch-mode", "enterprise-info"],
        returncode=1,
        stdout="",
        stderr="Not logged in",
    )
    with (
        patch.object(keeper_runner, "resolve_safe_keeper_executable", return_value="/usr/bin/true"),
        patch.object(keeper_runner, "_run_bounded", return_value=fake_res),
    ):
        with pytest.raises(CapabilityError) as exc_batch:
            keeper_runner.run_keeper_batch(
                ["enterprise-info"],
                keeper_bin=None,
                config_file=str(missing_cfg),
                password=None,
            )
    batch_msg = str(exc_batch.value)
    assert str(missing_cfg.resolve()) in batch_msg
    assert 'export KEEPER_CONFIG="/abs/path/to/config.json"' in batch_msg
    assert 'set "KEEPER_CONFIG=' in batch_msg


def test_orient_shows_keeper_run_and_live_first_run_hints() -> None:
    res = CliRunner().invoke(cli, ["orient"], env={"COLUMNS": "240"})
    assert res.exit_code == 0, res.output
    assert "keeper-run" in res.output
    assert "keeper-manifest run " not in res.output
    assert "KEEPER_CONFIG" in res.output
    assert "KEEPER_DECLARATIVE_FOLDER" in res.output
    assert "this-device persistent-login on" in res.output
    assert "docs/start/AGENT_RUNBOOK.md" in res.output


def test_schema_missing_required_field_cites_reference_validation_stages() -> None:
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.schema import validate_manifest

    with pytest.raises(SchemaError) as exc_info:
        validate_manifest({"schema": "rotation-policy.v1"})
    assert "docs/reference/VALIDATION_STAGES.md" in str(exc_info.value)


def test_adopt_dry_run_verbose_survives_strict_cp1252_stdout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import hashlib
    import io
    import sys

    from rich.console import Console

    from keeper_manifest.core.adoption.integrity import _verify_manifest_csv_sidecar

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "inventory.json").write_text(
        json.dumps({"_contract_version": "1.1", "schema_version": "1.1", "entities": {}}),
        encoding="utf-8",
    )
    (run_dir / "manifest.csv").write_text(
        "source_uid,target_uid,title,status,type\nSRC1,TGT1,One,paired,login\n",
        encoding="utf-8",
    )
    (run_dir / "records_import.json").write_text('{"records":[]}\n', encoding="utf-8")
    (run_dir / "records_export").mkdir()
    (run_dir / "records_export" / "SRC1.json").write_text(
        json.dumps({"uid": "SRC1", "title": "One", "type": "login", "fields": []}),
        encoding="utf-8",
    )
    prev_hash = ""
    audit_payload = {"event": "MIGRATION_START", "prev_hash": prev_hash}
    audit_payload["signature"] = hashlib.sha256(
        json.dumps(audit_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()
    (run_dir / "audit.log").write_text(json.dumps(audit_payload) + "\n", encoding="utf-8")

    def _sha256(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    (run_dir / "manifest.csv.sha256").write_text(
        f"{_sha256(run_dir / 'manifest.csv')}  manifest.csv\n",
        encoding="utf-8",
    )
    files = [
        "inventory.json",
        "manifest.csv",
        "records_import.json",
        "manifest.csv.sha256",
        "audit.log",
        "records_export/SRC1.json",
    ]
    (run_dir / "SHA256SUMS.txt").write_text(
        "".join(f"{_sha256(run_dir / name)}  {name}\n" for name in files),
        encoding="utf-8",
    )

    raw_cp1252 = io.BytesIO()
    wrapped_cp1252 = io.TextIOWrapper(raw_cp1252, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", wrapped_cp1252)

    with pytest.raises(SystemExit) as exc_info:
        cli.main(
            ["adopt", str(run_dir), "--dry-run", "--verbose"],
            prog_name="keeper-manifest",
        )
    assert exc_info.value.code == 0
    wrapped_cp1252.flush()
    rendered = raw_cp1252.getvalue().decode("cp1252", errors="strict")
    assert "manifest.csv.sha256:" in rendered
    assert "[OK]" in rendered
    assert "\u2713" not in rendered
    assert "dry-run: 1 record(s) would be adopted" in rendered

    # Also verify ASCII-only streams fall back cleanly for ellipsis as well as checkmark.
    raw_ascii = io.BytesIO()
    wrapped_ascii = io.TextIOWrapper(raw_ascii, encoding="ascii", errors="strict")
    ascii_console = Console(file=wrapped_ascii, force_terminal=False)
    assert _verify_manifest_csv_sidecar(run_dir, ascii_console, verbose=True) is True
    wrapped_ascii.flush()
    ascii_rendered = raw_ascii.getvalue().decode("ascii", errors="strict")
    assert "... [OK]" in ascii_rendered


def test_drift_watch_help_survives_strict_cp1252_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    import sys

    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    raw_cp1252 = io.BytesIO()
    wrapped_cp1252 = io.TextIOWrapper(raw_cp1252, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", wrapped_cp1252)

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["drift-watch", "--help"], prog_name="keeper-manifest")
    assert exc_info.value.code == 0
    wrapped_cp1252.flush()
    rendered = raw_cp1252.getvalue().decode("cp1252", errors="strict")
    assert ">= 10s" in rendered
    assert "\u2265" not in rendered
