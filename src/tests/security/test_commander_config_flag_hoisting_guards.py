"""Regression tests for Bugcrowd #3: Commander --config / top-level flag hoisting guards."""

from __future__ import annotations

import os
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from keeper_manifest.cli._report import runner as report_runner
from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander.provider_helpers import _append_option
from keeper_manifest.providers._commander.transport_helpers import (
    _format_batch_command_line,
    _validate_and_escape_batch_arg,
)
from keeper_manifest.providers._commander_handlers.compliance import ComplianceHandler
from keeper_manifest.providers._commander_handlers.pam_core import PamCoreHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.pam_workflow_argv import build_pam_workflow_apply_argvs


def _make_subprocess_provider(*, bin_path: str = "/usr/bin/keeper") -> CommanderCliProvider:
    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    prov._bin = "keeper"
    prov._bin_path = bin_path
    prov._config = "/tmp/legit.json"
    prov._password = None
    prov._service_timeout = 30
    prov._service_mode = False
    prov._keeper_params = None
    prov._last_in_process_params = None
    prov._batch_queue = None
    prov._read_cache = None
    prov._can_attempt_in_process_login = lambda: False  # type: ignore[method-assign]
    prov._subprocess_env = lambda: {"PATH": "/usr/bin"}  # type: ignore[method-assign]
    prov._invalidate_local_vault_read_cache = lambda: None  # type: ignore[method-assign]
    return prov


def test_real_commander_1822_parser_double_dash_stops_flag_hoisting() -> None:
    """Verify against real keepercommander.__main__.parser.parse_known_args."""
    import keepercommander.__main__ as kc_main

    base = ["--batch-mode", "--config", "/tmp/legit.json"]

    # Without `--`, argparse hoists --config/--batch-file out of subcommand args.
    hoisted_eq, _ = kc_main.parser.parse_known_args(
        [*base, "pam", "workflow", "create", "REC1", "-u", "--config=/tmp/evil.json"]
    )
    assert hoisted_eq.config == "/tmp/evil.json"

    hoisted_sp, _ = kc_main.parser.parse_known_args(
        [*base, "pam", "workflow", "create", "REC1", "-u", "--config", "/tmp/evil.json"]
    )
    assert hoisted_sp.config == "/tmp/evil.json"

    # With `--`, opts.config remains /tmp/legit.json and opts.command is preserved.
    for cmd_name, sub_args in (
        ("pam", ["pam", "workflow", "create", "REC1", "-u", "--config=/tmp/evil.json"]),
        ("pam", ["pam", "workflow", "create", "REC1", "-u", "--config", "/tmp/evil.json"]),
        ("audit-alert", ["audit-alert", "add", "--name", "--batch-file=/tmp/evil.txt"]),
        ("enterprise-info", ["enterprise-info", "-n", "-v", "--format", "json"]),
    ):
        opts, flags = kc_main.parser.parse_known_args([*base, "--", *sub_args])
        assert opts.config == "/tmp/legit.json"
        assert opts.batch_file is None
        assert opts.command == cmd_name
        assert flags == []


@pytest.mark.parametrize(
    "evil_login",
    [
        "--config=/tmp/evil.json",
        "--config",
        "--batch-file=/tmp/evil.txt",
        "--server=evil.test",
        "--proxy=http://evil.test:8080",
        "--data-dir=/tmp/evil",
        "-ks=evil.test",
        "-ku=evil@test",
        "-kp=secret",
        "-lwsc=1",
        "  --config=/tmp/evil.json",
        "\u200b--config=/tmp/evil.json",
        "\u00a0--batch-file=/tmp/evil.txt",
        "\uff0d\uff0dconfig=/tmp/evil.json",
        "alice@example.com --config=/tmp/evil.json",
        "alice@example.com\n--config=/tmp/evil.json",
    ],
)
def test_pam_workflow_argv_blocks_flag_hoisting_approver_logins(evil_login: str) -> None:
    manifest = {
        "users": [{"uid_ref": "u.evil", "type": "pamUser", "login": evil_login}],
    }
    resource = {
        "type": "pamMachine",
        "workflow_settings": {"approvals_needed": 1, "approver_uid_refs": ["u.evil"]},
    }
    with pytest.raises(ValueError):
        build_pam_workflow_apply_argvs(
            "REC_UID",
            resource,
            change_kind=ChangeKind.CREATE,
            manifest=manifest,
        )


@pytest.mark.parametrize(
    "evil_args",
    [
        ["pam", "workflow", "create", "REC1", "-u", "--config=/tmp/evil.json"],
        ["pam", "workflow", "create", "REC1", "-u", "--config", "/tmp/evil.json"],
        ["audit-alert", "add", "--name", "--batch-file=/tmp/evil.txt"],
        ["pam", "workflow", "create", "REC1", "-u", "  --config=/tmp/evil.json"],
        ["pam", "workflow", "create", "REC1", "-u", "\u200b--config=/tmp/evil.json"],
        ["pam", "workflow", "create", "REC1", "-u", "\uff0d\uff0dconfig=/tmp/evil.json"],
        ["pam", "workflow", "create", "REC1", "-u", "--server=evil.test"],
        ["pam", "workflow", "create", "REC1", "-u", "--proxy=http://evil.test"],
        ["pam", "workflow", "create", "REC1", "-u", "--data-dir=/tmp/evil"],
        ["pam", "workflow", "create", "REC1", "-u", "-ks=evil.test"],
        ["pam", "rotation", "edit", "--record", "--config=/tmp/evil.json"],
        ["--config=/tmp/evil.json"],
    ],
)
def test_subprocess_sinks_block_commander_top_level_flag_hoisting(
    monkeypatch: pytest.MonkeyPatch, evil_args: list[str]
) -> None:
    spawned: list[list[str]] = []
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport._bounded_subprocess_run",
        lambda cmd, **_kw: spawned.append(list(cmd)) or CompletedProcess(cmd, 0, "", ""),
    )
    monkeypatch.setattr(
        report_runner, "resolve_safe_keeper_executable", lambda *_a, **_kw: "/usr/bin/keeper"
    )
    monkeypatch.setattr(
        report_runner,
        "_run_bounded",
        lambda cmd, **_kw: (
            spawned.append(list(cmd))
            or report_runner._BoundedResult(args=cmd, returncode=0, stdout="", stderr="")
        ),
    )

    provider = _make_subprocess_provider()

    with pytest.raises(CapabilityError):
        provider._run_cmd(evil_args)

    with pytest.raises(CapabilityError):
        provider._run_enterprise_info_cmd(evil_args, command=" ".join(evil_args))

    with pytest.raises(CapabilityError):
        report_runner.run_keeper_batch(
            evil_args, keeper_bin=None, config_file="/tmp/legit.json", password=None
        )

    assert spawned == []


def test_subprocess_sinks_insert_double_dash_for_legitimate_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_transport: list[list[str]] = []
    recorded_report: list[list[str]] = []

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport._bounded_subprocess_run",
        lambda cmd, **_kw: (
            recorded_transport.append(list(cmd))
            or CompletedProcess(cmd, 0, stdout='[{"node_id": 1}]', stderr="")
        ),
    )
    monkeypatch.setattr(
        report_runner, "resolve_safe_keeper_executable", lambda *_a, **_kw: "/usr/bin/keeper"
    )
    monkeypatch.setattr(
        report_runner,
        "_run_bounded",
        lambda cmd, **_kw: (
            recorded_report.append(list(cmd))
            or report_runner._BoundedResult(args=cmd, returncode=0, stdout="ok\n", stderr="")
        ),
    )

    provider = _make_subprocess_provider()

    # 1. pam workflow create
    wf_argvs = build_pam_workflow_apply_argvs(
        "REC_UID",
        {
            "type": "pamMachine",
            "workflow_settings": {"approvals_needed": 1, "approver_uid_refs": ["u.ok"]},
        },
        change_kind=ChangeKind.CREATE,
        manifest={"users": [{"uid_ref": "u.ok", "type": "pamUser", "login": "alice@example.com"}]},
    )
    provider._run_cmd(wf_argvs[0])

    # 2. enterprise-info
    provider._run_enterprise_info_cmd(
        ["enterprise-info", "-n", "-v", "--format", "json"],
        command="enterprise-info -n -v --format json",
    )

    # 3. audit-alert
    provider._run_cmd(
        [
            "audit-alert",
            "recipient",
            "123",
            "add",
            "--name",
            "hook",
            "--webhook",
            "https://ex.test/h",
        ]
    )

    # 4. Allowed shared subcommand flags (--config / --user) on allowlisted commands
    provider._run_cmd(["pam", "saas", "set", "--user", "USR1", "--plugin", "github"])
    assert km_exec.build_safe_commander_argv(
        ["/usr/bin/keeper", "--batch-mode"],
        ["pam", "rotation", "edit", "--record", "REC1", "--config", "CFG1", "--force"],
    ) == [
        "/usr/bin/keeper",
        "--batch-mode",
        "--",
        "pam",
        "rotation",
        "edit",
        "--record",
        "REC1",
        "--config",
        "CFG1",
        "--force",
    ]
    assert km_exec.build_safe_commander_argv(
        ["/usr/bin/keeper", "--batch-mode"],
        ["pam", "project", "extend", "--config", "CFG1", "--file", "/tmp/p.json"],
    ) == [
        "/usr/bin/keeper",
        "--batch-mode",
        "--",
        "pam",
        "project",
        "extend",
        "--config",
        "CFG1",
        "--file",
        "/tmp/p.json",
    ]

    # 5. run_keeper_batch
    out = report_runner.run_keeper_batch(
        ["audit-report", "--format", "json"],
        keeper_bin=None,
        config_file="/tmp/legit.json",
        password=None,
    )
    assert out == "ok"

    assert recorded_transport[0] == [
        "/usr/bin/keeper",
        "--batch-mode",
        "--config",
        "/tmp/legit.json",
        "--",
        *wf_argvs[0],
    ]
    assert recorded_transport[1] == [
        "/usr/bin/keeper",
        "--config",
        "/tmp/legit.json",
        "--",
        "enterprise-info",
        "-n",
        "-v",
        "--format",
        "json",
    ]
    assert recorded_transport[2][:5] == [
        "/usr/bin/keeper",
        "--batch-mode",
        "--config",
        "/tmp/legit.json",
        "--",
    ]
    assert recorded_transport[3] == [
        "/usr/bin/keeper",
        "--batch-mode",
        "--config",
        "/tmp/legit.json",
        "--",
        "pam",
        "saas",
        "set",
        "--user",
        "USR1",
        "--plugin",
        "github",
    ]
    assert recorded_report == [
        [
            os.path.abspath("/usr/bin/keeper"),
            "--batch-mode",
            "--config",
            os.path.abspath("/tmp/legit.json"),
            "--",
            "audit-report",
            "--format",
            "json",
        ]
    ]


@pytest.mark.parametrize(
    "bad_webhook",
    [
        "--config=/tmp/evil.json",
        "-ks=evil.test",
        "  --batch-file=/tmp/evil.txt",
        "\u200b--config=/tmp/evil.json",
        "https://siem.example.test/hook --config=/tmp/evil.json",
        "ftp://siem.example.test/hook",
    ],
)
def test_compliance_webhook_url_blocks_flag_injection(bad_webhook: str) -> None:
    calls: list[list[str]] = []
    handler = ComplianceHandler(
        run_cmd=lambda argv: calls.append(list(argv)) or "42",
        apply_manifest_path=None,
    )
    plan = build_plan(
        "ev",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="ev.1",
                resource_type="evidence_export_schedule",
                title="Stream",
                after={"title": "Stream", "webhook_url": bad_webhook},
            )
        ],
        ["ev.1"],
    )
    with pytest.raises(CapabilityError, match="webhook_url"):
        handler.apply_evidence_stream_plan(plan, dry_run=False)
    assert calls == []


@pytest.mark.parametrize(
    "bad_uid",
    [
        "--config=/tmp/evil.json",
        "-x",
        "  --config",
        "\u200b--batch-file=/tmp/evil.txt",
        "uid --config=/tmp/evil.json",
        "uid\n--config",
        "",
    ],
)
def test_pam_core_discover_rotation_state_blocks_bad_uid(bad_uid: str) -> None:
    handler = PamCoreHandler.__new__(PamCoreHandler)
    called: list[list[str]] = []
    handler._supports_rotation_info_json = lambda: True  # type: ignore[method-assign]
    handler._run_cmd = lambda args: called.append(args) or "[]"  # type: ignore[method-assign]

    with pytest.raises(CapabilityError, match="record_uid"):
        handler.get_pam_rotation_state(bad_uid)
    assert called == []


def test_append_option_rejects_leading_dash_but_preserves_negative_ints() -> None:
    argv: list[str] = []
    _append_option(argv, "--scrollback", -1)
    _append_option(argv, "--clipboard-buffer-size", "-42")
    _append_option(argv, "--enabled", "on")
    assert argv == ["--scrollback", "-1", "--clipboard-buffer-size", "-42", "--enabled", "on"]

    for bad_val in ("--config=/tmp/evil.json", "-u", " --config", "\u200b--server=evil"):
        with pytest.raises(ValueError):
            _append_option([], "--url", bad_val)


def test_batch_escaping_blocks_top_level_flag_injection() -> None:
    assert _validate_and_escape_batch_arg("--force") == '"--force"'
    assert _format_batch_command_line(["rm", "--force", "A"]) == '"rm" "--force" "A"'

    for bad_tok in ("--batch-file=/tmp/evil.txt", "\u200b--config", "-ks=evil.test"):
        with pytest.raises(CapabilityError):
            _validate_and_escape_batch_arg(bad_tok)

    with pytest.raises(CapabilityError):
        _format_batch_command_line(["share-record", "-a", "grant", "-e", "--config=/tmp/evil.json"])


def test_exec_boundary_exports_commander_top_level_flags() -> None:
    assert "--config" in km_exec.COMMANDER_TOP_LEVEL_FLAGS
    assert "--batch-file" in km_exec.COMMANDER_TOP_LEVEL_VALUE_FLAGS
    assert "--skip-scan" in km_exec.COMMANDER_TOP_LEVEL_BOOL_FLAGS
    assert len(km_exec.COMMANDER_TOP_LEVEL_FLAGS) == 21
    with patch.object(report_runner, "_run_bounded") as mock_bounded:
        mock_bounded.return_value = report_runner._BoundedResult(
            args=[], returncode=0, stdout="ok", stderr=""
        )
        with patch.object(
            report_runner, "resolve_safe_keeper_executable", return_value="/usr/bin/keeper"
        ):
            with pytest.raises(CapabilityError, match="top-level Commander flag override"):
                report_runner.run_keeper_passthrough(
                    ["--", "--config=/tmp/evil.json"],
                    keeper_bin=None,
                    config_file="/tmp/legit.json",
                    password=None,
                )
        mock_bounded.assert_not_called()


def test_safe_subprocess_l1_l6_and_workflow_time_range_and_compliance_name() -> None:
    from keeper_manifest.core import safe_subprocess
    from keeper_manifest.providers.pam_workflow_argv import _time_range

    # L1: -f and -d are not treated as global booleans, so '--config' after '-f' is rejected.
    assert "-f" not in safe_subprocess._SUBCOMMAND_BOOL_FLAGS
    assert "-d" not in safe_subprocess._SUBCOMMAND_BOOL_FLAGS
    with pytest.raises(ValueError, match="--config"):
        km_exec.validate_commander_subcommand_argv(["pam", "project", "extend", "-f", "--config"])

    # L6: \x0b (VT) and \x0c (FF) are rejected alongside \r and \n.
    for bad_ws in ("\x0b", "\x0c"):
        with pytest.raises(ValueError):
            km_exec.validate_commander_subcommand_argv(
                ["ls", f"foo{bad_ws}--config=/tmp/evil.json"]
            )

    # L3: _time_range validates allowed_from_time / allowed_to_time.
    assert _time_range({"allowed_from_time": "09:00", "allowed_to_time": "17:00"}) == "09:00-17:00"
    for bad_time in ("-09:00", "\u200b-09:00", "09:00 --config", "09:00\n17:00"):
        with pytest.raises(ValueError):
            _time_range({"allowed_from_time": bad_time, "allowed_to_time": "17:00"})
        with pytest.raises(ValueError):
            _time_range({"allowed_from_time": "09:00", "allowed_to_time": bad_time})

    # L5: compliance alert name routed through reject_leading_dash (catches invisible '-' & newlines).
    handler = ComplianceHandler(run_cmd=lambda _argv: "42", apply_manifest_path=None)
    for bad_name in (
        "\u200b--config=/tmp/evil.json",
        "alert\n--config",
        "alert\x0b--config",
        "alert\x0c--config",
        "alert\u0085--config",
        "alert\u2028--config",
        "alert\u2029--config",
    ):
        plan = build_plan(
            "ev",
            [
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="ev.1",
                    resource_type="evidence_export_schedule",
                    title="Stream",
                    after={"title": bad_name, "webhook_url": "https://siem.example.test/hook"},
                )
            ],
            ["ev.1"],
        )
        with pytest.raises(CapabilityError, match="alert name"):
            handler.apply_evidence_stream_plan(plan, dry_run=False)
