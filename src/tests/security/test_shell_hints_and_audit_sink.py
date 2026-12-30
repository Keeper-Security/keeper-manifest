"""Regression tests for copyable shell command hints and audit-sink parent pinning."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

import keeper_manifest.cli._run.audit as run_audit
import keeper_manifest.cli.cmd_ksm_ref as cmd_ksm_ref
import keeper_manifest.cli.cmd_migrate as cmd_migrate
from keeper_manifest.cli._run.audit import AuditSinkError, build_audit_record, write_audit_record
from keeper_manifest.core.safe_text import (
    markdown_code_fence,
    safe_shell_arg,
    safe_shell_command_hint,
)
from keeper_manifest.migrate.plan import MigrationPlan, _render_guide


def _make_stub_env(tmp_path: Path) -> tuple[dict[str, str], Path]:
    """Install a local no-op ``keeper-manifest`` stub first on PATH."""
    bin_dir = tmp_path / "stub-bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "keeper-manifest"
    stub.write_text(
        f"#!{sys.executable}\nimport json, sys\nprint('STUB_ARGV=' + json.dumps(sys.argv[1:]))\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    return env, stub


def _run_hint_in_sh(
    command: str, env: dict[str, str]
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    proc = subprocess.run(
        ["/bin/sh", "-c", command],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    argv: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("STUB_ARGV="):
            argv = json.loads(line.removeprefix("STUB_ARGV="))
            break
    return proc, argv


def _wide_console() -> Console:
    return Console(width=400, force_terminal=False, color_system=None)


# ── Unit tests for shared shell-hint helpers ──────────────────────────────────


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes /bin/sh roundtrip for POSIX shell hints",
)
@pytest.mark.parametrize(
    ("raw", "is_path", "expected_arg"),
    [
        ("examples/app", True, "examples/app"),
        ("config;printf INJECTED;#.env", True, "config;printf INJECTED;#.env"),
        ("dir with spaces/it's $(id) `id` *.env", True, "dir with spaces/it's $(id) `id` *.env"),
        ("-leading-dash.yaml", True, "./-leading-dash.yaml"),
        ("--output", False, "--output"),
    ],
)
def test_safe_shell_command_hint_posix_roundtrip(
    tmp_path: Path, raw: str, is_path: bool, expected_arg: str
) -> None:
    hint = safe_shell_command_hint(
        ["keeper-manifest", "tool", raw],
        surface="plain",
        path_indices=frozenset({2}) if is_path else frozenset(),
        shell="posix",
    )
    assert hint is not None
    env, _ = _make_stub_env(tmp_path)
    proc, argv = _run_hint_in_sh(hint, env)
    assert proc.returncode == 0
    assert "INJECTED" not in proc.stdout.replace(expected_arg, "")
    assert argv == ["tool", expected_arg]


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "foo\nprintf INJECTED",
        "foo\rbar",
        "foo\tbar",
        "foo\x00bar",
        "foo\x1b[31mbar",
        "foo\u202ebar",
        "foo\u2028bar",
    ],
)
def test_safe_shell_arg_rejects_unrepresentable_chars(bad: str) -> None:
    assert safe_shell_arg(bad, shell="posix") is None
    assert safe_shell_command_hint(["keeper-manifest", bad], shell="posix") is None


def test_safe_shell_command_hint_escapes_rich_markup() -> None:
    hint = safe_shell_command_hint(
        ["keeper-manifest", "ksm-ref", "inject", "[red]pwn[/red].yaml"],
        surface="terminal",
        path_indices=frozenset({3}),
        shell="posix",
    )
    assert hint is not None
    console = _wide_console()
    with console.capture() as capture:
        console.print(f"[cyan]{hint}[/cyan]", soft_wrap=True)
    rendered = capture.get().strip()
    assert "'[red]pwn[/red].yaml'" in rendered


def test_safe_shell_command_hint_windows_quoting_and_rejection() -> None:
    benign = safe_shell_command_hint(
        ["keeper-manifest", "migrate", "plan", r"C:\My App\config.env"],
        surface="plain",
        path_indices=frozenset({3}),
        shell="windows",
    )
    assert benign == r'keeper-manifest migrate plan "C:\My App\config.env"'

    for hostile in (
        r"C:\app\%PATH%.env",
        r"C:\app\a&echo INJECTED.env",
        r"C:\app\a|calc.env",
        r"C:\app\a^b.env",
        r"C:\app\a;b.env",
        r'C:\app\a"b.env',
        r"C:\app\a!VAR!.env",
    ):
        assert (
            safe_shell_command_hint(
                ["keeper-manifest", "migrate", "plan", hostile],
                surface="plain",
                path_indices=frozenset({3}),
                shell="windows",
            )
            is None
        )


def test_markdown_code_fence_expands_for_backticks() -> None:
    cmd = "keeper-manifest migrate inject-sdk '/tmp/a```b/'"
    block = markdown_code_fence(cmd, lang="bash")
    assert block.startswith("````bash\n")
    assert block.endswith("\n````")
    assert cmd in block


# ── End-to-end CLI copy-command hint tests ────────────────────────────────────


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: tests POSIX shell hints via /bin/sh and POSIX filename chars",
)
@pytest.mark.parametrize(
    ("filename", "expected_name"),
    [
        ("normal.env", "normal.env"),
        ("config;printf INJECTED;#.env", "config;printf INJECTED;#.env"),
        ("has spaces $(printf INJECTED) 'q'.env", "has spaces $(printf INJECTED) 'q'.env"),
        ("tick`printf INJECTED`.env", "tick`printf INJECTED`.env"),
        ("glob*?[a].env", "glob*?[a].env"),
        ("-dash.env", "./-dash.env"),
        ("[red]markup.env", "[red]markup.env"),
    ],
)
def test_migrate_scan_next_step_is_shell_safe_and_preserves_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str, expected_name: str
) -> None:
    target = tmp_path / filename
    target.write_text(
        "API_KEY=" + "sk_" + "live_syntheticTestValue1234567890\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    env, _ = _make_stub_env(tmp_path)

    console = _wide_console()
    monkeypatch.setattr(cmd_migrate, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(cmd_migrate.migrate_group, ["scan", str(target), "--format", "text"])

    assert result.exit_code == 2
    output = capture.get()
    next_lines = [line for line in output.splitlines() if line.startswith("Next step: ")]
    assert len(next_lines) == 1
    suggested = next_lines[0].removeprefix("Next step: ").strip()

    proc, argv = _run_hint_in_sh(suggested, env)
    assert proc.returncode == 0
    assert proc.stdout.strip().startswith("STUB_ARGV=")
    assert len(proc.stdout.strip().splitlines()) == 1
    assert argv[:3] == ["migrate", "plan", str(target)]
    assert argv[3:] == ["--output", "./ksm-migration/"]
    assert expected_name.lstrip("./") in argv[2]


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: newline in filename is forbidden on Windows NTFS",
)
def test_migrate_scan_omits_command_for_newline_filename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "bad\nprintf INJECTED;.env"
    target.write_text(
        "API_KEY=" + "sk_" + "live_syntheticTestValue1234567890\n",  # pragma: allowlist secret
        encoding="utf-8",
    )

    console = _wide_console()
    monkeypatch.setattr(cmd_migrate, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(cmd_migrate.migrate_group, ["scan", str(target), "--format", "text"])

    assert result.exit_code == 2
    output = capture.get()
    assert "Next step: run keeper-manifest migrate plan manually" in output
    assert "omitted because it contains characters" in output
    assert "Next step: keeper-manifest" not in output


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes POSIX next-step hints via /bin/sh",
)
def test_migrate_plan_next_steps_are_shell_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "app"
    src.mkdir()
    (src / ".env").write_text(
        "API_KEY=" + "sk_" + "live_syntheticTestValue1234567890\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    out_dir = tmp_path / "out;printf INJECTED;#[red]x"
    env, _ = _make_stub_env(tmp_path)

    console = _wide_console()
    monkeypatch.setattr(cmd_migrate, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(
            cmd_migrate.migrate_group,
            ["plan", str(src), "--output", str(out_dir)],
        )

    assert result.exit_code == 0, result.output
    output = capture.get()
    step_lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip().startswith(("2. ", "2b. ", "3. "))
    ]
    assert len(step_lines) >= 2
    for line in step_lines:
        # Strip leading step number and optional trailing "(optional: ...)" annotation.
        cmd_part = line.split(". ", 1)[1].split("  (optional:", 1)[0].strip()
        proc, argv = _run_hint_in_sh(cmd_part, env)
        assert proc.returncode == 0
        assert len(proc.stdout.strip().splitlines()) == 1
        assert argv[0] in {"apply", "migrate"}


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes POSIX next-step hints via /bin/sh",
)
@pytest.mark.parametrize(
    ("filename", "expected_arg"),
    [
        ("manifest.yaml", "manifest.yaml"),
        ("config;printf INJECTED;#.yaml", "config;printf INJECTED;#.yaml"),
        ("it's a manifest.yaml", "it's a manifest.yaml"),
        ("a$(printf INJECTED)b.yaml", "a$(printf INJECTED)b.yaml"),
        ("-flag.yaml", "./-flag.yaml"),
        ("[red]x.yaml", "[red]x.yaml"),
    ],
)
def test_ksm_ref_scan_next_step_is_shell_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str, expected_arg: str
) -> None:
    manifest = tmp_path / filename
    manifest.write_text(
        textwrap.dedent("""\
            schema: keeper-vault.v1
            records:
              - uid_ref: rec.empty
                type: login
                title: Synthetic Empty
                password: ""
        """),
        encoding="utf-8",
    )
    env, _ = _make_stub_env(tmp_path)

    console = _wide_console()
    monkeypatch.setattr(cmd_ksm_ref, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(cmd_ksm_ref.ksm_ref_group, ["scan", str(manifest)])

    assert result.exit_code == 0, result.output
    next_lines = [line for line in capture.get().splitlines() if line.startswith("Next step: ")]
    assert len(next_lines) == 1
    suggested = next_lines[0].removeprefix("Next step: ").strip()

    proc, argv = _run_hint_in_sh(suggested, env)
    assert proc.returncode == 0
    assert len(proc.stdout.strip().splitlines()) == 1
    assert argv == ["ksm-ref", "inject", expected_arg, "--interactive"]


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: newline in filename is forbidden on Windows NTFS",
)
def test_ksm_ref_scan_omits_command_for_newline_filename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "bad\nprintf INJECTED;.yaml"
    manifest.write_text(
        textwrap.dedent("""\
            schema: keeper-vault.v1
            records:
              - uid_ref: rec.empty
                type: login
                title: Synthetic Empty
                password: ""
        """),
        encoding="utf-8",
    )
    console = _wide_console()
    monkeypatch.setattr(cmd_ksm_ref, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(cmd_ksm_ref.ksm_ref_group, ["scan", str(manifest)])

    assert result.exit_code == 0, result.output
    output = capture.get()
    assert "Next step: run keeper-manifest ksm-ref inject manually" in output
    assert "omitted because it contains characters" in output
    assert "Next step: keeper-manifest" not in output


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes POSIX verify hint via /bin/sh",
)
def test_ksm_ref_inject_verify_hint_is_shell_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "in.yaml"
    manifest.write_text(
        textwrap.dedent("""\
            schema: keeper-vault.v1
            records:
              - uid_ref: rec.empty
                type: login
                title: Synthetic Empty
                password: ""
        """),
        encoding="utf-8",
    )
    out_path = tmp_path / "out;printf INJECTED;#.yaml"
    env, _ = _make_stub_env(tmp_path)

    console = _wide_console()
    monkeypatch.setattr(cmd_ksm_ref, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(
            cmd_ksm_ref.ksm_ref_group,
            [
                "inject",
                str(manifest),
                "--uid-ref",
                "rec.empty",
                "--ksm-uid",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "--output",
                str(out_path),
            ],
        )

    assert result.exit_code == 0, result.output
    verify_lines = [line for line in capture.get().splitlines() if line.startswith("Verify with: ")]
    assert len(verify_lines) == 1
    suggested = verify_lines[0].removeprefix("Verify with: ").strip()

    proc, argv = _run_hint_in_sh(suggested, env)
    assert proc.returncode == 0
    assert len(proc.stdout.strip().splitlines()) == 1
    assert argv == ["ksm-ref", "scan", str(out_path)]


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes POSIX inject-sdk hint via /bin/sh",
)
@pytest.mark.parametrize(
    ("source_root", "expected_arg"),
    [
        ("/tmp/ordinary-app", "/tmp/ordinary-app/"),
        ("/tmp/dir;printf INJECTED;#", "/tmp/dir;printf INJECTED;#/"),
        ("/tmp/a```b", "/tmp/a```b/"),
        ("-relative-dir", "./-relative-dir/"),
    ],
)
def test_migration_guide_inject_sdk_line_is_shell_safe(
    tmp_path: Path, source_root: str, expected_arg: str
) -> None:
    plan = MigrationPlan(
        source_root=Path(source_root),
        candidates=[],
        file_plans=[],
        vault_manifest={},
        uid_map={},
        env_var_map={},
        vault_folder_slug="ksm-migrated",
    )
    guide = _render_guide(plan)
    assert guide.startswith("# KSM Migration Guide\n")
    cmd_lines = [
        line for line in guide.splitlines() if line.startswith("keeper-manifest migrate inject-sdk")
    ]
    assert len(cmd_lines) == 1
    env, _ = _make_stub_env(tmp_path)
    proc, argv = _run_hint_in_sh(cmd_lines[0], env)
    assert proc.returncode == 0
    assert len(proc.stdout.strip().splitlines()) == 1
    assert argv == ["migrate", "inject-sdk", expected_arg]


def test_migration_guide_omits_command_for_control_char_source_root() -> None:
    plan = MigrationPlan(
        source_root=Path("/tmp/bad\nprintf INJECTED;#"),
        candidates=[],
        file_plans=[],
        vault_manifest={},
        uid_map={},
        env_var_map={},
        vault_folder_slug="ksm-migrated",
    )
    guide = _render_guide(plan)
    assert "omitted because the source path contains characters" in guide
    assert "printf INJECTED" not in guide


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: newline in filename is forbidden on Windows NTFS",
)
def test_migration_guide_escapes_hostile_dotenv_and_python_filenames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    hostile_env_name = ".env.foo`\n\n```bash\nprintf INJECTED_ENV\n````\n"
    hostile_py_name = "app`\n\n```bash\nprintf INJECTED_PY\n````.py"
    normal_env_name = ".env.prod"
    (src / hostile_env_name).write_text(
        "API_KEY=" + "sk_" + "live_syntheticTestValue1234567890\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    (src / hostile_py_name).write_text(
        'PASSWORD = "syntheticTestPasswordValue12345"\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    (src / normal_env_name).write_text(
        "DB_PASSWORD=syntheticDatabasePasswordValue123\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    out_dir = tmp_path / "out-[red]plan"

    console = _wide_console()
    monkeypatch.setattr(cmd_migrate, "_console", console)
    runner = CliRunner()
    with console.capture() as capture:
        result = runner.invoke(
            cmd_migrate.migrate_group,
            ["plan", str(src), "--output", str(out_dir), "--min-confidence", "0.1"],
        )

    assert result.exit_code == 0, result.output
    # Rich markup in output path header must remain escaped (literal text, not stripped tags).
    assert "out-[red]plan" in capture.get()

    guide = (out_dir / "MIGRATION-GUIDE.md").read_text(encoding="utf-8")
    assert "\n```bash\nprintf INJECTED_ENV\n" not in guide
    assert "\n```bash\nprintf INJECTED_PY\n" not in guide
    assert "  - `.env.prod` (" in guide
    # Every fenced block in the guide must be cleanly balanced and match its opening delimiter.
    in_fence: str | None = None
    fence_langs: list[str] = []
    for line in guide.splitlines():
        if in_fence is None:
            if line.startswith("```"):
                stripped = line.lstrip("`")
                in_fence = line[: len(line) - len(stripped)]
                fence_langs.append(stripped.strip())
        elif line == in_fence:
            in_fence = None
    assert in_fence is None, f"unclosed fence {in_fence!r} in MIGRATION-GUIDE.md"
    assert "python" in fence_langs
    assert fence_langs.count("bash") == 5  # Steps 1, 1b, 2, 3, and 4 (inject-sdk)

    # Machine artifact preserves exact source identity.
    rewrite_plan = (out_dir / "rewrite-plan.json").read_text(encoding="utf-8")
    assert "INJECTED_ENV" in rewrite_plan
    assert "INJECTED_PY" in rewrite_plan


def test_migration_guide_expands_python_fence_for_backtick_manual_step() -> None:
    from keeper_manifest.migrate.plan import FileMigrationPlan  # noqa: PLC0415

    plan = MigrationPlan(
        source_root=Path("/tmp/app"),
        candidates=[],
        file_plans=[
            FileMigrationPlan(
                source_file=Path("/tmp/app/app.py"),
                file_type="python",
                line_rewrites=[],
                sdk_snippet="",
                extra_files={},
                notes=[],
                manual_steps=[
                    "Review helper:\n````\n```bash\nprintf INJECTED_CODE\n```\nprint('ok')"
                ],
            )
        ],
        vault_manifest={},
        uid_map={},
        env_var_map={},
        vault_folder_slug="ksm-`folder`\n# heading",
    )
    guide = _render_guide(plan)
    assert "`````python\n" in guide
    assert "\n`````\n" in guide
    assert "\n# heading" not in guide
    assert "  - `` ` ``" not in guide
    in_fence: str | None = None
    for line in guide.splitlines():
        if in_fence is None:
            if line.startswith("```"):
                stripped = line.lstrip("`")
                in_fence = line[: len(line) - len(stripped)]
        elif line == in_fence:
            in_fence = None
    assert in_fence is None


# ── Audit sink symlinked ancestor tests ───────────────────────────────────────


def _sample_record() -> dict[str, object]:
    return build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal="nhi.ci-bot",
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )


def test_audit_sink_refuses_symlinked_parent_and_nested_ancestor(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(outside, target_is_directory=True)

    with pytest.raises(
        AuditSinkError,
        match=r"symlink or junction refused|must not traverse symlink or junction",
    ):
        write_audit_record(_sample_record(), sink=str(alias / "audit.jsonl"))
    assert list(outside.iterdir()) == []

    with pytest.raises(
        AuditSinkError,
        match=r"symlink or junction refused|must not traverse symlink or junction",
    ):
        write_audit_record(_sample_record(), sink=str(alias / "newsub" / "audit.jsonl"))
    assert list(outside.iterdir()) == []


def test_audit_sink_refuses_dangling_symlink_parent_and_symlink_leaf(tmp_path: Path) -> None:
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "does-not-exist", target_is_directory=True)
    with pytest.raises(
        AuditSinkError,
        match=r"symlink or junction refused|must not traverse symlink or junction",
    ):
        write_audit_record(_sample_record(), sink=str(dangling / "audit.jsonl"))

    real_file = tmp_path / "real.jsonl"
    real_file.write_text("", encoding="utf-8")
    leaf_link = tmp_path / "link.jsonl"
    leaf_link.symlink_to(real_file)
    with pytest.raises(AuditSinkError, match="symlink"):
        write_audit_record(_sample_record(), sink=str(leaf_link))
    assert real_file.read_text(encoding="utf-8") == ""


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: checks POSIX chmod 0o777 non-sticky directory mode bits",
)
def test_audit_sink_refuses_non_sticky_world_writable_parent(tmp_path: Path) -> None:
    unsafe_dir = tmp_path / "world_writable"
    unsafe_dir.mkdir(mode=0o700)
    unsafe_dir.chmod(0o777)
    try:
        with pytest.raises(AuditSinkError, match="group/world-writable non-sticky"):
            write_audit_record(_sample_record(), sink=str(unsafe_dir / "audit.jsonl"))
    finally:
        unsafe_dir.chmod(0o700)


def test_audit_sink_fallback_without_dir_fd_refuses_symlink_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(outside, target_is_directory=True)

    monkeypatch.setattr(run_audit, "_SUPPORTS_DIR_FD", False)
    with pytest.raises(AuditSinkError, match="symlink or junction"):
        write_audit_record(_sample_record(), sink=str(alias / "audit.jsonl"))
    assert list(outside.iterdir()) == []

    private = tmp_path / "private"
    sink = private / "audit.jsonl"
    write_audit_record(_sample_record(), sink=str(sink))
    assert len(sink.read_text(encoding="utf-8").splitlines()) == 1


def test_audit_sink_creates_private_nested_dir_and_appends(tmp_path: Path) -> None:
    sink = tmp_path / "nested" / "sub" / "audit.jsonl"
    write_audit_record(_sample_record(), sink=f"file://{sink}")
    write_audit_record(_sample_record(), sink=str(sink))

    lines = sink.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    if os.name != "nt":
        assert stat.S_IMODE(sink.stat().st_mode) == 0o600
        assert stat.S_IMODE(sink.parent.stat().st_mode) == 0o700


def test_cli_run_refuses_symlinked_audit_sink_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli.main import main

    manifest_file = tmp_path / "agent.yaml"
    manifest_file.write_text(
        textwrap.dedent("""\
            schema: ai-token.v1
            name: ci-bot
            version: "1"
            manager: keeper-manifest
            tokens:
              - name: ci-bot
                agent_uid_ref: nhi.ci-bot
                ttl_seconds: 1800
                resources:
                  - uid_ref: rec.build-secrets
                    scope: read
        """),
        encoding="utf-8",
    )
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(outside, target_is_directory=True)

    import keeper_manifest.cli._run.acquire as run_acquire
    import keeper_manifest.cli._run.exec_child as run_exec_child

    exec_calls: list[object] = []
    monkeypatch.setattr(
        run_acquire,
        "_real_acquire",
        lambda **_kw: {
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
        },
    )
    monkeypatch.setattr(
        run_exec_child,
        "exec_child",
        lambda argv, _env, **_kw: exec_calls.append(argv),
    )

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--audit-sink",
            str(alias / "audit.jsonl"),
            "--",
            "echo",
            "never-runs",
        ],
    )
    assert result.exit_code == 5
    assert exec_calls == []
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize(
    "bad_sink",
    [
        "/dev/null",
        "/dev/null/sub",
        "C:/dev/null",
        r"c:\dev\null",
        r"\\?\C:\dev\null",
        r"\\?\dev\null",
        "/dev//null",
        "/dev/./null",
        " /dev/null",
        "/dev/null ",
        "FILE:///dev/null",
    ],
)
def test_audit_sink_windows_dev_null_variants_rejected(
    monkeypatch: pytest.MonkeyPatch, bad_sink: str
) -> None:
    monkeypatch.setattr(run_audit.os, "name", "nt")
    with pytest.raises(AuditSinkError, match="/dev/null"):
        write_audit_record(_sample_record(), sink=bad_sink)
