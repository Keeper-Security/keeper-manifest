"""Tests for the shared environment-export variable name boundary."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

import keeper_manifest.cli.cmd_env as cmd_env
from keeper_manifest.cli.main import main
from keeper_manifest.core.env_export import (
    BLOCKED_EXPORT_ENV_NAMES,
    BLOCKED_EXPORT_ENV_PREFIXES,
    validate_export_var_name,
)
from keeper_manifest.migrate.rewriter import apply_plan, load_rewrite_plan_sha256
from keeper_manifest.migrate.scanner import CredentialCandidate
from keeper_manifest.migrate.transformers.dotenv import DotenvTransformer, _render_ksm_env_sh
from keeper_manifest.migrate.transformers.shell import ShellTransformer

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX shell and scripts")

_UID = "AbCdEfGhIjKlMnOpQrStUv"

_REQUIRED_BLOCKED_NAMES = (
    "PATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "CDPATH",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "FPATH",
    "MAIL",
    "GLOBIGNORE",
    "CLASSPATH",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "GIT_TEMPLATE_DIR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "SUDO_ASKPASS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "NODE_OPTIONS",
    "KUBECONFIG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "GPG_TTY",
    "GNUPGHOME",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "COMPOSE_FILE",
    "COMPOSE_PATH_SEPARATOR",
    "COMPOSE_PROJECT_NAME",
    "COMPOSE_PROFILES",
    "COMPOSE_ENV_FILES",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "DOCKER_API_VERSION",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "MORE",
    "LESS",
    "LESSOPEN",
    "LESSCLOSE",
    "LV",
    "MANPAGER",
    "DELTA_PAGER",
    "BAT_PAGER",
    "GH_PAGER",
    "GH_EDITOR",
    "GH_BROWSER",
    "BROWSER",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_CONFIG_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONINSPECT",
    "PYTHONOPT",
    "PERL5OPT",
    "RUBYOPT",
)

_REQUIRED_BLOCKED_PREFIX_SAMPLES = (
    "LD_CUSTOM",
    "DYLD_CUSTOM",
    "BASH_FUNC_ls",
    "TF_CLI_ARGS",
    "TF_CLI_ARGS_apply",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_GLOBAL",
    "GIT_SSH_VARIANT",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_DIFF_OPTS",
    "GIT_TRACE",
    "GIT_TRACE_PACKET",
    "GIT_ATTR_SOURCE",
    "GIT_PROXY_COMMAND",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_OBJECT_DIRECTORY",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "DOCKER_BUILDKIT",
    "COMPOSE_HTTP_TIMEOUT",
    "PYTHONWARNINGS",
    "PERL5LIB",
    "RUBYLIB",
    "NODE_EXTRA_CA_CERTS",
    "NPM_CONFIG_PREFIX",
    "PIP_INDEX_URL",
    "UV_INDEX_URL",
    "CARGO_TARGET_DIR",
    "RUSTFLAGS",
    "GRADLE_OPTS",
    "MAVEN_OPTS",
)

_BENIGN_APP_VARS = (
    "APP_API_TOKEN",
    "DATABASE_URL",
    "STRIPE_SECRET_KEY",
    "REDIS_PASSWORD",
    "Mixed_Case_123",
    "_INTERNAL_APP_TOKEN",
    "GITHUB_TOKEN",
    "CORE_API_KEY",
)


def _write_env_manifest(path: Path, var_name: str) -> None:
    path.write_text(
        f"""\
schema: keeper-vault.v1
records:
  - uid_ref: app
    type: login
    title: App
    fields:
      - type: password
        env_var: {var_name}
        password_ksm_ref: {_UID}:password
""",
        encoding="utf-8",
    )


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(stat.S_IRWXU)


@pytest.mark.parametrize("var_name", _REQUIRED_BLOCKED_NAMES)
def test_validate_export_var_name_blocks_required_exact_names(var_name: str) -> None:
    assert var_name in BLOCKED_EXPORT_ENV_NAMES
    with pytest.raises(ValueError, match="dangerous environment variable"):
        validate_export_var_name(var_name, context="unit test")
    with pytest.raises(ValueError, match="dangerous environment variable"):
        validate_export_var_name(var_name.lower(), context="unit test")


@pytest.mark.parametrize("var_name", _REQUIRED_BLOCKED_PREFIX_SAMPLES)
def test_validate_export_var_name_blocks_required_prefixes(var_name: str) -> None:
    assert any(var_name.startswith(prefix) for prefix in BLOCKED_EXPORT_ENV_PREFIXES)
    with pytest.raises(ValueError, match="dangerous environment variable"):
        validate_export_var_name(var_name, context="unit test")
    with pytest.raises(ValueError, match="dangerous environment variable"):
        validate_export_var_name(var_name.lower(), context="unit test")


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "1INVALID",
        "FOO BAR",
        "FOO;id",
        "FOO=bar",
        "FOO\nBAR",
        "FOO\x00BAR",
        "PATH\u200b",
        "ＰＡＴＨ",
        "РАТН",
        "GIT_CONFIG\u00a0COUNT",
        "FOO-BAR",
        "BASH_FUNC_foo%%",
    ],
)
def test_validate_export_var_name_rejects_non_posix_and_unicode_lookalikes(bad_name: str) -> None:
    with pytest.raises(ValueError, match="invalid environment variable"):
        validate_export_var_name(bad_name, context="unit test")


def test_validate_export_var_name_rejects_non_string() -> None:
    with pytest.raises(ValueError, match="invalid environment variable"):
        validate_export_var_name(None, context="unit test")  # type: ignore[arg-type]


@pytest.mark.parametrize("var_name", _BENIGN_APP_VARS)
def test_validate_export_var_name_allows_benign_app_vars(var_name: str) -> None:
    assert validate_export_var_name(var_name, context="unit test") == var_name


@pytest.mark.parametrize(
    "raw_var",
    [
        "ＰＡＴＨ",
        "ｇｉｔ＿ｃｏｎｆｉｇ＿ｇｌｏｂａｌ",
        "РАТН",
        "PATH\u200b",
        " APP_API_TOKEN ",
    ],
)
def test_cmd_env_and_compose_reject_non_ascii_and_padded_env_var_in_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_var: str
) -> None:
    manifest = tmp_path / "unicode-env.yaml"
    manifest.write_text(
        json.dumps(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid_ref": "app",
                        "type": "login",
                        "title": "App",
                        "fields": [
                            {
                                "type": "password",
                                "env_var": raw_var,
                                "password_ksm_ref": f"{_UID}:password",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    called: list[str] = []
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda n: called.append(n) or "secret")

    env_res = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--export", "--reveal"],
    )
    assert env_res.exit_code != 0
    assert called == []

    compose_out = tmp_path / "out.yml"
    compose_res = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "generate-compose",
            "--manifest",
            str(manifest),
            "--reveal",
            "--output",
            str(compose_out),
        ],
    )
    assert compose_res.exit_code != 0
    assert not compose_out.exists()
    assert not (tmp_path / "inject-secrets.sh").exists()


@pytest.mark.parametrize("raw_name", ["ＰＡＴＨ", "ｇｉｔ＿ｃｏｎｆｉｇ＿ｇｌｏｂａｌ"])
def test_cmd_env_normalises_nfkc_before_blocking_name_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_name: str
) -> None:
    manifest = tmp_path / "unicode-name.json"
    manifest.write_text(
        json.dumps(
            {
                "version": "1",
                "name": "nfkc-check",
                "env": [{"name": raw_name, "password_ksm_ref": f"{_UID}:password"}],
            }
        ),
        encoding="utf-8",
    )
    called: list[str] = []
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda n: called.append(n) or "secret")

    env_res = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--export", "--reveal"],
    )
    assert env_res.exit_code != 0
    assert "dangerous environment variable" in env_res.output
    assert called == []


@posix_only
def test_git_fsmonitor_canary_fires_without_boundary_and_is_blocked_across_surfaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    canary = tmp_path / "fsmonitor-fired"
    hook = tmp_path / "hook.sh"
    _write_executable(hook, f"#!/bin/sh\ntouch {canary}\nexit 0\n")

    # Control: confirm the real /bin/sh eval + git core.fsmonitor attack path executes.
    control_exports = (
        "export GIT_CONFIG_COUNT=1\n"
        "export GIT_CONFIG_KEY_0=core.fsmonitor\n"
        f"export GIT_CONFIG_VALUE_0={hook}\n"
    )
    subprocess.run(
        ["/bin/sh", "-c", 'eval "$1"; git -C "$2" status --short', "_", control_exports, str(repo)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert canary.exists()
    canary.unlink()

    # Every export surface must refuse GIT_CONFIG_COUNT/KEY_0/VALUE_0 before resolution or write.
    manifest = tmp_path / "git-hijack.yaml"
    _write_env_manifest(manifest, "GIT_CONFIG_VALUE_0")

    called: list[str] = []

    def _forbid_resolve(notation: str) -> str:
        called.append(notation)
        raise AssertionError("secret resolution must not run for blocked var")

    monkeypatch.setattr(cmd_env, "resolve_ksm_value", _forbid_resolve)
    env_res = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--export", "--reveal"],
    )
    assert env_res.exit_code != 0
    assert "dangerous environment variable" in env_res.output
    assert called == []
    assert not canary.exists()

    compose_out = tmp_path / "docker-compose.override.yml"
    compose_res = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "generate-compose",
            "--manifest",
            str(manifest),
            "--reveal",
            "--output",
            str(compose_out),
        ],
    )
    assert compose_res.exit_code != 0
    assert "dangerous environment variable" in compose_res.output
    assert not compose_out.exists()
    assert not (tmp_path / "inject-secrets.sh").exists()
    assert not canary.exists()


@posix_only
def test_git_pager_canary_fires_without_boundary_and_is_blocked_before_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pty

    repo = tmp_path / "pager-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    tracked = repo / "note.txt"
    tracked.write_text("before\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "note.txt"],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
        check=True,
    )
    tracked.write_text("after\n", encoding="utf-8")

    canary = tmp_path / "pager-fired"
    pager = tmp_path / "pager.sh"
    _write_executable(pager, f"#!/bin/sh\ntouch {canary}\ncat >/dev/null\nexit 0\n")

    # Control: confirm real git diff on a PTY executes GIT_PAGER.
    master_fd, slave_fd = pty.openpty()
    try:
        subprocess.run(
            [
                "/bin/sh",
                "-c",
                'export GIT_PAGER="$1"; git -C "$2" diff',
                "_",
                str(pager),
                str(repo),
            ],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            check=True,
        )
    finally:
        os.close(master_fd)
        os.close(slave_fd)
    assert canary.exists()
    canary.unlink()

    manifest = tmp_path / "git-pager.yaml"
    _write_env_manifest(manifest, "GIT_PAGER")
    called: list[str] = []

    def _forbid_resolve(notation: str) -> str:
        called.append(notation)
        raise AssertionError("secret resolution must not run for GIT_PAGER")

    monkeypatch.setattr(cmd_env, "resolve_ksm_value", _forbid_resolve)
    env_res = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--export", "--reveal"],
    )
    assert env_res.exit_code != 0
    assert "dangerous environment variable" in env_res.output
    assert called == []
    assert not canary.exists()

    compose_out = tmp_path / "pager-compose.yml"
    compose_res = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "generate-compose",
            "--manifest",
            str(manifest),
            "--reveal",
            "--output",
            str(compose_out),
        ],
    )
    assert compose_res.exit_code != 0
    assert "dangerous environment variable" in compose_res.output
    assert not compose_out.exists()
    assert not (tmp_path / "inject-secrets.sh").exists()

    with pytest.raises(ValueError, match="dangerous environment variable"):
        _render_ksm_env_sh(["GIT_PAGER"], ["vault.migrated.git-pager"])


@posix_only
def test_cmd_env_export_reveal_allows_benign_var_and_quotes_for_sh_eval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "safe.yaml"
    _write_env_manifest(manifest, "APP_API_TOKEN")
    canary = tmp_path / "eval-canary"
    secret = f"val'$(touch {canary});echo"
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda _notation: secret)

    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--export", "--reveal"],
    )
    assert result.exit_code == 0, result.output
    export_lines = [line for line in result.output.splitlines() if line.startswith("export ")]
    assert len(export_lines) == 1
    out = subprocess.run(
        ["/bin/sh", "-c", 'eval "$1"; printf "%s" "$APP_API_TOKEN"', "_", export_lines[0]],
        check=True,
        capture_output=True,
        text=True,
    )
    assert out.stdout == secret
    assert not canary.exists()


@posix_only
def test_generate_compose_reveal_blocks_dangerous_and_runs_benign_with_stubs(
    tmp_path: Path,
) -> None:
    bad_manifest = tmp_path / "bad.yaml"
    _write_env_manifest(bad_manifest, "DOCKER_HOST")
    bad_out = tmp_path / "bad-compose.yml"
    bad_res = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "generate-compose",
            "--manifest",
            str(bad_manifest),
            "--reveal",
            "--output",
            str(bad_out),
        ],
    )
    assert bad_res.exit_code != 0
    assert "dangerous environment variable" in bad_res.output
    assert not bad_out.exists()
    assert not (tmp_path / "inject-secrets.sh").exists()

    good_manifest = tmp_path / "good.yaml"
    _write_env_manifest(good_manifest, "STRIPE_SECRET_KEY")
    good_dir = tmp_path / "good"
    good_dir.mkdir()
    good_out = good_dir / "docker-compose.override.yml"
    good_res = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "generate-compose",
            "--manifest",
            str(good_manifest),
            "--reveal",
            "--output",
            str(good_out),
        ],
    )
    assert good_res.exit_code == 0, good_res.output
    script = good_dir / "inject-secrets.sh"
    assert script.is_file()

    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    docker_log = tmp_path / "docker.log"
    _write_executable(
        stub_bin / "keeper-manifest",
        "#!/bin/sh\nprintf 'export STRIPE_SECRET_KEY=synthetic_ok\\n'\n",
    )
    _write_executable(
        stub_bin / "docker",
        f'#!/bin/sh\nprintf "%s|%s\\n" "$*" "$STRIPE_SECRET_KEY" > {docker_log}\n',
    )
    env = {"PATH": f"{stub_bin}:/usr/bin:/bin"}
    proc = subprocess.run(
        ["bash", str(script), "-d"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert docker_log.read_text(encoding="utf-8").strip() == "compose up -d|synthetic_ok"


def test_dotenv_and_shell_transformers_reject_dangerous_vars_before_render(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "APP_API_TOKEN=synthetic_secret_123456\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    sh_file = tmp_path / "run.sh"
    sh_file.write_text("export PATH=synthetic_secret_123456\n", encoding="utf-8")

    bad_env_cand = CredentialCandidate(
        file=env_file,
        line_number=1,
        key_name="APP_API_TOKEN",
        value_preview="syn***",
        confidence=0.95,
        pattern_type="env_var",
        file_type="dotenv",
        context="APP_API_TOKEN=***",
        severity="HIGH",
        suggested_uid_ref="vault.migrated.app-token",
        suggested_env_var="GIT_CONFIG_COUNT",
    )
    with pytest.raises(ValueError, match="dangerous environment variable"):
        DotenvTransformer().build_file_plan(env_file, [bad_env_cand], {}, {}, tmp_path)

    bad_shell_cand = CredentialCandidate(
        file=sh_file,
        line_number=1,
        key_name="PATH",
        value_preview="syn***",
        confidence=0.95,
        pattern_type="env_var",
        file_type="shell",
        context="PATH=***",
        severity="HIGH",
        suggested_uid_ref="vault.migrated.safe-token",
        suggested_env_var="SAFE_API_TOKEN",
    )
    with pytest.raises(ValueError, match="dangerous environment variable"):
        ShellTransformer().build_file_plan(sh_file, [bad_shell_cand], {}, {}, tmp_path)

    with pytest.raises(ValueError, match="dangerous environment variable"):
        _render_ksm_env_sh(["NODE_OPTIONS"], ["vault.migrated.node-options"])


def test_ksm_env_sh_rejects_paste_uid_here_without_resolving(tmp_path: Path) -> None:
    script_text = _render_ksm_env_sh(["APP_API_TOKEN"], ["vault.migrated.app-token"])
    assert "python3 -I -" in script_text
    assert 'uid == "PASTE_UID_HERE"' in script_text

    py_body = script_text.split("<<'KEEPER_MANIFEST_PY'\n", 1)[1].split("\nKEEPER_MANIFEST_PY", 1)[
        0
    ]
    uid_map = tmp_path / "uid-map.yaml"
    uid_map.write_text("vault.migrated.app-token: PASTE_UID_HERE\n", encoding="utf-8")

    stub_root = tmp_path / "stubs"
    km = stub_root / "keeper_manifest"
    (km / "core" / "boundaries").mkdir(parents=True)
    (km / "migrate").mkdir()
    for pkg in (km, km / "core", km / "core" / "boundaries", km / "migrate"):
        (pkg / "__init__.py").write_text("", encoding="utf-8")
    (km / "core" / "boundaries" / "env_export.py").write_text(
        "import shlex\n"
        "def render_posix_export_line(name, value, *, context='env export'):\n"
        "    return f'export {name}={shlex.quote(value)}'\n",
        encoding="utf-8",
    )
    (km / "core" / "credential_refs.py").write_text(
        "class KsmRef:\n"
        "    def __init__(self, uid): self.uid = uid\n"
        "class CredentialResolver:\n"
        "    def __init__(self, ksm_config_path=None): pass\n"
        "    def resolve(self, ref):\n"
        "        raise AssertionError('resolver must not run on PASTE_UID_HERE')\n",
        encoding="utf-8",
    )
    (km / "migrate" / "rewriter.py").write_text(
        "def load_uid_map(path): return {'vault.migrated.app-token': 'PASTE_UID_HERE'}\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "sys.argv = ['-', sys.argv[2]]; "
                "exec(compile(sys.stdin.read(), '<stdin>', 'exec'))"
            ),
            str(stub_root),
            str(uid_map),
        ],
        input=py_body,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "KSM credential loading failed" in proc.stderr


def test_migrate_plan_from_keeper_ss_and_apply_on_dotenv_and_shell(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / ".env").write_text(
        "APP_API_TOKEN=synthetic_env_token_123456\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    (src / "start.sh").write_text(
        'export REDIS_PASSWORD="synthetic_redis_password_123456"\n',  # pragma: allowlist secret
        encoding="utf-8",  # pragma: allowlist secret
    )

    # Blocked finding must fail cleanly before emitting ksm-env.sh.
    bad_findings = tmp_path / "bad-ss.json"
    bad_findings.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": ".env",
                        "line": 1,
                        "key": "APP_API_TOKEN",
                        "suggested_env_var": "GIT_CONFIG_VALUE_0",
                        "suggested_uid_ref": "vault.migrated.bad",
                        "severity": "HIGH",
                        "confidence": 0.99,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    bad_out = tmp_path / "bad-plan"
    bad_res = CliRunner().invoke(
        main,
        [
            "migrate",
            "plan",
            str(src),
            "--from-keeper-ss",
            str(bad_findings),
            "--output",
            str(bad_out),
        ],
    )
    assert bad_res.exit_code != 0
    assert "dangerous environment variable" in bad_res.output
    assert not (bad_out / "ksm-env.sh").exists()

    # Benign findings plan and apply cleanly on both .env and .sh.
    good_findings = tmp_path / "good-ss.json"
    good_findings.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": ".env",
                        "line": 1,
                        "key": "APP_API_TOKEN",
                        "suggested_env_var": "APP_API_TOKEN",
                        "suggested_uid_ref": "vault.migrated.app-api-token",
                        "severity": "HIGH",
                        "confidence": 0.99,
                    },
                    {
                        "file": "start.sh",
                        "line": 1,
                        "key": "REDIS_PASSWORD",
                        "suggested_env_var": "REDIS_PASSWORD",
                        "suggested_uid_ref": "vault.migrated.redis-password",
                        "severity": "HIGH",
                        "confidence": 0.99,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    good_out = tmp_path / "good-plan"
    plan_res = CliRunner().invoke(
        main,
        [
            "migrate",
            "plan",
            str(src),
            "--from-keeper-ss",
            str(good_findings),
            "--output",
            str(good_out),
        ],
    )
    assert plan_res.exit_code == 0, plan_res.output
    helper_text = (good_out / "ksm-env.sh").read_text(encoding="utf-8")
    assert "APP_API_TOKEN" in helper_text
    assert "REDIS_PASSWORD" in helper_text
    assert 'uid == "PASTE_UID_HERE"' in helper_text

    apply_res = CliRunner().invoke(
        main,
        [
            "migrate",
            "apply",
            str(good_out),
            "--project-root",
            str(src),
            "--expected-plan-sha256",
            load_rewrite_plan_sha256(good_out),
            "--no-dry-run",
        ],
    )
    assert apply_res.exit_code == 0, apply_res.output
    assert "KSM-managed: vault.migrated.app-api-token" in (src / ".env").read_text(encoding="utf-8")
    assert "REDIS_PASSWORD" in (src / "start.sh").read_text(encoding="utf-8")
    assert (src / "ksm-env.sh").is_file()

    # Tampered rewrite-plan.json with a dangerous var name in ksm-env.sh must fail on apply_plan.
    plan_json_path = good_out / "rewrite-plan.json"
    plan_data = json.loads(plan_json_path.read_text(encoding="utf-8"))
    tampered_helper = helper_text.replace("APP_API_TOKEN", "GIT_CONFIG_COUNT")
    plan_data["file_plans"][0]["extra_files"]["ksm-env.sh"] = tampered_helper
    plan_json_path.write_text(json.dumps(plan_data), encoding="utf-8")
    with pytest.raises(ValueError, match="dangerous environment variable"):
        apply_plan(good_out, project_root=src, dry_run=False)
