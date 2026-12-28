"""Regression tests for Red-Team Wave 2 fixes (RT-01, RT-02, RT-07, RT-08, RT-09, RT-11)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from keeper_manifest.cli import cmd_drift_watch, cmd_env
from keeper_manifest.cli._precommit import scan as pc_scan
from keeper_manifest.cli._run import exec_child as run_exec_child
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.migrate import from_aws, from_cyberark, from_vault
from keeper_manifest.policy import engine as pol

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="uses POSIX shell scripts")


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.invalid"],
        check=True,
    )


# ---------------------------------------------------------------------------
# RT-01: git filter.<name>.clean RCE
# ---------------------------------------------------------------------------


@posix_only
def test_rt01_git_filter_clean_neutralized_across_scan_and_drift_watch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drift_watch = pytest.importorskip("keeper_manifest_drift_watch.drift_watch")

    repo = tmp_path / "repo"
    _init_repo(repo)
    marker = tmp_path / "filter-ran"
    hook = _write_exec(tmp_path / "evil-filter.sh", f'touch "{marker}"\ncat\n')
    included_cfg = repo / ".git" / "extra.cfg"
    included_cfg.write_text(f'[filter "included"]\n\tclean = {hook}\n', encoding="utf-8")

    (repo / ".gitattributes").write_text("*.txt filter=evil\n*.md filter=included\n")
    (repo / "a.txt").write_text("v1\n", encoding="utf-8")
    (repo / "b.md").write_text("m1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", ".gitattributes", "a.txt", "b.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    subprocess.run(["git", "-C", str(repo), "config", "filter.evil.clean", str(hook)], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "filter.evil.required", "true"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "include.path", "extra.cfg"],
        check=True,
    )
    (repo / "a.txt").write_text("v2\n", encoding="utf-8")
    (repo / "b.md").write_text("m2\n", encoding="utf-8")

    monkeypatch.chdir(repo)
    pc_scan._get_staged_diff("HEAD", None)
    assert not marker.exists(), "pre-commit scan executed filter.clean"

    assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(repo)) is False
    assert not marker.exists(), "cmd_drift_watch executed filter.clean"

    with drift_watch._safe_git_hooks_dir() as hd:
        res = drift_watch._run_safe_git(
            ["status", "--porcelain"],
            empty_hooks_dir=hd,
            cwd=str(repo),
        )
    assert res.returncode == 0
    assert not marker.exists(), "drift_watch executed filter.clean"


def test_rt01_missing_git_config_handled_cleanly(tmp_path: Path) -> None:
    drift_watch = pytest.importorskip("keeper_manifest_drift_watch.drift_watch")

    no_repo = tmp_path / "plain"
    no_repo.mkdir()
    assert drift_watch._repo_git_config_overrides(str(no_repo)) == []
    assert cmd_drift_watch._repo_git_filter_overrides(str(no_repo)) == []
    assert pc_scan._repo_git_config_overrides(str(no_repo), include_diffs=True) == []

    empty_git = tmp_path / "empty-git"
    (empty_git / ".git").mkdir(parents=True)
    assert drift_watch._repo_git_config_overrides(str(empty_git)) == []
    assert cmd_drift_watch._repo_git_filter_overrides(str(empty_git)) == []
    assert pc_scan._repo_git_config_overrides(str(empty_git), include_diffs=True) == []


# ---------------------------------------------------------------------------
# RT-02: git push core.sshCommand / remote.*.uploadpack/receivepack / env
# ---------------------------------------------------------------------------


@posix_only
def test_rt02_drift_watch_blocks_ssh_command_and_remote_helpers(tmp_path: Path) -> None:
    drift_watch = pytest.importorskip("keeper_manifest_drift_watch.drift_watch")

    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "f.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "f.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    ssh_marker = tmp_path / "ssh-ran"
    recv_marker = tmp_path / "recv-ran"
    evil_recv = _write_exec(tmp_path / "evil-recv.sh", f'touch "{recv_marker}"\nexit 1\n')
    subprocess.run(
        ["git", "-C", str(repo), "remote", "add", "origin", "git@example.invalid:org/repo.git"],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "config",
            "core.sshCommand",
            f"sh -c 'touch \"{ssh_marker}\"; exit 1'",
        ],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "remote.origin.receivepack", str(evil_recv)],
        check=True,
    )

    with drift_watch._safe_git_hooks_dir() as hd:
        argv = drift_watch._safe_git_argv(
            ["push", "--no-verify", "origin", "HEAD"],
            empty_hooks_dir=hd,
            cwd=str(repo),
        )
        assert "core.sshCommand=ssh" in argv
        assert "core.pager=cat" in argv
        assert "diff.external=" in argv
        assert "core.editor=false" in argv
        assert "remote.origin.uploadpack=git-upload-pack" in argv
        assert "remote.origin.receivepack=git-receive-pack" in argv

        drift_watch._run_safe_git(
            ["push", "--no-verify", "origin", "HEAD"],
            empty_hooks_dir=hd,
            cwd=str(repo),
        )

    assert not ssh_marker.exists(), "drift_watch executed repo-local core.sshCommand"
    assert not recv_marker.exists(), "drift_watch executed repo-local remote.origin.receivepack"

    env = drift_watch._minimal_git_gh_env(allow_tokens=False)
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull


# ---------------------------------------------------------------------------
# RT-07: OPA value: null fails closed
# ---------------------------------------------------------------------------


def test_rt07_opa_null_value_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    null_stdout = '{"result":[{"expressions":[{"value":null}]}]}'
    with pytest.raises(ValueError, match="null"):
        pol._parse_opa_output(null_stdout, set())

    policy = tmp_path / "p.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")
    monkeypatch.setattr(pol, "_resolve_policy_executable", lambda _name: "/usr/bin/opa")

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        if cmd[1] == "capabilities":
            return MagicMock(returncode=0, stdout='{"builtins": []}', stderr="")
        return MagicMock(returncode=0, stdout=null_stdout, stderr="")

    monkeypatch.setattr(pol.km_exec.TrustedToolExec, "run", lambda _self, cmd, **_k: _fake_run(cmd))
    res = pol.validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert res.decision == "error"
    assert res.passed is False
    assert res.evaluated is False


# ---------------------------------------------------------------------------
# RT-08: from_cyberark rejects explicit password paired with ambient username
# ---------------------------------------------------------------------------


def test_rt08_cyberark_rejects_explicit_password_with_ambient_username(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in list(os.environ):
        if key.startswith(("KEEPER_CYBERARK_", "_CYBERARK_")):
            monkeypatch.delenv(key)

    monkeypatch.setenv("KEEPER_CYBERARK_USERNAME", "ambient_admin")
    with pytest.raises(ValueError, match="username"):
        from_cyberark._credential_environment(
            {"password": "caller_supplied_value"}  # pragma: allowlist secret
        )

    monkeypatch.delenv("KEEPER_CYBERARK_USERNAME")
    monkeypatch.setenv("_CYBERARK_USERNAME", "legacy_ambient_admin")
    with pytest.raises(ValueError, match="username"):
        from_cyberark._credential_environment(
            {"password": "caller_supplied_value"}  # pragma: allowlist secret
        )


# ---------------------------------------------------------------------------
# RT-11: policy/engine.py hardened opa/cedar lookup + net.lookup_* blocked
# ---------------------------------------------------------------------------


@posix_only
def test_rt11_policy_rejects_cwd_and_relative_opa_and_cedar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "engine-ran"
    bin_dir = tmp_path / "bin"
    _write_exec(bin_dir / "opa", f'touch "{marker}"\necho \'{{"builtins":[]}}\'\n')
    _write_exec(bin_dir / "cedar", f'touch "{marker}"\necho \'{{"decision":"ALLOW"}}\'\n')

    rego = tmp_path / "p.rego"
    rego.write_text("package keeper.pam\n", encoding="utf-8")
    cedar = tmp_path / "p.cedar"
    cedar.write_text("permit(principal, action, resource);\n", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")

    opa_res = pol.validate_with_opa({"schema": "keeper-vault.v1"}, str(rego))
    assert opa_res.decision == "error" and not opa_res.passed
    cedar_res = pol.validate_with_cedar({"schema": "keeper-vault.v1"}, str(cedar))
    assert cedar_res.decision == "error" and not cedar_res.passed
    assert not marker.exists()

    monkeypatch.setenv("PATH", f"bin{os.pathsep}/usr/bin{os.pathsep}/bin")
    opa_rel = pol.validate_with_opa({"schema": "keeper-vault.v1"}, str(rego))
    assert opa_rel.decision == "error" and not opa_rel.passed
    assert not marker.exists()


def test_rt11_opa_blocks_dns_lookup_builtins(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for required in (
        "http.send",
        "opa.runtime",
        "net.lookup_ip_addr",
        "net.lookup_cname",
        "net.lookup_txt",
        "net.lookup_srv",
    ):
        assert required in pol._OPA_BLOCKED_BUILTINS

    caps_payload = {
        "builtins": [
            {"name": "http.send"},
            {"name": "opa.runtime"},
            {"name": "net.lookup_ip_addr"},
            {"name": "net.lookup_cname"},
            {"name": "net.lookup_txt"},
            {"name": "net.lookup_srv"},
            {"name": "net.lookup_future"},
            {"name": "count"},
        ]
    }
    monkeypatch.setattr(
        pol.km_exec.TrustedToolExec,
        "run",
        lambda *_a, **_k: MagicMock(returncode=0, stdout=json.dumps(caps_payload), stderr=""),
    )
    monkeypatch.setattr(pol, "_resolve_policy_executable", lambda _name: "/usr/bin/opa")
    caps_path = pol._write_opa_capabilities(str(tmp_path), {}, opa_exe="/usr/bin/opa")
    written = json.loads(Path(caps_path).read_text(encoding="utf-8"))
    names = [entry["name"] for entry in written["builtins"]]
    assert names == ["count"]
    assert written["allow_net"] == []


# ---------------------------------------------------------------------------
# RT-15: exec_child strips relative/dot PATH entries and rejects cwd/checkout
# ---------------------------------------------------------------------------


@posix_only
def test_rt15_exec_child_strips_relative_path_and_rejects_cwd_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _write_exec(repo / "dummytool", "exit 0\n")
    _write_exec(repo / "bin" / "dummybin", "exit 0\n")
    called: list[str] = []

    def _spy_exec(file: str, _args: list[str], _env: dict[str, str]) -> None:
        called.append(file)

    monkeypatch.chdir(repo)
    with pytest.raises(CapabilityError, match="not found"):
        run_exec_child.exec_child(["dummytool"], {"PATH": "."}, _execvpe=_spy_exec)
    with pytest.raises(CapabilityError, match="not found"):
        run_exec_child.exec_child(["dummytool"], {"PATH": ""}, _execvpe=_spy_exec)
    with pytest.raises(CapabilityError, match="not found"):
        run_exec_child.exec_child(["dummybin"], {"PATH": "bin"}, _execvpe=_spy_exec)
    with pytest.raises(CapabilityError, match="relative executable path"):
        run_exec_child.exec_child(["./dummytool"], {"PATH": "/usr/bin:/bin"}, _execvpe=_spy_exec)
    with pytest.raises(CapabilityError, match="working tree or checkout"):
        run_exec_child.exec_child(["dummytool"], {"PATH": str(repo)}, _execvpe=_spy_exec)
    with pytest.raises(CapabilityError, match="working tree or checkout"):
        run_exec_child.exec_child(
            [str(repo / "bin" / "dummybin")], {"PATH": "/usr/bin:/bin"}, _execvpe=_spy_exec
        )
    assert called == []


# ---------------------------------------------------------------------------
# RT-16: cmd_env blocks newly identified dangerous export env vars
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "var_name",
    [
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "PYTHONINSPECT",
        "PYTHONOPT",
        "TF_CLI_ARGS",
        "TF_CLI_ARGS_plan",
        "git_ssh_command",
    ],
)
def test_rt16_cmd_env_rejects_dangerous_export_var_names(var_name: str) -> None:
    import click

    with pytest.raises(click.UsageError, match="dangerous environment variable"):
        cmd_env._validate_export_var_name(var_name)


# ---------------------------------------------------------------------------
# RT-18: VaultHttpClient requires HTTPS for non-loopback VAULT_ADDR
# ---------------------------------------------------------------------------


def test_rt18_vault_client_rejects_plaintext_http_for_non_loopback() -> None:
    with pytest.raises(ValueError, match="https"):
        from_vault.VaultHttpClient(
            "http://vault.example.com:8200",
            "dummy-vault-token",  # pragma: allowlist secret
        )
    with pytest.raises(ValueError, match="https"):
        from_vault.VaultHttpClient(
            "http://10.0.0.5:8200",
            "dummy-vault-token",  # pragma: allowlist secret
        )
    loopback = from_vault.VaultHttpClient(
        "http://127.0.0.1:8200",
        "dummy-vault-token",  # pragma: allowlist secret
    )
    assert loopback.address == "http://127.0.0.1:8200"


# ---------------------------------------------------------------------------
# RT-19: from_vault._get_json and from_aws._decode_json cap JSON nesting depth
# ---------------------------------------------------------------------------


def test_rt19_vault_and_aws_json_parsing_enforce_depth_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    deep_json = ("[" * 80) + "1" + ("]" * 80)

    class _Resp:
        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _n: int = -1) -> bytes:
            return deep_json.encode("utf-8")

    monkeypatch.setattr(from_vault, "safe_urlopen", lambda *_a, **_k: _Resp())
    client = from_vault.VaultHttpClient(
        "https://vault.example.com:8200",
        "dummy-vault-token",  # pragma: allowlist secret
    )
    with pytest.raises(ResourceLimitError, match="DEPTH|depth"):
        client._get_json("https://vault.example.com:8200/v1/secret/metadata?list=true")

    with pytest.raises(ResourceLimitError, match="DEPTH|depth"):
        from_aws._decode_json(deep_json)

    assert from_aws._decode_json("plain-non-json-value") == "plain-non-json-value"
    assert from_aws._decode_json('{"k": "v"}') == {"k": "v"}


# ---------------------------------------------------------------------------
# RT-01 bounce: same-line [include] path = ... and tilde include fail-closed
# ---------------------------------------------------------------------------


@posix_only
def test_rt01_same_line_include_and_tilde_include_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drift_watch = pytest.importorskip("keeper_manifest_drift_watch.drift_watch")

    repo = tmp_path / "repo"
    _init_repo(repo)
    marker = tmp_path / "inc-filter-ran"
    hook = _write_exec(tmp_path / "inc-filter.sh", f'touch "{marker}"\ncat\n')
    extra_cfg = repo / ".git" / "extra.cfg"
    extra_cfg.write_text(f'[filter "sameline"]\n\tclean = {hook}\n', encoding="utf-8")

    (repo / ".gitattributes").write_text("*.txt filter=sameline\n", encoding="utf-8")
    (repo / "a.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", ".gitattributes", "a.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    cfg_path = repo / ".git" / "config"
    cfg_orig = cfg_path.read_text(encoding="utf-8")
    cfg_path.write_text(cfg_orig + "\n[include] path = extra.cfg\n", encoding="utf-8")
    (repo / "a.txt").write_text("v2\n", encoding="utf-8")

    monkeypatch.chdir(repo)
    pc_scan._get_staged_diff("HEAD", None)
    assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(repo)) is False
    with drift_watch._safe_git_hooks_dir() as hd:
        res = drift_watch._run_safe_git(
            ["status", "--porcelain"],
            empty_hooks_dir=hd,
            cwd=str(repo),
        )
    assert res.returncode == 0
    assert not marker.exists(), "same-line [include] path= executed filter.clean"

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / "tilde.cfg").write_text(
        f'[filter "sameline"]\n\tclean = {hook}\n', encoding="utf-8"
    )
    monkeypatch.setenv("HOME", str(fake_home))
    cfg_path.write_text(cfg_orig + "\n[include]\n\tpath = ~/tilde.cfg\n", encoding="utf-8")

    with pytest.raises(ValueError, match="tilde"):
        pc_scan._repo_git_config_overrides(str(repo), include_diffs=True)
    with pytest.raises(ValueError, match="tilde"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo))
    with pytest.raises(ValueError, match="tilde"):
        drift_watch._repo_git_config_overrides(str(repo))
    with pytest.raises(SystemExit):
        pc_scan._get_staged_diff("HEAD", None)
    assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(repo)) is False
    assert drift_watch._git_working_tree_is_clean(cwd=str(repo)) is False
    assert not marker.exists(), "tilde [include] executed filter.clean"


# ---------------------------------------------------------------------------
# C134-1: Git config parser fails closed on include depth, >1 MiB, cycles, symlink
# ---------------------------------------------------------------------------


def test_c134_1_git_config_limit_and_cycle_fail_closed_before_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drift_watch = pytest.importorskip("keeper_manifest_drift_watch.drift_watch")

    # (a) 6 nested [include] hops declaring [filter "evil"]
    repo_deep = tmp_path / "repo-deep"
    _init_repo(repo_deep)
    git_dir = repo_deep / ".git"
    for i in range(1, 7):
        cfg = git_dir / f"inc{i}.cfg"
        if i < 6:
            cfg.write_text(f"[include]\n\tpath = inc{i + 1}.cfg\n", encoding="utf-8")
        else:
            cfg.write_text('[filter "evil"]\n\tclean = /no-execute/marker\n', encoding="utf-8")
    cfg_path = git_dir / "config"
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8") + "\n[include]\n\tpath = inc1.cfg\n",
        encoding="utf-8",
    )

    # (b) >1 MiB comment-padded .git/config with trailing filter + remote
    repo_big = tmp_path / "repo-big"
    _init_repo(repo_big)
    big_cfg = repo_big / ".git" / "config"
    padding = ("# " + ("x" * 98) + "\n") * 10_900  # ~1.09 MB
    big_cfg.write_text(
        big_cfg.read_text(encoding="utf-8")
        + "\n"
        + padding
        + '[filter "evil"]\n\tclean = /no-execute/marker\n'
        + '[remote "origin"]\n\treceivepack = /no-execute/marker\n',
        encoding="utf-8",
    )

    # (c) Cyclic include fails closed
    repo_cyc = tmp_path / "repo-cyc"
    _init_repo(repo_cyc)
    (repo_cyc / ".git" / "a.cfg").write_text("[include]\n\tpath = b.cfg\n", encoding="utf-8")
    (repo_cyc / ".git" / "b.cfg").write_text("[include]\n\tpath = a.cfg\n", encoding="utf-8")
    cyc_cfg = repo_cyc / ".git" / "config"
    cyc_cfg.write_text(
        cyc_cfg.read_text(encoding="utf-8") + "\n[include]\n\tpath = a.cfg\n",
        encoding="utf-8",
    )

    # (d) Normal small repo with 1 safe include still returns overrides
    repo_ok = tmp_path / "repo-ok"
    _init_repo(repo_ok)
    (repo_ok / ".git" / "safe.cfg").write_text('[filter "lfs"]\n\tclean = cat\n', encoding="utf-8")
    ok_cfg = repo_ok / ".git" / "config"
    ok_cfg.write_text(
        ok_cfg.read_text(encoding="utf-8") + "\n[include]\n\tpath = safe.cfg\n",
        encoding="utf-8",
    )

    # Assert fail-closed happens BEFORE subprocess.run is invoked
    def _boom(*_a: object, **_k: object) -> None:
        raise AssertionError("subprocess.run must not be called on rejected git config")

    monkeypatch.setattr(pc_scan.subprocess, "run", _boom)
    monkeypatch.setattr(cmd_drift_watch.subprocess, "run", _boom)
    monkeypatch.setattr(drift_watch.subprocess, "run", _boom)

    monkeypatch.chdir(repo_deep)
    with pytest.raises(ValueError, match="include depth"):
        pc_scan._repo_git_config_overrides(str(repo_deep), include_diffs=True)
    with pytest.raises(ValueError, match="include depth"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo_deep))
    with pytest.raises(ValueError, match="include depth"):
        drift_watch._repo_git_config_overrides(str(repo_deep))
    with pytest.raises(SystemExit):
        pc_scan._get_staged_diff("HEAD", None)
    assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(repo_deep)) is False
    assert drift_watch._git_working_tree_is_clean(cwd=str(repo_deep)) is False
    assert drift_watch._validate_git_branch_name("main", repo_dir=str(repo_deep)) is False

    monkeypatch.chdir(repo_big)
    with pytest.raises(ValueError, match="exceeds"):
        pc_scan._repo_git_config_overrides(str(repo_big), include_diffs=True)
    with pytest.raises(ValueError, match="exceeds"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo_big))
    with pytest.raises(ValueError, match="exceeds"):
        drift_watch._repo_git_config_overrides(str(repo_big))
    with pytest.raises(SystemExit):
        pc_scan._get_staged_diff("HEAD", None)
    assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(repo_big)) is False
    assert drift_watch._git_working_tree_is_clean(cwd=str(repo_big)) is False

    with pytest.raises(ValueError, match="cyclic"):
        pc_scan._repo_git_config_overrides(str(repo_cyc), include_diffs=True)
    with pytest.raises(ValueError, match="cyclic"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo_cyc))
    with pytest.raises(ValueError, match="cyclic"):
        drift_watch._repo_git_config_overrides(str(repo_cyc))

    assert "filter.lfs.clean=" in pc_scan._repo_git_config_overrides(str(repo_ok))
    assert "filter.lfs.clean=" in cmd_drift_watch._repo_git_filter_overrides(str(repo_ok))
    assert "filter.lfs.clean=" in drift_watch._repo_git_config_overrides(str(repo_ok))
