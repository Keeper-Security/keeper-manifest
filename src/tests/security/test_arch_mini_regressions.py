"""Regression tests for surgical Python security/portability hardening fixes."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest.mock import patch

import pytest
from rich.console import Console

from keeper_manifest.cli import cmd_ksm_ref
from keeper_manifest.cli._run.exec_child import exec_child
from keeper_manifest.core import Change, ChangeKind, path_guard, safe_subprocess
from keeper_manifest.core.adoption import integrity
from keeper_manifest.core.credential_refs import validate_allowed_env_var
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.resource_limits import CheckedInput
from keeper_manifest.policy.engine import _resolve_policy_executable
from keeper_manifest.providers._commander_handlers import _pam_core_gateway


def _make_exe(path: Path, body: str = "exit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt" and path.suffix.lower() in {".cmd", ".bat"}:
        path.write_text(f"@echo off\r\n{body}\r\n", encoding="utf-8")
    else:
        path.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
        path.chmod(0o755)
    return path


def test_atomic_write_text_root_falls_back_when_dir_fd_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    target = root / "sub" / "out.yaml"
    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    path_guard.atomic_write_text(target, "ok: true\n", root=root)
    assert target.read_text(encoding="utf-8") == "ok: true\n"
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_safe_subprocess_rejects_writable_ancestor_and_writable_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not hasattr(os, "geteuid"):
        pytest.skip("POSIX permission check only")
    monkeypatch.setattr(safe_subprocess, "_collect_temp_roots", lambda: ())

    # 0755 bin under 0777 grandparent directory.
    grandparent = tmp_path / "world-grandparent"
    grandparent.mkdir()
    bin_dir = grandparent / "bin"
    bin_dir.mkdir()
    _make_exe(bin_dir / "km-anc")
    bin_dir.chmod(0o755)
    grandparent.chmod(0o777)
    monkeypatch.setenv("PATH", str(bin_dir))
    try:
        with pytest.raises(FileNotFoundError, match="group/world-writable"):
            safe_subprocess.resolve_safe_keeper_executable("km-anc")
    finally:
        grandparent.chmod(0o755)

    # 0777 executable inside 0755 directory.
    safe_dir = tmp_path / "safe-bin"
    safe_dir.mkdir()
    safe_dir.chmod(0o755)
    world_exe = _make_exe(safe_dir / "km-file")
    world_exe.chmod(0o777)
    monkeypatch.setenv("PATH", str(safe_dir))
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        safe_subprocess.resolve_safe_keeper_executable("km-file")

    # Fail closed if stat raises OSError.
    good_exe = _make_exe(safe_dir / "km-stat-err")
    real_stat = os.stat

    def _boom_stat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        if os.fspath(path) == str(good_exe):
            raise PermissionError("denied")
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    with patch.object(os, "lstat", side_effect=_boom_stat):
        with pytest.raises(FileNotFoundError, match="could not be inspected"):
            safe_subprocess._check_writable_untrusted_parent("km-stat-err", str(good_exe))


def test_homebrew_usr_local_exemption_is_strict() -> None:
    if not hasattr(os, "geteuid"):
        pytest.skip("POSIX permission check only")
    real_stat = os.stat

    def _safe_stat(_path: object, *a: object, **kw: object) -> os.stat_result:
        return SimpleNamespace(st_mode=0o040755, st_uid=0, st_gid=0)  # type: ignore[return-value]

    def _writable_stat(_path: object, *a: object, **kw: object) -> os.stat_result:
        return SimpleNamespace(st_mode=0o040777, st_uid=0, st_gid=0)  # type: ignore[return-value]

    with patch.object(os, "stat", side_effect=_safe_stat):
        assert safe_subprocess._is_homebrew_root_git_exempt("/usr/local/bin/kubectl", "/usr/local")
        assert not safe_subprocess._is_homebrew_root_git_exempt(
            "/usr/local/tmp/kubectl", "/usr/local"
        )
        assert not safe_subprocess._is_homebrew_root_git_exempt(
            "/usr/local/Cellar/x/bin/kubectl", "/usr/local/Cellar/x"
        )
    with patch.object(os, "stat", side_effect=_writable_stat):
        assert not safe_subprocess._is_homebrew_root_git_exempt(
            "/usr/local/bin/kubectl", "/usr/local"
        )
    assert real_stat is os.stat


def test_policy_exec_and_exec_child_and_run_isolated_reject_sibling_git_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cwd = tmp_path / "caller"
    cwd.mkdir()
    sibling = tmp_path / "sibling-repo"
    (sibling / ".git").mkdir(parents=True)
    marker = tmp_path / "ran"
    tool_name = "km-tool.cmd" if os.name == "nt" else "km-tool"
    tool_body = f'echo ran > "{marker}"\r\nexit /b 0' if os.name == "nt" else f"touch '{marker}'\n"
    tool = _make_exe(sibling / "bin" / tool_name, tool_body)
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATH", str(tool.parent))

    with pytest.raises(ValueError, match="Git checkout"):
        _resolve_policy_executable("km-tool")

    with pytest.raises(FileNotFoundError, match="Git checkout"):
        safe_subprocess.run_isolated(["km-tool"], cwd=cwd)

    called: list[str] = []
    with pytest.raises(CapabilityError, match="working tree or checkout"):
        exec_child(
            ["km-tool"],
            {"PATH": str(tool.parent), "SYNTHETIC_SECRET": "CANARY"},
            _execvpe=lambda f, _a, _e: called.append(f),
        )
    assert called == []
    assert not marker.exists()


@pytest.mark.parametrize(
    ("owned", "payload"),
    [
        (None, {"title": "Host", "_vault_owner_verified": True}),
        (True, {"title": "Host"}),
        (True, {"title": "Host", "_vault_owner_verified": None}),
        (True, {"title": "Host", "_vault_owner_verified": False}),
        (False, {"title": "Host", "_vault_owner_verified": True}),
    ],
)
def test_pam_gateway_update_rejects_unverified_ownership(
    owned: bool | None, payload: dict[str, object]
) -> None:
    class _Dummy(_pam_core_gateway._PamCoreGatewayMixin):
        pass

    inst = _Dummy()
    inst._journal_manifest_name = "proj"
    inst._discover = lambda: [  # type: ignore[method-assign]
        LiveRecord(
            "PAM_UID_1",
            "Host",
            "pamMachine",
            "FOLDER",
            payload,
            {"uid_ref": "m1", "manifest": "proj"},
            owned=owned,
        )
    ]
    change = Change(
        ChangeKind.UPDATE,
        "m1",
        "pamMachine",
        "Host",
        keeper_uid="PAM_UID_1",
        after={"title": "Host"},
    )
    with pytest.raises(OwnershipError):
        inst._journal_preobserve(change)


def test_ksm_ref_auto_match_escapes_rich_markup(monkeypatch: pytest.MonkeyPatch) -> None:
    buf = Console(record=True, width=120, color_system="truecolor", force_terminal=True)
    monkeypatch.setattr(cmd_ksm_ref, "_console", buf)
    unlinked = [
        SimpleNamespace(uid_ref="app.db", title="[red]FAKE[/red]"),
        SimpleNamespace(uid_ref="app.nomatch", title="[bold red]NOPE[/bold red]"),
    ]
    ksm_records = [{"uid": "AAAAAAAAAAAAAAAAAAAAAA", "title": "[red]FAKE[/red]"}]
    mappings = cmd_ksm_ref._auto_match(unlinked, ksm_records)  # type: ignore[arg-type]
    assert len(mappings) == 1
    rendered = buf.export_text(styles=False)
    assert "[red]FAKE[/red]" in rendered
    assert "[bold red]NOPE[/bold red]" in rendered


def test_protected_artifacts_preserves_relative_subpaths_without_collision(
    tmp_path: Path,
) -> None:
    root = tmp_path / "run"
    root.mkdir()
    a1 = root / "audit.log"
    a2 = root / "records_export" / "audit.log"
    raw1, raw2 = b"root-audit\n", b"nested-audit\n"
    inp1 = CheckedInput(raw=raw1)
    inp2 = CheckedInput(raw=raw2)
    art = integrity.VerifiedArtifactSet(
        root=root,
        inputs=MappingProxyType({a1: inp1, a2: inp2}),
        digests=MappingProxyType({}),
        logical_paths=MappingProxyType(
            {
                Path(os.path.abspath(a1)): a1,
                Path(os.path.abspath(a2)): a2,
            }
        ),
    )
    tok = integrity._ARTIFACTS.set(art)
    try:
        with integrity._protected_artifacts((a1, a2)) as protected:
            assert protected is not None
            assert (protected / "audit.log").read_bytes() == raw1
            assert (protected / "records_export" / "audit.log").read_bytes() == raw2
            if os.name == "posix":
                assert stat.S_IMODE((protected / "audit.log").stat().st_mode) == 0o600
    finally:
        integrity._ARTIFACTS.reset(tok)


def test_validate_allowed_env_var_uses_generic_allowlist_error() -> None:
    with pytest.raises(CapabilityError) as exc_info:
        validate_allowed_env_var(
            "OTHER_VAR",
            allowed_exact=frozenset({"MY_ALLOWED_VAR"}),
            require_allowlist=True,
            label="custom_env",
        )
    assert "KEEPER_CNAPP_CLIENT_SECRET" not in (exc_info.value.next_action or "")
    assert "allowlist" in (exc_info.value.next_action or "").lower()


def test_migrate_output_rejects_nonsticky_writable_parent_and_dir_swaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.migrate import output as migrate_output

    if not hasattr(os, "geteuid"):
        pytest.skip("POSIX permission check only")

    # 1. Non-sticky group/world-writable parent directory refused before staging.
    shared = tmp_path / "group-writable"
    shared.mkdir()
    shared.chmod(0o777)
    reviewed = shared / "reviewed-output"
    reviewed.mkdir(mode=0o700)
    try:
        with pytest.raises(ValueError, match="non-sticky"):
            migrate_output.publish_migration_bundle(
                reviewed,
                {"credentials.txt": "SYNTHETIC_PLAINTEXT_CANARY"},
                converter="synthetic",
                requires_plaintext_consent=True,
                allow_plaintext=True,
            )
        assert not (reviewed / "credentials.txt").exists()
    finally:
        shared.chmod(0o755)

    # 2. Deterministic target-directory swap inside a sticky parent (inode mismatch).
    sticky = tmp_path / "sticky-parent"
    sticky.mkdir()
    sticky.chmod(0o1777)
    target = sticky / "reviewed-output"
    moved = sticky / "reviewed-moved"
    attacker = sticky / "attacker-output"
    target.mkdir(mode=0o700)
    attacker.mkdir(mode=0o700)
    real_stat = os.stat
    swapped = {"done": False}

    def _swap_target(path: object, *args: object, **kwargs: object) -> os.stat_result:
        if (
            not swapped["done"]
            and os.fspath(path) == "reviewed-output"
            and kwargs.get("dir_fd") is not None
        ):
            orig = real_stat(path, *args, **kwargs)  # type: ignore[arg-type]
            swapped["done"] = True
            target.rename(moved)
            attacker.rename(target)
            return orig
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "stat", _swap_target)
    try:
        with pytest.raises(ValueError, match="changed during publish"):
            migrate_output.publish_migration_bundle(
                target,
                {"credentials.txt": "SYNTHETIC_PLAINTEXT_CANARY"},
                converter="synthetic",
                requires_plaintext_consent=True,
                allow_plaintext=True,
            )
        assert swapped["done"] is True
        assert not (target / "credentials.txt").exists()
        assert not (moved / "credentials.txt").exists()
    finally:
        monkeypatch.setattr(os, "stat", real_stat)
        sticky.chmod(0o755)

    # 3. Deterministic stage-directory swap right after mkdir raises before writing.
    stage_parent = tmp_path / "stage-swap"
    stage_parent.mkdir(mode=0o700)
    real_mkdir = os.mkdir
    stage_swapped = {"done": False}

    def _swap_stage(path: object, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        real_mkdir(path, mode, dir_fd=dir_fd)
        name = os.fspath(path)
        if (
            not stage_swapped["done"]
            and dir_fd is not None
            and name.startswith(".km-migrate-stage-")
        ):
            stage_swapped["done"] = True
            (stage_parent / name).rename(stage_parent / "orig-stage")
            real_mkdir(name, 0o777, dir_fd=dir_fd)
            (stage_parent / name).chmod(0o777)

    from keeper_manifest.core.boundaries import fs as km_fs

    monkeypatch.setattr(km_fs.os, "mkdir", _swap_stage)
    try:
        with pytest.raises(ValueError, match="non-sticky|writable"):
            migrate_output.publish_migration_bundle(
                stage_parent / "out",
                {"credentials.txt": "SYNTHETIC_PLAINTEXT_CANARY"},
                converter="synthetic",
                requires_plaintext_consent=True,
                allow_plaintext=True,
            )
        assert stage_swapped["done"] is True
        assert not (stage_parent / "out" / "credentials.txt").exists()
    finally:
        monkeypatch.setattr(km_fs.os, "mkdir", real_mkdir)

    # 4. Positive sticky-parent publish succeeds when no swap occurs.
    ok_sticky = tmp_path / "ok-sticky"
    ok_sticky.mkdir()
    ok_sticky.chmod(0o1777)
    try:
        receipt = migrate_output.publish_migration_bundle(
            ok_sticky / "bundle",
            {"note.txt": "clean\n"},
            converter="synthetic",
            record_count=1,
        )
        assert receipt["status"] == "published"
        assert (ok_sticky / "bundle" / "note.txt").read_text(encoding="utf-8") == "clean\n"
    finally:
        ok_sticky.chmod(0o755)


def test_atomic_write_text_root_blocks_real_directory_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not path_guard._SUPPORTS_DIR_FD or not getattr(os, "O_DIRECTORY", 0):
        pytest.skip("POSIX dir_fd semantics")

    # 1. Real-directory swap during os.open(reviewed-root) fails closed via inode check.
    parent = tmp_path / "shared-parent"
    parent.mkdir(mode=0o700)
    reviewed = parent / "reviewed-root"
    moved = parent / "reviewed-moved"
    attacker = parent / "attacker-root"
    reviewed.mkdir(mode=0o700)
    attacker.mkdir(mode=0o700)
    attacker_ino = attacker.stat().st_ino
    real_open = os.open
    swapped = {"done": False}

    def _swap_root_before_open(
        p: object, flags: int, mode: int = 0o600, *, dir_fd: int | None = None
    ) -> int:
        if not swapped["done"] and os.fspath(p) == "reviewed-root" and dir_fd is not None:
            swapped["done"] = True
            reviewed.rename(moved)
            attacker.rename(reviewed)
        if dir_fd is None:
            return real_open(p, flags, mode)  # type: ignore[arg-type]
        return real_open(p, flags, mode, dir_fd=dir_fd)  # type: ignore[arg-type]

    monkeypatch.setattr(path_guard.os, "open", _swap_root_before_open)
    with pytest.raises(ValueError, match="root directory changed during open"):
        path_guard.atomic_write_text(
            reviewed / "secret.txt",
            "SYNTHETIC_SECRET_CANARY",
            mode=0o600,
            root=reviewed,
        )
    assert swapped["done"] is True
    assert reviewed.stat().st_ino == attacker_ino
    assert not (reviewed / "secret.txt").exists()
    assert not (moved / "secret.txt").exists()

    # 2. Real-directory swap after root_fd is opened stays pinned to original inode.
    parent2 = tmp_path / "post-open-parent"
    parent2.mkdir(mode=0o700)
    reviewed2 = parent2 / "reviewed-root"
    sub2 = reviewed2 / "sub"
    moved2 = parent2 / "reviewed-moved"
    attacker2 = parent2 / "attacker-root"
    sub2.mkdir(parents=True, mode=0o700)
    (attacker2 / "sub").mkdir(parents=True, mode=0o700)
    swapped2 = {"done": False}

    def _swap_root_after_root_open(
        p: object, flags: int, mode: int = 0o600, *, dir_fd: int | None = None
    ) -> int:
        if not swapped2["done"] and os.fspath(p) == "sub" and dir_fd is not None:
            swapped2["done"] = True
            reviewed2.rename(moved2)
            attacker2.rename(reviewed2)
        if dir_fd is None:
            return real_open(p, flags, mode)  # type: ignore[arg-type]
        return real_open(p, flags, mode, dir_fd=dir_fd)  # type: ignore[arg-type]

    monkeypatch.setattr(path_guard.os, "open", _swap_root_after_root_open)
    path_guard.atomic_write_text(
        sub2 / "secret.txt",
        "PINNED_CANARY",
        mode=0o600,
        root=reviewed2,
    )
    assert swapped2["done"] is True
    assert not (reviewed2 / "sub" / "secret.txt").exists()
    assert (moved2 / "sub" / "secret.txt").read_text(encoding="utf-8") == "PINNED_CANARY"

    # 3. Direct write_text_atomic_dirfd enforces relative path and leaves root_fd open.
    monkeypatch.setattr(path_guard.os, "open", real_open)
    priv = tmp_path / "private-parent" / "ws"
    priv.mkdir(parents=True, mode=0o700)
    root_fd = os.open(priv, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with pytest.raises(ValueError, match="relative when root_fd is supplied"):
            path_guard.write_text_atomic_dirfd(priv / "abs.txt", "no", root_fd=root_fd)
        path_guard.write_text_atomic_dirfd(
            "ok/file.txt", "ok: true\n", mode=0o600, root_fd=root_fd, root_display=priv
        )
        assert stat.S_ISDIR(os.fstat(root_fd).st_mode)
    finally:
        os.close(root_fd)
    ok_file = priv / "ok" / "file.txt"
    assert ok_file.read_text(encoding="utf-8") == "ok: true\n"
    assert stat.S_IMODE(ok_file.lstat().st_mode) == 0o600


def test_atomic_write_text_root_rejects_untrusted_or_nonsticky_parent_and_allows_safe_parents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    if not path_guard._SUPPORTS_DIR_FD or not getattr(os, "O_DIRECTORY", 0):
        pytest.skip("POSIX dir_fd semantics")
    if not hasattr(os, "geteuid"):
        pytest.skip("POSIX permission check only")

    # 1. Non-sticky 0777 parent with 0700 root and post-open rename hook fails closed before open.
    shared = tmp_path / "nonsticky-parent"
    shared.mkdir()
    shared.chmod(0o777)
    reviewed = shared / "reviewed-root"
    sub = reviewed / "sub"
    moved = shared / "moved-original"
    replacement = shared / "replacement-root"
    sub.mkdir(parents=True, mode=0o700)
    (replacement / "sub").mkdir(parents=True, mode=0o700)
    real_open = os.open
    swapped = {"done": False}

    def _swap_after_root_open(
        p: object, flags: int, mode: int = 0o600, *, dir_fd: int | None = None
    ) -> int:
        if not swapped["done"] and os.fspath(p) == "sub" and dir_fd is not None:
            swapped["done"] = True
            reviewed.rename(moved)
            replacement.rename(reviewed)
        if dir_fd is None:
            return real_open(p, flags, mode)  # type: ignore[arg-type]
        return real_open(p, flags, mode, dir_fd=dir_fd)  # type: ignore[arg-type]

    monkeypatch.setattr(path_guard.os, "open", _swap_after_root_open)
    try:
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                sub / "artifact.txt",
                "SYNTHETIC_CANARY",
                mode=0o600,
                root=reviewed,
            )
        assert swapped["done"] is False
        assert not (reviewed / "sub" / "artifact.txt").exists()
        assert not (moved / "sub" / "artifact.txt").exists()

        # Non-existent root under non-sticky 0777 parent also fails closed.
        missing_root = shared / "new-root"
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                missing_root / "artifact.txt",
                "SYNTHETIC_CANARY",
                mode=0o600,
                root=missing_root,
            )
        assert not missing_root.exists()

        # Non-sticky 0775 group-writable parent fails closed.
        shared.chmod(0o775)
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                sub / "artifact.txt",
                "SYNTHETIC_CANARY",
                mode=0o600,
                root=reviewed,
            )
    finally:
        monkeypatch.setattr(path_guard.os, "open", real_open)
        shared.chmod(0o755)

    # 2. Non-sticky 0777 grandparent with 0700 parent and 0700 root fails closed.
    grandparent = tmp_path / "nonsticky-gp"
    grandparent.mkdir()
    priv_parent = grandparent / "priv-parent"
    priv_parent.mkdir(mode=0o700)
    gp_root = priv_parent / "ws"
    gp_root.mkdir(mode=0o700)
    grandparent.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                gp_root / "out.yaml",
                "ok: false\n",
                mode=0o600,
                root=gp_root,
            )
        assert not (gp_root / "out.yaml").exists()
    finally:
        grandparent.chmod(0o755)

    # 3. Untrusted-owner ancestor directory fails closed.
    owned_parent = tmp_path / "other-owner-parent"
    owned_parent.mkdir(mode=0o700)
    owned_root = owned_parent / "ws"
    owned_root.mkdir(mode=0o700)
    parent_ino = owned_parent.stat().st_ino
    real_fstat = os.fstat
    euid = os.geteuid()

    def _fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if st.st_ino == parent_ino:
            return SimpleNamespace(
                st_mode=st.st_mode, st_uid=euid + 1, st_dev=st.st_dev, st_ino=st.st_ino
            )  # type: ignore[return-value]
        return st

    monkeypatch.setattr(path_guard.os, "fstat", _fake_fstat)
    try:
        with pytest.raises(ValueError, match="untrusted-owner"):
            path_guard.atomic_write_text(
                owned_root / "out.yaml",
                "ok: false\n",
                mode=0o600,
                root=owned_root,
            )
    finally:
        monkeypatch.setattr(path_guard.os, "fstat", real_fstat)

    # 4. Positive: sticky parent, private 0700/0755 parents, and real /tmp succeed.
    sticky = tmp_path / "sticky-ok"
    sticky.mkdir()
    sticky.chmod(0o1777)
    try:
        s_root = sticky / "ws"
        s_root.mkdir(mode=0o700)
        path_guard.atomic_write_text(s_root / "ok.yaml", "ok: true\n", mode=0o600, root=s_root)
        assert (s_root / "ok.yaml").read_text(encoding="utf-8") == "ok: true\n"
    finally:
        sticky.chmod(0o755)

    for mode_bits in (0o700, 0o755):
        p = tmp_path / f"priv-{mode_bits:o}"
        p.mkdir()
        p.chmod(mode_bits)
        r = p / "ws"
        r.mkdir()
        r.chmod(mode_bits)
        path_guard.atomic_write_text(r / "ok.yaml", "ok: true\n", mode=0o600, root=r)
        assert (r / "ok.yaml").read_text(encoding="utf-8") == "ok: true\n"

    sys_tmp = Path("/tmp")
    if sys_tmp.is_dir() and bool(sys_tmp.stat().st_mode & stat.S_ISVTX):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="km-pg-sticky-") as td:
            t_root = Path(td)
            t_root.chmod(0o700)
            path_guard.atomic_write_text(t_root / "ok.yaml", "ok: true\n", mode=0o600, root=t_root)
            assert (t_root / "ok.yaml").read_text(encoding="utf-8") == "ok: true\n"


def test_atomic_write_text_rootless_rejects_untrusted_or_nonsticky_parent_and_allows_safe_parents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    if not path_guard._SUPPORTS_DIR_FD or not getattr(os, "O_DIRECTORY", 0):
        pytest.skip("POSIX dir_fd semantics")
    if not hasattr(os, "geteuid"):
        pytest.skip("POSIX permission check only")

    # 1. Non-sticky 0777 parent with 0700 child and rename hook at final os.rename seam fails closed.
    shared = tmp_path / "rootless-nonsticky-parent"
    shared.mkdir()
    shared.chmod(0o777)
    out_dir = shared / "out"
    moved = shared / "moved"
    replacement = shared / "replacement"
    out_dir.mkdir(mode=0o700)
    replacement.mkdir(mode=0o700)
    real_rename = os.rename
    swapped = {"done": False}

    def _swap_before_rename(
        src: object,
        dst: object,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if not swapped["done"] and src_dir_fd is not None and dst_dir_fd is not None:
            swapped["done"] = True
            out_dir.rename(moved)
            replacement.rename(out_dir)
        if src_dir_fd is None and dst_dir_fd is None:
            real_rename(src, dst)  # type: ignore[arg-type]
            return
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)  # type: ignore[arg-type]

    monkeypatch.setattr(path_guard.os, "rename", _swap_before_rename)
    try:
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                out_dir / "artifact.txt",
                "SYNTHETIC_CANARY",
                mode=0o600,
                root=None,
            )
        assert swapped["done"] is False
        assert not (out_dir / "artifact.txt").exists()
        assert not (moved / "artifact.txt").exists()
        assert not (replacement / "artifact.txt").exists()

        # Missing child directory under non-sticky 0777 parent is refused before mkdir.
        missing_child = shared / "new-child"
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                missing_child / "artifact.txt",
                "SYNTHETIC_CANARY",
                mode=0o600,
                root=None,
            )
        assert not missing_child.exists()

        # Non-sticky 0775 group-writable parent fails closed.
        shared.chmod(0o775)
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                out_dir / "artifact.txt",
                "SYNTHETIC_CANARY",
                mode=0o600,
                root=None,
            )
    finally:
        monkeypatch.setattr(path_guard.os, "rename", real_rename)
        shared.chmod(0o755)

    # 2. Non-sticky 0777 grandparent with 0700 parent fails closed.
    grandparent = tmp_path / "rootless-nonsticky-gp"
    grandparent.mkdir()
    priv_parent = grandparent / "priv-parent"
    priv_parent.mkdir(mode=0o700)
    grandparent.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="non-sticky"):
            path_guard.atomic_write_text(
                priv_parent / "out.yaml",
                "ok: false\n",
                mode=0o600,
                root=None,
            )
        assert not (priv_parent / "out.yaml").exists()
    finally:
        grandparent.chmod(0o755)

    # 3. Untrusted-owner ancestor directory fails closed.
    owned_parent = tmp_path / "rootless-other-owner-parent"
    owned_parent.mkdir(mode=0o700)
    owned_child = owned_parent / "out"
    owned_child.mkdir(mode=0o700)
    parent_ino = owned_parent.stat().st_ino
    real_fstat = os.fstat
    euid = os.geteuid()

    def _fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if st.st_ino == parent_ino:
            return SimpleNamespace(
                st_mode=st.st_mode, st_uid=euid + 1, st_dev=st.st_dev, st_ino=st.st_ino
            )  # type: ignore[return-value]
        return st

    monkeypatch.setattr(path_guard.os, "fstat", _fake_fstat)
    try:
        with pytest.raises(ValueError, match="untrusted-owner"):
            path_guard.atomic_write_text(
                owned_child / "out.yaml",
                "ok: false\n",
                mode=0o600,
                root=None,
            )
    finally:
        monkeypatch.setattr(path_guard.os, "fstat", real_fstat)

    # 4. Positive controls: sticky parent, private 0700/0755 parents, and real /tmp succeed.
    sticky = tmp_path / "rootless-sticky-ok"
    sticky.mkdir()
    sticky.chmod(0o1777)
    try:
        s_out = sticky / "out"
        s_out.mkdir(mode=0o700)
        path_guard.atomic_write_text(s_out / "ok.yaml", "ok: true\n", mode=0o600, root=None)
        assert (s_out / "ok.yaml").read_text(encoding="utf-8") == "ok: true\n"
        assert stat.S_IMODE((s_out / "ok.yaml").stat().st_mode) == 0o600
    finally:
        sticky.chmod(0o755)

    for mode_bits in (0o700, 0o755):
        p = tmp_path / f"rootless-priv-{mode_bits:o}"
        p.mkdir()
        p.chmod(mode_bits)
        path_guard.atomic_write_text(p / "ok.yaml", "ok: true\n", mode=0o600, root=None)
        assert (p / "ok.yaml").read_text(encoding="utf-8") == "ok: true\n"
        assert stat.S_IMODE((p / "ok.yaml").stat().st_mode) == 0o600

    sys_tmp = Path("/tmp")
    if sys_tmp.is_dir() and bool(sys_tmp.stat().st_mode & stat.S_ISVTX):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="km-pg-rootless-sticky-") as td:
            t_dir = Path(td)
            t_dir.chmod(0o700)
            path_guard.atomic_write_text(t_dir / "ok.yaml", "ok: true\n", mode=0o600, root=None)
            assert (t_dir / "ok.yaml").read_text(encoding="utf-8") == "ok: true\n"
            assert stat.S_IMODE((t_dir / "ok.yaml").stat().st_mode) == 0o600

    # 5. Fallback path (_SUPPORTS_DIR_FD = False) remains functional for root=None.
    fb_dir = tmp_path / "rootless-fallback"
    fb_dir.mkdir(mode=0o700)
    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    path_guard.atomic_write_text(fb_dir / "fb.yaml", "ok: true\n", mode=0o600, root=None)
    assert (fb_dir / "fb.yaml").read_text(encoding="utf-8") == "ok: true\n"
    assert stat.S_IMODE((fb_dir / "fb.yaml").stat().st_mode) == 0o600


def test_ksm_ref_interactive_escapes_titles_and_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    buf = Console(record=True, width=200, color_system="truecolor", force_terminal=True)
    monkeypatch.setattr(cmd_ksm_ref, "_console", buf)
    answers = iter(["1", "password[bold]T[/bold]"])
    monkeypatch.setattr(cmd_ksm_ref.click, "prompt", lambda *_a, **_kw: next(answers))

    unlinked = [
        SimpleNamespace(
            uid_ref="app.db[red]X[/red]",
            title="trusted\n  [  1] FAKE UID -- attacker-selected record",
            current_pattern="[bold]plain[/bold]",
            ref_key="password_ksm_ref[red]K[/red]",
        )
    ]
    ksm_records = [
        {
            "uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "uid_prefix": "AAAAAAAA",
            "title": "[bold red]VALID NAME[/bold red]\n  [  2] SPOOF",
            "fields": [{"type": "red"}],
        }
    ]
    mappings = cmd_ksm_ref._interactive_match(unlinked, ksm_records)  # type: ignore[arg-type]
    assert mappings == [("app.db[red]X[/red]", "AAAAAAAAAAAAAAAAAAAAAA", "password[bold]T[/bold]")]

    rendered = buf.export_text(styles=False)
    assert "[bold red]VALID NAME[/bold red]" in rendered
    assert "[red]" in rendered
    assert "app.db[red]X[/red]" in rendered
    assert "[bold]plain[/bold]" in rendered
    assert "password_ksm_ref[red]K[/red]" in rendered
    assert "password[bold]T[/bold]" in rendered
    assert "AAAAAAAAAAAAAAAAAAAAAA:password[bold]T[/bold]" in rendered
    # Injected newline must not spawn a separate visually numbered row.
    lines = rendered.splitlines()
    numbered_rows = [ln for ln in lines if ln.lstrip().startswith("[") and "]" in ln]
    assert len(numbered_rows) == 1
    assert "FAKE UID" not in numbered_rows[0]
    assert not any(ln.lstrip().startswith("[  2] SPOOF") for ln in lines)


def test_migrate_scan_text_escapes_untrusted_paths_and_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli import cmd_migrate

    runner = CliRunner()

    # 1. Real CLI scan with bracket-markup filename preserves literal filename text.
    mal_dir = tmp_path / "scan-mal"
    mal_dir.mkdir()
    mal_file = mal_dir / "config[red]FAKE.env"
    mal_file.write_text(
        "API_KEY=abcdefghijklmnop123456789\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    buf1 = Console(record=True, width=200, color_system="truecolor", force_terminal=True)
    monkeypatch.setattr(cmd_migrate, "_console", buf1)
    res1 = runner.invoke(cmd_migrate.migrate_scan, [str(mal_file), "--format", "text"])
    assert res1.exit_code == 2
    out1 = buf1.export_text(styles=False)
    assert "config[red]FAKE.env" in out1
    assert "configFAKE.env" not in out1

    # 2. Normal filename scan works unchanged.
    norm_file = tmp_path / "normal.env"
    norm_file.write_text(
        "API_KEY=abcdefghijklmnop123456789\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    buf2 = Console(record=True, width=200, color_system="truecolor", force_terminal=True)
    monkeypatch.setattr(cmd_migrate, "_console", buf2)
    res2 = runner.invoke(cmd_migrate.migrate_scan, [str(norm_file), "--format", "text"])
    assert res2.exit_code == 2
    out2 = buf2.export_text(styles=False)
    assert "normal.env" in out2

    # 3. Markup + newlines inside candidate fields stay literal and single-line.
    fake_candidate = SimpleNamespace(
        file=tmp_path / "cfg[bold red]NAME[red].env",
        line_number=3,
        severity="CRITICAL",
        key_name="DB_PASS[red]SPOOF[/red]\nFAKE",
        value_preview="abcd...[bold red]VAL[/bold red]\nLINE2",
        pattern_type="env[yellow]PAT[/yellow]",
        suggested_uid_ref="app.db[green]REF[/green]\nNEXT",
        file_type="dotenv",
    )
    from keeper_manifest.migrate import scanner as migrate_scanner

    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(migrate_scanner, "scan_path", lambda *_a, **_kw: [fake_candidate])
    buf3 = Console(
        record=True, width=240, soft_wrap=True, color_system="truecolor", force_terminal=True
    )
    monkeypatch.setattr(cmd_migrate, "_console", buf3)
    res3 = runner.invoke(cmd_migrate.migrate_scan, [str(norm_file), "--format", "text"])
    assert res3.exit_code == 2
    out3 = buf3.export_text(styles=False)
    assert "cfg[bold red]NAME[red].env" in out3
    assert "DB_PASS[red]SPOOF[/red]" in out3
    assert "abcd...[bold red]VAL[/bold red]" in out3
    assert "env[yellow]PAT[/yellow]" in out3
    assert "app.db[green]REF[/green]" in out3
    assert not any(ln.lstrip().startswith(("FAKE", "LINE2", "NEXT")) for ln in out3.splitlines())
