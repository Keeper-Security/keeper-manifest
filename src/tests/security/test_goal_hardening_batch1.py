"""Regression tests for goal hardening Batch 1."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from keeper_manifest.auth.helper import load_helper_from_path
from keeper_manifest.cli.plan_output import _markdown_change_details, _render_atlantis_plan
from keeper_manifest.core import lock as lock_module
from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.safe_text import safe_rich_text, safe_text, safe_value
from keeper_manifest.migrate import from_vault


class TestMarkdownPlanAllChangedKeys:
    def test_atlantis_plan_shows_all_changed_keys_not_only_first(self) -> None:
        change = Change(
            kind=ChangeKind.UPDATE,
            resource_type="pamMachine",
            uid_ref="app.srv",
            title="app",
            before={"aa_note": "old", "zz_role": "reader"},
            after={"aa_note": "new", "zz_role": "admin"},
            reason="",
        )
        details = _markdown_change_details(change)
        assert "aa_note" in details
        assert "zz_role" in details
        assert "reader -> admin" in details

        plan = Plan(manifest_name="p", changes=[change], order=["app.srv"])
        rendered = _render_atlantis_plan(plan, Path("env.yaml"))
        assert "aa_note" in rendered
        assert "zz_role" in rendered

    def test_atlantis_plan_bounds_very_large_updates_and_redacts_secrets(self) -> None:
        before = {f"field_{i:02d}": f"v{i}" for i in range(25)}
        after = {f"field_{i:02d}": f"w{i}" for i in range(25)}
        before["password"] = "old-super-secret"  # pragma: allowlist secret
        after["password"] = "new-super-secret"  # pragma: allowlist secret
        change = Change(
            kind=ChangeKind.UPDATE,
            resource_type="pamMachine",
            uid_ref="srv",
            title="srv",
            before=before,
            after=after,
            reason="",
        )
        details = _markdown_change_details(change)
        assert "more)" in details
        assert "old-super-secret" not in details
        assert "new-super-secret" not in details


class TestSafeTextHardening:
    def test_markdown_escapes_backslash_before_specials(self) -> None:
        out_pipe = safe_text(r"foo\|bar", mode="markdown")
        assert out_pipe == r"foo\\\|bar"
        out_link = safe_text(r"\[click](https://evil.example)", mode="markdown")
        assert out_link == r"\\\[click\](https://evil.example)"

    def test_strips_unicode_tags_invisibles_and_surrogates(self) -> None:
        tags = "".join(chr(0xE0000 + ord(c)) for c in "IGNORE")
        assert safe_text(f"ok{tags}end", mode="plain") == "okend"
        assert safe_text("a\u180eb\u034fc\u2061d\u2064e\ufe0ff\u3164g", mode="plain") == "abcdefg"
        assert safe_text("a\ud800b\udfffc", mode="plain") == "abc"

    def test_neutralizes_unicode_line_separators_when_single_line(self) -> None:
        assert safe_text("a\u2028b\u2029c", mode="log") == "a b c"
        assert safe_text("a\u2028b\u2029c", mode="plain") == "a b c"
        assert safe_text("a\u2028b", mode="log", allow_newlines=True) == "a\u2028b"

    def test_strips_extended_esc_and_nested_sequences(self) -> None:
        assert safe_text("\x1bcFAKE", mode="terminal") == "FAKE"
        assert safe_text("\x1b7FAKE", mode="terminal") == "FAKE"
        assert safe_text("\x1b(BFAKE", mode="terminal") == "FAKE"
        assert safe_text("\x1b]8;;https://evil\x1b[31mFAKE\x07ok", mode="terminal") == "ok"
        assert safe_text("\x1b[\x1b[31m0mFAKE", mode="terminal") == "FAKE"
        assert safe_text("\x1bP\x1b]8;;http://x\x07\x1b\\ok", mode="terminal") == "ok"

    def test_safe_rich_text_fallback_handles_even_backslashes(self, monkeypatch) -> None:
        import builtins

        real_import = builtins.__import__

        def block_rich(name, *args, **kwargs):
            if name == "rich.markup":
                raise ImportError("blocked for fallback test")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", block_rich)
        assert safe_rich_text(r"\\[red]FAKE") == r"\\\\\[red]FAKE"
        assert safe_rich_text(r"\[red]FAKE") == r"\\\[red]FAKE"

    def test_safe_value_sanitizes_sets_frozensets_and_non_str_keys(self) -> None:
        class _ObjKey:
            def __str__(self) -> str:
                return "\x1b[31mKEY"

        out = safe_value(
            {
                _ObjKey(): {"\x1b[31mSET"},
                ("t\x1b[31m", 1): frozenset({"\u202eFZ"}),
                42: True,
            },
            mode="terminal",
        )
        assert "KEY" in out
        assert all("\x1b" not in str(k) for k in out)
        assert out["KEY"] == {"SET"}
        assert out[("t", 1)] == frozenset({"FZ"})
        assert out[42] is True


class TestAuthHelperNonGitAndParentPerms:
    @pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX permission checks only")
    def test_rejects_helper_inside_non_git_cwd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        # Ensure no .git exists up to tmp_path by using a fresh nested dir when possible.
        workdir = tmp_path / "unpacked"
        workdir.mkdir(mode=0o700)
        helper_file = workdir / "h.py"
        helper_file.write_text(
            "def load_keeper_creds(): return ('a', 'b', 'c')\n"
            "def keeper_login(e, p, t, **kw): return None\n",
            encoding="utf-8",
        )
        helper_file.chmod(0o600)
        monkeypatch.chdir(workdir)
        # Only assert non-Git behavior if no ancestor has .git
        if any((p / ".git").exists() for p in (workdir.resolve(), *workdir.resolve().parents)):
            pytest.skip("tmp_path sits inside a git worktree")
        with pytest.raises(CapabilityError, match="outside the current working directory"):
            load_helper_from_path(helper_file)

    @pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX permission checks only")
    def test_rejects_helper_in_group_writable_parent_dir(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        outside = tmp_path / "elsewhere"
        outside.mkdir(mode=0o700)
        monkeypatch.chdir(outside)
        shared_dir = tmp_path / "shared_dir"
        shared_dir.mkdir()
        shared_dir.chmod(0o775)
        helper_file = shared_dir / "h.py"
        helper_file.write_text(
            "def load_keeper_creds(): return ('a', 'b', 'c')\n"
            "def keeper_login(e, p, t, **kw): return None\n",
            encoding="utf-8",
        )
        helper_file.chmod(0o600)
        if not (shared_dir.stat().st_mode & 0o022):
            pytest.skip("filesystem masked group-write bit")
        with pytest.raises(CapabilityError, match="group/world-writable"):
            load_helper_from_path(helper_file)


class TestVaultMigrationHardening:
    @pytest.mark.parametrize(
        "bad_path",
        [
            "secret/../../sys/raw/core",
            "secret/app/./leaf",
            "secret/app/../other",
            "secret/app?foo=bar",
            "secret/app#frag",
            "secret/app\\evil",
            "secret/app\x00leaf",
            "secret//double",
        ],
    )
    def test_vault_urls_reject_traversal_and_special_chars(
        self, monkeypatch: pytest.MonkeyPatch, bad_path: str
    ) -> None:
        monkeypatch.setattr(
            "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
        )
        client = from_vault.VaultHttpClient("https://vault.example", "tok", kv_version=2)
        with pytest.raises(ValueError):
            client._list_url(bad_path)
        with pytest.raises(ValueError):
            client._read_url(bad_path)

    def test_vault_url_quotes_safe_segments(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
        )
        client = from_vault.VaultHttpClient("https://vault.example", "tok", kv_version=2)
        assert (
            client._read_url("secret/team a/db+1")
            == "https://vault.example/v1/secret/data/team%20a/db%2B1"
        )

    def test_vault_list_recursive_rejects_traversal_key_from_server(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
        )
        client = from_vault.VaultHttpClient("https://vault.example", "tok", kv_version=2)
        client.list = MagicMock(return_value=["../../sys/raw/core"])  # type: ignore[method-assign]
        with pytest.raises(ValueError):
            from_vault._vault_list_recursive(client, "secret/app")

    def test_vault_get_json_uses_safe_urlopen_and_enforces_size_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
        )
        monkeypatch.setenv("KEEPER_MANIFEST_VAULT_MAX_RESPONSE_BYTES", "32")
        client = from_vault.VaultHttpClient("https://vault.example", "tok", kv_version=2)

        class _BigResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def read(self, n: int = -1) -> bytes:
                return b"{" + b" " * (n if n > 0 else 64) + b"}"

        monkeypatch.setattr(from_vault, "safe_urlopen", lambda *_a, **_k: _BigResp())
        with pytest.raises(ValueError, match="KEEPER_MANIFEST_VAULT_MAX_RESPONSE_BYTES"):
            client.list("secret/app")

    def test_vault_dry_run_sanitizes_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from click.testing import CliRunner

        from keeper_manifest.cli import main

        monkeypatch.setattr(
            from_vault,
            "discover_vault_secrets",
            lambda *_a, **_k: [
                from_vault.VaultSecret(
                    "secret/\x1b[31mapp\u202e", {"password": "p"}
                )  # pragma: allowlist secret
            ],
        )
        res = CliRunner().invoke(
            main,
            [
                "migrate",
                "from-vault",
                "--address",
                "https://vault.example",
                "--token",
                "tok",
                "--dry-run",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "\x1b" not in res.output
        assert "\u202e" not in res.output


class TestFileAndProcessHardening:
    @pytest.mark.skipif(os.name == "nt", reason="POSIX-only: _posix_process_start_stamp")
    def test_lock_process_start_stamp_uses_private_cwd_and_resolved_binary(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, object] = {}

        def fake_run(argv, **kwargs):
            captured["argv"] = argv
            captured["cwd"] = kwargs.get("cwd")
            captured["env"] = kwargs.get("env")
            return SimpleNamespace(returncode=0, stdout="Tue Dec 24 10:00:00 2026\n")

        monkeypatch.setattr(lock_module.subprocess, "run", fake_run)
        stamp = lock_module._posix_process_start_stamp(os.getpid())
        assert stamp == "ps-lstart:Tue Dec 24 10:00:00 2026"
        assert os.path.isabs(captured["argv"][0])  # type: ignore[index]
        assert captured["cwd"] is not None
        assert captured["cwd"] != str(Path.cwd())
        assert captured["env"] is not None

    @pytest.mark.skipif(
        os.name == "nt" or not hasattr(os, "fchmod"), reason="POSIX mode check only"
    )
    def test_checkpoint_save_does_not_chmod_destination_after_replace(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        target = tmp_path / "m.yaml.keeper-manifest-checkpoint"
        chmod_targets: list[Path] = []
        real_chmod = os.chmod

        def tracking_chmod(path, mode, *args, **kwargs):
            chmod_targets.append(Path(path))
            return real_chmod(path, mode, *args, **kwargs)

        monkeypatch.setattr(lock_module.os, "chmod", tracking_chmod)
        cp = ApplyCheckpoint(
            manifest_path=str(tmp_path / "m.yaml"),
            manifest_hash="abc",
            started_at="2026-12-24T00:00:00Z",
        )
        cp._save()
        assert target.exists()
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert target not in chmod_targets

    def test_flow_captures_manifest_atomically_with_0600(self) -> None:
        flow_path = Path(__file__).resolve().parents[2] / "keeper_manifest/cli/_apply/flow.py"
        src = flow_path.read_text(encoding="utf-8")
        assert "captured.write_text(" not in src
        assert "captured.chmod(0o600)" not in src

    def test_windows_process_start_stamp_refuses_bare_wmic_without_systemroot(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SystemRoot", raising=False)
        monkeypatch.delenv("WINDIR", raising=False)
        monkeypatch.setattr(lock_module, "trusted_system_path_dirs", lambda: ())
        called = False

        def fail_run(*_a, **_k):
            nonlocal called
            called = True
            raise AssertionError("bare wmic must not be invoked")

        monkeypatch.setattr(lock_module.subprocess, "run", fail_run)
        assert lock_module._windows_process_start_stamp(12345) is None
        assert called is False

    def test_cmd_plan_cyberark_json_uses_bounded_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from keeper_manifest.cli import main

        big = tmp_path / "cyberark.json"
        big.write_text(json.dumps({"accounts": []}) + (" " * 2048), encoding="utf-8")
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", "128")
        res = CliRunner().invoke(main, ["import", "--cyberark-json", str(big)])
        assert res.exit_code != 0
        assert "KEEPER_MANIFEST_MAX_MANIFEST_BYTES" in res.output or isinstance(
            res.exception, ValueError
        )
