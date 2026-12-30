"""Unit tests for the 6 single-owner core boundary modules."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from keeper_manifest.core.boundaries import (
    env_export,
    fs,
    identity,
    output,
    untrusted_input,
)
from keeper_manifest.core.boundaries import (
    exec as km_exec,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import PreparedPlan, build_plan
from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.core.safe_subprocess import scrubbed_env


class TestFsBoundary:
    def test_requires_typed_root(self, tmp_path: Path) -> None:
        with pytest.raises(TypeError, match="typed root"):
            fs.read_text(tmp_path, "a.txt")  # type: ignore[arg-type]

    def test_workspace_atomic_write_and_read(self, tmp_path: Path) -> None:
        root = fs.WorkspaceRoot(tmp_path)
        written = fs.write_text_atomic(root, "sub/hello.txt", "world")
        assert written.exists()
        assert fs.read_text(root, "sub/hello.txt") == "world"
        if os.name == "posix":
            assert (written.stat().st_mode & 0o777) == 0o600
        assert fs.exists(root, "sub/hello.txt") is True
        assert fs.unlink_if_exists(root, "sub/hello.txt") is True
        assert fs.exists(root, "sub/hello.txt") is False

    def test_workspace_bytes_atomic_and_lock(self, tmp_path: Path) -> None:
        root = fs.WorkspaceRoot(tmp_path)
        p = fs.write_bytes_atomic(root, "bin/data.bin", b"\x00\x01\x02")
        assert fs.read_bytes(root, "bin/data.bin") == b"\x00\x01\x02"
        assert p.is_file()
        with fs.open_locked_binary(root, "state.lock") as fh:
            fh.write(b"ok")

    def test_workspace_rejects_escape_and_symlink(self, tmp_path: Path) -> None:
        root_dir = tmp_path / "ws"
        root_dir.mkdir()
        outside = tmp_path / "secret.txt"
        outside.write_text("topsecret", encoding="utf-8")
        ws = fs.WorkspaceRoot(root_dir)
        with pytest.raises(ValueError):
            fs.read_text(ws, "../secret.txt")
        with pytest.raises(ValueError):
            fs.write_text_atomic(ws, ".git/hooks/pre-commit", "bad")
        if os.name == "posix":
            link = root_dir / "link.txt"
            link.symlink_to(outside)
            with pytest.raises((ValueError, ResourceLimitError)):
                fs.read_text(ws, "link.txt")
            with pytest.raises((ValueError, ResourceLimitError)):
                fs.write_text_atomic(ws, "link.txt", "overwrite")

    def test_private_temp_root_mode_and_cleanup(self) -> None:
        with fs.private_temp_root() as tmp:
            if os.name == "posix":
                assert (tmp.path.stat().st_mode & 0o777) == 0o700
            fs.write_text_atomic(tmp, "note.txt", "ephemeral")
            assert fs.read_text(tmp, "note.txt") == "ephemeral"
            saved_path = tmp.path
        assert not saved_path.exists()

    def test_operator_output_root_creates_dir(self, tmp_path: Path) -> None:
        out_dir = tmp_path / "new-out"
        with fs.OperatorOutputRoot(out_dir) as root:
            p = fs.write_text_atomic(root, "report.txt", "ok")
            assert p.read_text(encoding="utf-8") == "ok"

    def test_pinned_dirfd_survives_directory_swap(self, tmp_path: Path) -> None:
        if os.name != "posix":
            pytest.skip("POSIX dir_fd rename semantics")
        orig = tmp_path / "orig"
        moved = tmp_path / "orig-moved"
        decoy = tmp_path / "decoy"
        orig.mkdir()
        decoy.mkdir()
        (orig / "data.txt").write_text("authentic", encoding="utf-8")
        (decoy / "data.txt").write_text("attacker", encoding="utf-8")
        with fs.WorkspaceRoot(orig) as ws:
            orig.rename(moved)
            decoy.rename(orig)
            assert fs.read_text(ws, "data.txt") == "authentic"
            fs.write_text_atomic(ws, "written.txt", "pinned-only")
        assert (moved / "written.txt").read_text(encoding="utf-8") == "pinned-only"
        assert not (orig / "written.txt").exists()
        with pytest.raises(RuntimeError, match="closed"):
            fs.read_text(ws, "data.txt")


class TestExecBoundary:
    def test_trusted_tool_exec_python_isolated(self) -> None:
        runner = km_exec.TrustedToolExec(timeout=15.0)
        res = runner.run_python(
            ["-c", "import sys; print(sys.flags.isolated, sys.flags.safe_path)"]
        )
        assert res.returncode == 0
        assert res.stdout.strip() == "1 True"

    def test_trusted_tool_exec_rejects_bad_argv_and_env(self) -> None:
        runner = km_exec.TrustedToolExec()
        with pytest.raises(ValueError):
            runner.run("echo hello")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            runner.run(["echo", "bad\x00arg"])
        for bad_key in (
            "LD_PRELOAD",
            "GIT_SSH_COMMAND",
            "PYTHONPATH",
            "PATH",
            "TMPDIR",
            "TEMP",
            "TMP",
            "CUSTOM_UNLISTED",
        ):
            with pytest.raises(ValueError):
                runner.run([sys.executable, "-c", "pass"], env_extra={bad_key: "x"})

    def test_user_command_exec_resolves_and_runs_without_shell(self, tmp_path: Path) -> None:
        cmd = km_exec.UserCommandExec.resolve_and_audit(
            [sys.executable, "-c", "import sys; print(sys.argv[1])", "$(echo injected)"],
            cwd=tmp_path,
        )
        res = km_exec.UserCommandExec.run(cmd, env=scrubbed_env())
        assert res.returncode == 0
        for bad_var in (
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "BASH_FUNC_foo%%",
            "BASH_FUNC_which%%",
            "BASH_ENV",
            "ENV",
            "IFS",
            "PROMPT_COMMAND",
        ):
            with pytest.raises(ValueError, match="forbids dangerous environment variable"):
                km_exec.UserCommandExec.run(cmd, env={**scrubbed_env(), bad_var: "evil"})

        from keeper_manifest.core.child_cwd import child_env_for_private_cwd

        scrubbed_child = child_env_for_private_cwd(
            {
                **scrubbed_env(),
                "BASH_FUNC_which%%": "() { /usr/bin/which $@; }",
                "PROMPT_COMMAND": "echo hi",
            }
        )
        assert "BASH_FUNC_which%%" not in scrubbed_child
        assert "PROMPT_COMMAND" not in scrubbed_child
        assert km_exec.UserCommandExec.run(cmd, env=scrubbed_child).returncode == 0

    def test_user_command_exec_rejects_forged_command(self, tmp_path: Path) -> None:
        with pytest.raises(TypeError, match="resolve_and_audit"):
            km_exec.UserCommandExec.run(
                km_exec.ResolvedUserCommand(
                    executable=sys.executable,
                    args=("-c", "pass"),
                    cwd=str(tmp_path),
                    _file_id=(0, 0),
                    _cwd_id=(0, 0),
                    _token=object(),
                ),
                env=scrubbed_env(),
            )

    def test_user_command_exec_rejects_relative_path(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Relative executable"):
            km_exec.UserCommandExec.resolve_and_audit(["./evil.sh"], cwd=tmp_path)

    def test_repo_tool_exec_bytes_bounded(self, tmp_path: Path) -> None:
        runner = km_exec.RepoToolExec(timeout=10.0)
        rc, out, _err = runner.run_bytes_bounded(
            [sys.executable, "-c", "print('hello')"],
            cwd=tmp_path,
            env=scrubbed_env(),
            max_stdout_bytes=64,
        )
        assert rc == 0
        assert out.strip() == b"hello"
        with pytest.raises(ValueError, match="exceeded"):
            runner.run_bytes_bounded(
                [sys.executable, "-c", "print('x' * 200)"],
                cwd=tmp_path,
                env=scrubbed_env(),
                max_stdout_bytes=32,
            )

    def test_repo_tool_exec_filters_env_and_hides_raw_helpers(self, tmp_path: Path) -> None:
        assert "resolve_executable" not in km_exec.__all__
        assert "scrubbed_env" not in km_exec.__all__
        assert not hasattr(km_exec, "resolve_executable")
        assert not hasattr(km_exec, "scrubbed_env")
        runner = km_exec.RepoToolExec(timeout=10.0)
        rc, out, _err = runner.run_bytes_bounded(
            [
                sys.executable,
                "-c",
                "import json, os; print(json.dumps(sorted(os.environ.keys())))",
            ],
            cwd=tmp_path,
            env={
                "PATH": os.environ.get("PATH", ""),
                "LANG": "C",
                "GIT_PAGER": "evil",
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_GLOBAL": "/tmp/evil.gitconfig",
                "LD_PRELOAD": "/tmp/evil.so",
                "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
                "PYTHONPATH": "/tmp/evil",
                "AMBIENT_SECRET_TOKEN": "canary-value",  # pragma: allowlist secret
            },
            max_stdout_bytes=4096,
        )
        assert rc == 0
        import json

        seen = set(json.loads(out.decode("utf-8")))
        for forbidden in (
            "GIT_PAGER",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_GLOBAL",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONPATH",
            "AMBIENT_SECRET_TOKEN",
        ):
            assert forbidden not in seen


class TestEnvExportBoundary:
    def test_render_posix_export_line_benign_and_quoted(self) -> None:
        assert env_export.render_posix_export_line("APP_TOKEN", "a b'c$(id)") == (
            "export APP_TOKEN='a b'\"'\"'c$(id)'"
        )

    @pytest.mark.parametrize("name", ["LD_PRELOAD", "PATH", "GIT_SSH_COMMAND", "BAD-NAME", "1ABC"])
    def test_rejects_dangerous_or_invalid_names(self, name: str) -> None:
        with pytest.raises(ValueError):
            env_export.render_posix_export_line(name, "x")

    def test_fs_mode_and_windows_names_all_os(self, tmp_path: Path) -> None:
        with fs.WorkspaceRoot(tmp_path) as root:
            assert not hasattr(root, "resolve")
            assert isinstance(root.display_path("ok.txt"), str)
            for bad_name in ("CON", "NUL.txt", "file.txt:stream", "dir/COM1/a.txt"):
                with pytest.raises(ValueError, match="rejected"):
                    fs.write_text_atomic(root, bad_name, "x")
            for bad_mode in (0o644, 0o666, 0o4600, 0o2600, 0o1600):
                with pytest.raises(ValueError):
                    fs.write_text_atomic(root, "m.txt", "x", mode=bad_mode)
                with pytest.raises(ValueError):
                    fs.write_bytes_atomic(root, "m.bin", b"x", mode=bad_mode)
                with pytest.raises(ValueError):
                    fs.mkdir(root, "d", mode=bad_mode)
                with pytest.raises(ValueError):
                    with fs.open_locked_binary(root, "m.lock", file_mode=bad_mode):
                        pass
            with pytest.raises(ValueError, match="allow_executable"):
                fs.write_text_atomic(root, "run.sh", "#!/bin/sh\n", mode=0o700)
            p = fs.write_text_atomic(
                root, "run.sh", "#!/bin/sh\n", mode=0o700, allow_executable=True
            )
            if os.name == "posix":
                assert (p.stat().st_mode & 0o777) == 0o700

    def test_render_keeper_manifest_env_eval(self) -> None:
        assert (
            env_export.render_keeper_manifest_env_eval(
                provider="commander",
                manifest_path="dir/my manifest's $(id).yaml",
                reveal=False,
            )
            == 'eval "$(keeper-manifest --provider commander '
            "env --manifest 'dir/my manifest'\"'\"'s $(id).yaml' --export)\""
        )
        assert env_export.render_keeper_manifest_env_eval(
            provider="mock",
            manifest_path="m.yaml",
            reveal=True,
        ).endswith('--export --reveal)"')
        assert env_export.render_ksm_env_eval_hint() == 'eval "$(./ksm-env.sh)"'
        assert not hasattr(env_export, "render_posix_eval_command")
        with pytest.raises(ValueError, match="provider"):
            env_export.render_keeper_manifest_env_eval(provider="evil", manifest_path="m.yaml")
        with pytest.raises(ValueError):
            env_export.render_keeper_manifest_env_eval(provider="mock", manifest_path="")
        with pytest.raises(ValueError):
            env_export.render_keeper_manifest_env_eval(provider="mock", manifest_path="a\nb.yaml")


class TestIdentityBoundary:
    def _evidence(self, *, uid: str = "20", resource_type: str = "record", **overrides):
        kwargs = {
            "tenant_id": "tenant-1",
            "mc_context_id": "standalone",
            "resource_type": resource_type,
            "native_uid": uid,
            "observed_revision": "rev-1",
            "owner_proof": True,
        }
        kwargs.update(overrides)
        return identity.issue_provider_evidence(**kwargs)

    def test_numeric_id_first_and_ambiguity(self) -> None:
        items = [
            {"id": "10", "name": "dup"},
            {"id": "20", "name": "dup"},
        ]
        ev = self._evidence(uid="20")
        target = identity.verify_numeric_id_first(
            items,
            id_key=lambda r: r["id"],
            name_key=lambda r: r["name"],
            evidence=ev,
            target_id="20",
            target_name="dup",
            entity_label="role",
        )
        assert target.identifier == "20"
        assert target.matched_by == "id"
        with pytest.raises(ValueError, match="ambiguous"):
            identity.verify_numeric_id_first(
                items,
                id_key=lambda r: r["id"],
                name_key=lambda r: r["name"],
                evidence=ev,
                target_name="dup",
                entity_label="role",
            )

        # Default casefold + NFKC ambiguity on name lookup.
        unicode_items = [
            {"id": "1", "name": "Admin"},
            {"id": "2", "name": "\uff41dmin"},
        ]
        with pytest.raises(ValueError, match="ambiguous"):
            identity.verify_numeric_id_first(
                unicode_items,
                id_key=lambda r: r["id"],
                name_key=lambda r: r["name"],
                evidence=self._evidence(uid="1"),
                target_name="admin",
                entity_label="role",
            )

        # Numeric-ID vs name cross-collision must fail closed.
        cross_items = [
            {"id": "42", "name": "real-target"},
            {"id": "99", "name": "\uff14\uff12"},
        ]
        with pytest.raises(ValueError, match="collides with name"):
            identity.verify_numeric_id_first(
                cross_items,
                id_key=lambda r: r["id"],
                name_key=lambda r: r["name"],
                evidence=self._evidence(uid="42"),
                target_id="42",
                entity_label="role",
            )

    def test_private_token_evidence_and_single_use_lease(self) -> None:
        ev = self._evidence(uid="1")
        with pytest.raises(TypeError):
            identity.ProviderEvidenceToken(
                "t", "mc", "record", "1", "r1", True, 0.0, 60.0, _token=object()
            )
        with pytest.raises(TypeError):
            identity.VerifiedTarget("1", {}, "id", ev, _token=object())
        with pytest.raises(TypeError):
            identity.WriteLease("1", "update", ev, _token=object())
        with pytest.raises(TypeError):
            identity.CreateLease("rec", "u1", ev, _token=object())

        # Reject missing authority fields or raw dict/string evidence.
        for missing_key in ("tenant_id", "mc_context_id", "observed_revision"):
            with pytest.raises(ValueError):
                self._evidence(**{missing_key: ""})
        with pytest.raises(PermissionError, match="owner_proof"):
            self._evidence(owner_proof=False)
        expired_ev = self._evidence(uid="1", observed_at_monotonic=0.0, ttl_seconds=1.0)
        with pytest.raises(TypeError):
            identity.verify_numeric_id_first(
                [{"id": "1", "name": "a"}],
                id_key=lambda r: r["id"],
                name_key=lambda r: r["name"],
                evidence={"tenant_id": "t"},  # type: ignore[arg-type]
                target_id="1",
            )
        with pytest.raises(PermissionError, match="expired"):
            identity.issue_create_lease("record", "r1", evidence=expired_ev)

        t = identity.verify_numeric_id_first(
            [{"id": "1", "name": "a"}],
            id_key=lambda r: r["id"],
            name_key=lambda r: r["name"],
            evidence=ev,
            target_id="1",
        )
        lease = identity.issue_write_lease(t, "update")
        with pytest.raises(PermissionError):
            lease.consume("2", "update")
        lease.consume("1", "update")
        with pytest.raises(RuntimeError, match="already been consumed"):
            lease.consume("1", "update")

        c_lease = identity.issue_create_lease("record", "r1", evidence=ev)
        c_lease.consume("record", "r1")
        with pytest.raises(RuntimeError, match="already been consumed"):
            c_lease.consume("record", "r1")


class TestOutputBoundary:
    def test_typed_encoders_neutralize_hostile_input(self) -> None:
        hostile = "\x1b[31mhi\x1b[0m\n=cmd|'/c calc'!A0 `[x]` <script>"
        wrapped = output.UntrustedText(hostile)
        assert "\x1b" not in wrapped.to_terminal_line()
        assert "\n" not in wrapped.to_terminal_line()
        assert "\\[" in wrapped.to_rich_cell()
        assert "&lt;script&gt;" in wrapped.to_markdown_span()
        assert "&lt;script&gt;" in wrapped.to_slack_mrkdwn()
        assert str(output.csv_cell("=SUM(A1)")).startswith("'=")
        fence = output.markdown_fence("```nested```", lang="bash")
        assert fence.startswith("````bash\n")
        assert output.shell_arg_hint("bad\narg") is None
        assert output.shell_arg_hint("-flag", is_path=True) == "./-flag"

    def test_emit_rich_segments_and_table(self) -> None:
        from rich.console import Console

        buf = Console(record=True, width=120, force_terminal=False)
        output.emit_rich_segments(
            [("Status: ", "bold"), ("[red]raw[/red]\x1b[31m!", "cyan")],
            console=buf,
        )
        out_text = buf.export_text()
        assert "Status: [red]raw[/red]!" in out_text
        assert "\x1b" not in out_text

        buf2 = Console(record=True, width=120, force_terminal=False)
        output.emit_rich_table(
            None,
            ("Col",),
            [["[bold]val[/bold]"]],
            console=buf2,
            header_style="bold cyan",
        )
        assert "val" in buf2.export_text()

        buf3 = Console(record=True, width=120, force_terminal=False, markup=True)
        output.emit_rich_line("[link=https://evil.example]click[/link]", style="bold", console=buf3)
        assert "[link=https://evil.example]click[/link]" in buf3.export_text()
        slack = output.slack_mrkdwn("<!channel> <@U1> <#C1> *b* _i_ ~s~ a·b `code` | pipe")
        assert "&lt;!channel&gt;" in slack
        assert "&lt;@U1&gt;" in slack
        assert "&lt;#C1&gt;" in slack
        assert "\\*b\\*" in slack
        assert "\\_i\\_" in slack
        assert "\\~s\\~" in slack
        assert "·" not in slack
        assert "`" not in slack

    def test_emit_terminal_raw_redacts_by_default(self, capsys: pytest.CaptureFixture[str]) -> None:
        secret = "password=SuperSecretCanaryValue123"  # pragma: allowlist secret
        output.emit_terminal_raw(secret)
        captured = capsys.readouterr().out
        assert "SuperSecretCanaryValue123" not in captured

    def test_gate_forbids_evidence_minting_outside_providers(self) -> None:
        import importlib.util

        gate_path = (
            Path(__file__).resolve().parents[2] / "scripts" / "security" / "core_boundary_gate.py"
        )
        spec = importlib.util.spec_from_file_location("core_boundary_gate", gate_path)
        assert spec is not None and spec.loader is not None
        gate_mod = importlib.util.module_from_spec(spec)
        import sys as _sys

        _sys.modules[spec.name] = gate_mod
        spec.loader.exec_module(gate_mod)
        snippet = (
            "from keeper_manifest.core.boundaries.identity import issue_provider_evidence as mint\n"
            "mint(tenant_id='t', mc_context_id='m', resource_type='r', "
            "native_uid='1', observed_revision='v1', owner_proof=True)\n"
        )
        outside = gate_mod.scan_source(snippet, "src/keeper_manifest/cli/evil.py")
        assert any(v.rule == "forbid-evidence-minting-outside-providers" for v in outside)
        inside = gate_mod.scan_source(snippet, "src/keeper_manifest/providers/mock_provider.py")
        assert not any(v.rule == "forbid-evidence-minting-outside-providers" for v in inside)


class TestUntrustedInputBoundary:
    def test_yaml_and_json_bounded(self, tmp_path: Path) -> None:
        root = fs.WorkspaceRoot(tmp_path)
        fs.write_text_atomic(root, "ok.yaml", "a: 1\nb: two\n")
        assert untrusted_input.read_yaml_bounded(root, "ok.yaml") == {"a": 1, "b": "two"}
        fs.write_text_atomic(root, "dup.yaml", "a: 1\na: 2\n")
        with pytest.raises(ResourceLimitError):
            untrusted_input.read_yaml_bounded(root, "dup.yaml")
        fs.write_text_atomic(root, "ok.json", '{"x": [1, 2]}')
        assert untrusted_input.read_json_bounded(root, "ok.json") == {"x": [1, 2]}
        fs.write_text_atomic(root, "deep.json", "[" * 100 + "]" * 100)
        with pytest.raises(ResourceLimitError):
            untrusted_input.read_json_bounded(root, "deep.json", max_depth=16)

    def test_prepared_plan_digest_and_max_deletes(self, tmp_path: Path) -> None:
        import json

        with fs.WorkspaceRoot(tmp_path) as root:
            plan = build_plan(
                "demo",
                [
                    Change(ChangeKind.DELETE, "r1", "record", "One", keeper_uid="u1", revision=1),
                    Change(ChangeKind.DELETE, "r2", "record", "Two", keeper_uid="u2", revision=2),
                ],
                ["r1", "r2"],
            )
            prepared = PreparedPlan.from_plan(plan)
            _, digest = untrusted_input.write_prepared_plan(
                root,
                "plan.json",
                prepared,
                tenant_id="tenant-1",
                mc_context_id=None,
                max_deletes=2,
            )
            loaded = untrusted_input.verify_prepared_plan_file(
                root,
                "plan.json",
                expected_sha256=digest,
                expected_intent_digest=prepared.intent_digest,
                expected_tenant_id="tenant-1",
                expected_mc_context_id=None,
                max_deletes=2,
            )
            assert loaded["delete_count"] == 2
            with pytest.raises(ValueError, match="max_deletes"):
                untrusted_input.verify_prepared_plan_file(
                    root,
                    "plan.json",
                    expected_sha256=digest,
                    expected_tenant_id="tenant-1",
                    max_deletes=1,
                )
            with pytest.raises(ValueError, match="digest mismatch"):
                untrusted_input.verify_prepared_plan_file(
                    root,
                    "plan.json",
                    expected_sha256="0" * 64,
                    expected_tenant_id="tenant-1",
                )
            with pytest.raises(ValueError, match="tenant_id"):
                untrusted_input.verify_prepared_plan_file(
                    root,
                    "plan.json",
                    expected_sha256=digest,
                    expected_tenant_id="other-tenant",
                )
            with pytest.raises(ValueError, match="expected_tenant_id"):
                untrusted_input.verify_prepared_plan_file(
                    root,
                    "plan.json",
                    expected_sha256=digest,
                    expected_tenant_id="",
                )

            # Reject floats at any depth.
            with pytest.raises(ValueError, match="float"):
                untrusted_input.compute_canonical_sha256({"nested": [{"x": 1.5}]})
            float_doc = dict(loaded)
            float_doc["extra"] = {"ratio": 0.5}
            fs.write_text_atomic(root, "float.json", json.dumps(float_doc))
            with pytest.raises(ValueError, match="float"):
                untrusted_input.verify_prepared_plan_file(
                    root,
                    "float.json",
                    expected_sha256="0" * 64,
                    expected_tenant_id="tenant-1",
                )

            # Default max_deletes is 0 when omitted; duplicate steps key is not emitted and mismatches fail.
            assert "steps" not in loaded
            with pytest.raises(ValueError, match="max_deletes"):
                untrusted_input.serialize_prepared_plan(prepared, tenant_id="tenant-1")
            tampered_steps = dict(loaded)
            tampered_steps["steps"] = []
            steps_digest = untrusted_input.compute_canonical_sha256(tampered_steps)
            fs.write_text_atomic(root, "bad-steps.json", json.dumps(tampered_steps))
            with pytest.raises(ValueError, match="steps"):
                untrusted_input.verify_prepared_plan_file(
                    root,
                    "bad-steps.json",
                    expected_sha256=steps_digest,
                    expected_tenant_id="tenant-1",
                )

            # Reject bool/dict/list revisions on update/delete operations.
            for bad_rev in (True, False, {"r": 1}, ["r1"]):
                bad_rev_doc = dict(loaded)
                bad_rev_doc["operations"] = [
                    {**loaded["operations"][0], "revision": bad_rev, "preconditions": []},
                    loaded["operations"][1],
                ]
                bad_rev_digest = untrusted_input.compute_canonical_sha256(bad_rev_doc)
                fs.write_text_atomic(root, "bad-rev.json", json.dumps(bad_rev_doc))
                with pytest.raises(ValueError, match="revision or precondition"):
                    untrusted_input.verify_prepared_plan_file(
                        root,
                        "bad-rev.json",
                        expected_sha256=bad_rev_digest,
                        expected_tenant_id="tenant-1",
                    )

            # Reject missing mandatory authority fields & delete without revision/precondition.
            for missing_field in ("tenant_id", "mc_context_id", "max_deletes"):
                broken = dict(loaded)
                broken.pop(missing_field)
                bad_digest = untrusted_input.compute_canonical_sha256(broken)
                fs.write_text_atomic(root, f"missing-{missing_field}.json", json.dumps(broken))
                with pytest.raises(ValueError, match=missing_field):
                    untrusted_input.verify_prepared_plan_file(
                        root,
                        f"missing-{missing_field}.json",
                        expected_sha256=bad_digest,
                        expected_tenant_id="tenant-1",
                    )

            no_rev_plan = build_plan(
                "demo",
                [Change(ChangeKind.DELETE, "r1", "record", "One", keeper_uid="u1")],
                ["r1"],
            )
            with pytest.raises(ValueError, match="revision or precondition"):
                untrusted_input.write_prepared_plan(
                    root,
                    "norev.json",
                    PreparedPlan.from_plan(no_rev_plan),
                    tenant_id="tenant-1",
                    mc_context_id=None,
                    max_deletes=1,
                )

    def test_apply_approval_binding_and_delete_cap(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        import click

        from keeper_manifest.cli._apply.flow import _enforce_plan_approval_and_delete_cap
        from keeper_manifest.core.apply_state import DurableContextIdentity
        from keeper_manifest.core.errors import CapabilityError

        plan = build_plan(
            "demo",
            [
                Change(ChangeKind.DELETE, "r1", "record", "One", keeper_uid="u1", revision=1),
                Change(ChangeKind.DELETE, "r2", "record", "Two", keeper_uid="u2", revision=2),
            ],
            ["r1", "r2"],
        )
        verified_live_id = DurableContextIdentity(
            provider="commander",
            principal="acct-1",
            tenant_id="tenant-1",
            account_binding_verified=True,
        )
        prepared = PreparedPlan.from_plan(plan, context=verified_live_id)
        with fs.WorkspaceRoot(tmp_path) as root:
            plan_path, digest = untrusted_input.write_prepared_plan(
                root,
                "prepared.json",
                prepared,
                tenant_id="tenant-1",
                mc_context_id=None,
                max_deletes=2,
            )
        rt = SimpleNamespace(CapabilityError=CapabilityError)

        # Delete cap enforced regardless of provider.
        mock_ctx = click.Context(click.Command("apply"), obj={"provider": "mock"})
        with pytest.raises(CapabilityError, match="max-deletes"):
            _enforce_plan_approval_and_delete_cap(
                rt,
                mock_ctx,
                SimpleNamespace(
                    auto_approve=False,
                    dry_run=False,
                    plan_file=None,
                    expected_plan_sha256=None,
                    prebuilt_plan=None,
                    max_deletes=1,
                ),
                plan,
            )

        # 100% delete guard fires before live --auto-approve unless explicitly confirmed.
        unverified_live_ctx = click.Context(
            click.Command("apply"),
            obj={"provider": "commander", "tenant_id": "tenant-1"},
        )
        with pytest.raises(CapabilityError, match="refusing to delete 100%"):
            _enforce_plan_approval_and_delete_cap(
                rt,
                unverified_live_ctx,
                SimpleNamespace(
                    auto_approve=True,
                    dry_run=False,
                    plan_file=None,
                    expected_plan_sha256=None,
                    prebuilt_plan=None,
                    max_deletes=None,
                    allow_empty_delete=False,
                ),
                plan,
            )

        # Live non-mock --auto-approve without binding fails closed.
        with pytest.raises(CapabilityError, match="live --auto-approve requires"):
            _enforce_plan_approval_and_delete_cap(
                rt,
                unverified_live_ctx,
                SimpleNamespace(
                    auto_approve=True,
                    dry_run=False,
                    plan_file=None,
                    expected_plan_sha256=None,
                    prebuilt_plan=None,
                    max_deletes=None,
                    allow_empty_delete=True,
                ),
                plan,
            )

        # --plan without --expected-plan-sha256 fails closed.
        with pytest.raises(CapabilityError, match="--expected-plan-sha256"):
            _enforce_plan_approval_and_delete_cap(
                rt,
                unverified_live_ctx,
                SimpleNamespace(
                    auto_approve=True,
                    dry_run=False,
                    plan_file=plan_path,
                    expected_plan_sha256=None,
                    prebuilt_plan=None,
                    max_deletes=None,
                    allow_empty_delete=True,
                ),
                plan,
            )

        # Unverified live context with --plan fails closed.
        with pytest.raises(CapabilityError, match="provider-verified tenant and principal"):
            _enforce_plan_approval_and_delete_cap(
                rt,
                unverified_live_ctx,
                SimpleNamespace(
                    auto_approve=True,
                    dry_run=False,
                    plan_file=plan_path,
                    expected_plan_sha256=digest,
                    prebuilt_plan=None,
                    max_deletes=2,
                ),
                plan,
            )

        # Verified live context with matching external digest and delete cap succeeds.
        live_ctx = click.Context(
            click.Command("apply"),
            obj={
                "provider": "commander",
                "tenant_id": "tenant-1",
                "_apply_plan_context_identity": verified_live_id,
            },
        )
        _enforce_plan_approval_and_delete_cap(
            rt,
            live_ctx,
            SimpleNamespace(
                auto_approve=True,
                dry_run=False,
                plan_file=plan_path,
                expected_plan_sha256=digest,
                prebuilt_plan=None,
                max_deletes=2,
            ),
            plan,
        )

    def test_audit_chain_and_journal_require_typed_root(self, tmp_path: Path) -> None:
        with pytest.raises(TypeError, match="typed root"):
            untrusted_input.verify_audit_chain_file(tmp_path, "audit.log")  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="typed root"):
            untrusted_input.open_run_journal(tmp_path, "m.yaml", "0" * 64)  # type: ignore[arg-type]


class TestExtendedFsBoundaryHelpers:
    def test_read_bytes_with_stat_and_nofollow_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with fs.WorkspaceRoot(tmp_path) as root:
            fs.write_text_atomic(root, "data.txt", "hello")
            data, st = fs.read_bytes_with_stat(root, "data.txt", reject_hardlinks=True)
            assert data == b"hello"
            assert st.st_size == 5
            assert st.st_nlink == 1

            # Hardlink rejection.
            if hasattr(os, "link"):
                os.link(tmp_path / "data.txt", tmp_path / "hard.txt")
                with pytest.raises(ValueError, match="hardlink"):
                    fs.read_bytes_with_stat(root, "hard.txt", reject_hardlinks=True)

            # Symlink rejection both with and without O_NOFOLLOW.
            if os.name == "posix":
                link = tmp_path / "sym.txt"
                link.symlink_to(tmp_path / "data.txt")
                with pytest.raises(ValueError, match="symlink"):
                    fs.read_bytes_with_stat(root, "sym.txt")
                monkeypatch.setattr(os, "O_NOFOLLOW", 0, raising=False)
                assert fs.read_bytes_with_stat(root, "data.txt")[0] == b"hello"
                with pytest.raises(ValueError, match="symlink"):
                    fs.read_bytes_with_stat(root, "sym.txt")

    def test_open_regular_rw_no_follow_and_chmod(self, tmp_path: Path) -> None:
        with fs.WorkspaceRoot(tmp_path) as root:
            with fs.open_regular_rw_no_follow(root, "state.lock", file_mode=0o600) as handle:
                handle.write(b"locked")
                handle.flush()
            if os.name == "posix":
                assert stat.S_IMODE((tmp_path / "state.lock").stat().st_mode) == 0o600
                (tmp_path / "state.lock").chmod(0o644)
                assert fs.chmod_regular_no_follow(root, "state.lock", 0o600) is True
                assert stat.S_IMODE((tmp_path / "state.lock").stat().st_mode) == 0o600
            assert fs.chmod_regular_no_follow(root, "missing.lock", 0o600) is False
            with pytest.raises(ValueError, match="group or other"):
                fs.chmod_regular_no_follow(root, "state.lock", 0o644)
            with pytest.raises(ValueError, match="group or other"):
                fs.open_regular_rw_no_follow(root, "bad.lock", file_mode=0o666)
            if hasattr(os, "link"):
                os.link(tmp_path / "state.lock", tmp_path / "state-hard.lock")
                with pytest.raises(ValueError, match="hardlink"):
                    fs.open_regular_rw_no_follow(root, "state-hard.lock", reject_hardlinks=True)
            if os.name == "posix":
                sym = tmp_path / "state-sym.lock"
                sym.symlink_to(tmp_path / "state.lock")
                with pytest.raises(ValueError, match="symlink"):
                    fs.open_regular_rw_no_follow(root, "state-sym.lock")
                with pytest.raises(ValueError, match="symlink"):
                    fs.chmod_regular_no_follow(root, "state-sym.lock", 0o600)

    def test_read_projected_token_file(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "..2026_12_26"
        data_dir.mkdir()
        real_tok = data_dir / "token"
        real_tok.write_bytes(b"header.payload.sig")
        if os.name == "posix":
            (tmp_path / "..data").symlink_to(data_dir)
            tok_link = tmp_path / "token"
            tok_link.symlink_to(Path("..data") / "token")
            assert fs.read_projected_token_file(tok_link) == b"header.payload.sig"
        else:
            assert fs.read_projected_token_file(real_tok) == b"header.payload.sig"
        with pytest.raises(ValueError, match="65536"):
            fs.read_projected_token_file(real_tok, max_bytes=65537)
        with pytest.raises(ValueError, match="regular file"):
            fs.read_projected_token_file(tmp_path)
        big = tmp_path / "big"
        big.write_bytes(b"x" * 100)
        with pytest.raises(ResourceLimitError):
            fs.read_projected_token_file(big, max_bytes=50)

    def test_reject_symlink_path_and_publish_staged_bundle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json
        from pathlib import PurePosixPath

        parent = tmp_path / "parent"
        parent.mkdir(mode=0o755)
        target = parent / "bundle-out"

        def _build_receipt(artifacts: list[dict[str, object]]) -> tuple[dict[str, object], str]:
            doc: dict[str, object] = {"status": "published", "artifacts": artifacts}
            return doc, json.dumps(doc, indent=2) + "\n"

        # Initial publish into new directory does not chmod existing parent dir.
        doc = fs.publish_staged_bundle(
            target,
            [
                (PurePosixPath("cfg.yaml"), "k: v\n", 0o600),
                (PurePosixPath("sub/run.sh"), "#!/bin/sh\necho ok\n", 0o700),
            ],
            receipt_filename="receipt.json",
            build_receipt=_build_receipt,
        )
        assert doc["status"] == "published"
        assert (target / "cfg.yaml").read_text(encoding="utf-8") == "k: v\n"
        assert (target / "receipt.json").is_file()
        if os.name == "posix":
            assert stat.S_IMODE(parent.stat().st_mode) == 0o755
            assert stat.S_IMODE((target / "cfg.yaml").stat().st_mode) == 0o600
            assert stat.S_IMODE((target / "sub" / "run.sh").stat().st_mode) == 0o700
            assert stat.S_IMODE((target / "receipt.json").stat().st_mode) == 0o600

        # Symlink target rejected before staging.
        if os.name == "posix":
            sym_target = parent / "sym-out"
            sym_target.symlink_to(target)
            with pytest.raises(ValueError, match="symlink"):
                fs.reject_symlink_path(sym_target)
            with pytest.raises(ValueError, match="symlink"):
                fs.publish_staged_bundle(
                    sym_target,
                    [(PurePosixPath("cfg.yaml"), "k: v2\n", 0o600)],
                    receipt_filename="receipt.json",
                    build_receipt=_build_receipt,
                )

        # Rollback restores previous file when commit fails mid-way.
        real_rename = os.rename
        real_replace = os.replace
        calls = {"n": 0}

        def _flaky_rename(
            src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
        ) -> None:
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("simulated rename failure")
            real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        def _flaky_replace(
            src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        ) -> None:
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("simulated rename failure")
            real_replace(src, dst)

        monkeypatch.setattr(fs.os, "rename", _flaky_rename)
        if os.name == "nt":
            monkeypatch.setattr(fs.os, "replace", _flaky_replace)
        with pytest.raises(OSError, match="simulated rename failure"):
            fs.publish_staged_bundle(
                target,
                [
                    (PurePosixPath("cfg.yaml"), "k: NEW\n", 0o600),
                    (PurePosixPath("extra.txt"), "boom\n", 0o600),
                ],
                receipt_filename="receipt.json",
                build_receipt=_build_receipt,
            )
        assert (target / "cfg.yaml").read_text(encoding="utf-8") == "k: v\n"
        assert not (target / "extra.txt").exists()


class TestCodex217And218Regressions:
    def test_open_run_journal_refuses_symlink_escape(self, tmp_path: Path) -> None:
        if os.name != "posix":
            pytest.skip("POSIX symlinks required")
        ws = tmp_path / "ws"
        ws.mkdir()
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_file = outside_dir / "manifest.yaml"
        outside_file.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
        (ws / "link.yaml").symlink_to(outside_file)
        with fs.WorkspaceRoot(ws) as root:
            with pytest.raises(ValueError, match="symlink"):
                untrusted_input.open_run_journal(root, "link.yaml", "a" * 64)
        assert not (outside_dir / "manifest.yaml.keeper-manifest-journal").exists()
        assert not (outside_dir / "link.yaml.keeper-manifest-journal").exists()

    def test_open_run_journal_stays_pinned_across_root_swap(self, tmp_path: Path) -> None:
        import hashlib

        if os.name != "posix":
            pytest.skip("POSIX rename swap test")
        ws = tmp_path / "ws"
        ws.mkdir()
        moved = tmp_path / "ws-original"
        replacement = tmp_path / "ws-replacement"
        manifest_text = "schema: keeper-vault.v1\nrecords: []\n"
        digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
        (ws / "app.yaml").write_text(manifest_text, encoding="utf-8")
        with fs.WorkspaceRoot(ws) as root:
            journal = untrusted_input.open_run_journal(root, "app.yaml", digest)
        try:
            # Swap the directory at path `ws` after the caller closed `root`.
            os.rename(ws, moved)
            replacement.mkdir()
            (replacement / "app.yaml").write_text(manifest_text, encoding="utf-8")
            os.rename(replacement, ws)
            journal._start_run()
            assert (moved / "app.yaml.keeper-manifest-journal").is_file()
            assert not (ws / "app.yaml.keeper-manifest-journal").exists()
        finally:
            journal.close()

    def test_write_lease_rejects_mismatched_evidence_and_active_context(self) -> None:
        from keeper_manifest.providers._write_leases import mint_provider_evidence

        ev_base = mint_provider_evidence(
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            resource_type="record",
            native_uid="uid-42",
            observed_revision="rev-1",
            owner_proof=True,
        )
        rows = [{"uid": "uid-42", "name": "Prod"}]
        target = identity.verify_numeric_id_first(
            rows,
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["name"],
            evidence=ev_base,
            target_id="uid-42",
        )
        for bad_kwargs in (
            {"tenant_id": "tenant-b"},
            {"mc_context_id": "mc-2"},
            {"resource_type": "folder"},
            {"observed_revision": "rev-2"},
        ):
            ev_bad = mint_provider_evidence(
                tenant_id=str(bad_kwargs.get("tenant_id", "tenant-a")),
                mc_context_id=str(bad_kwargs.get("mc_context_id", "mc-1")),
                resource_type=str(bad_kwargs.get("resource_type", "record")),
                native_uid="uid-42",
                observed_revision=str(bad_kwargs.get("observed_revision", "rev-1")),
                owner_proof=True,
            )
            with pytest.raises(PermissionError):
                identity.issue_write_lease(target, "delete", evidence=ev_bad)

        # Same provenance tuple succeeds.
        ev_same = mint_provider_evidence(
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            resource_type="record",
            native_uid="uid-42",
            observed_revision="rev-1",
            owner_proof=True,
        )
        lease = identity.issue_write_lease(target, "delete", evidence=ev_same)
        with pytest.raises(PermissionError, match="tenant_id"):
            lease.consume("uid-42", "delete", tenant_id="tenant-b")
        with pytest.raises(PermissionError, match="mc_context_id"):
            lease.consume("uid-42", "delete", mc_context_id="mc-2")
        with pytest.raises(PermissionError, match="observed_revision"):
            lease.consume("uid-42", "delete", observed_revision="rev-2")
        assert not lease.consumed
        lease.consume(
            "uid-42",
            "delete",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            observed_revision="rev-1",
        )
        assert lease.consumed

    def test_panic_revoke_recommends_valid_commander_flag(self) -> None:
        from click.testing import CliRunner

        from keeper_manifest.cli.cmd_panic_revoke import panic_revoke

        result = CliRunner().invoke(
            panic_revoke, ["db_pw", "--manifest", "m.yaml", "--reason", "incident"]
        )
        assert result.exit_code == 1
        assert "keeper pam action rotate -r <uid>" in result.output
        assert "keeper pam action rotate <uid>" not in result.output
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys\n"
                    "try:\n"
                    "    from keepercommander.commands.discoveryrotation import (\n"
                    "        PAMGatewayActionRotateCommand,\n"
                    "    )\n"
                    "except ImportError:\n"
                    "    sys.exit(0)\n"
                    "parser = PAMGatewayActionRotateCommand().get_parser()\n"
                    "parsed = parser.parse_args(['-r', 'ABC123'])\n"
                    "assert parsed.record_uid == 'ABC123'\n"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout


class TestCoreBoundaryGatePlantedProbes:
    @staticmethod
    def _load_gate() -> object:
        import importlib.util

        gate_path = (
            Path(__file__).resolve().parents[2] / "scripts" / "security" / "core_boundary_gate.py"
        )
        spec = importlib.util.spec_from_file_location("core_boundary_gate_probes", gate_path)
        assert spec is not None and spec.loader is not None
        gate_mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = gate_mod
        spec.loader.exec_module(gate_mod)
        return gate_mod

    @pytest.mark.parametrize(
        ("probe_name", "source", "expected_rule", "expected_targets"),
        [
            (
                "raw_open_write.py",
                "with open('out.txt', 'w') as fh:\n    fh.write('x')\n",
                "raw-file-io",
                {"open"},
            ),
            (
                "path_write_text.py",
                "from pathlib import Path\nPath('out.txt').write_text('x')\n",
                "raw-file-io",
                {"pathlib.Path.write_text"},
            ),
            (
                "raw_subprocess_run.py",
                "import subprocess\nsubprocess.run(['echo', 'hi'])\n",
                "raw-subprocess-exec",
                {"subprocess.run"},
            ),
            (
                "raw_output_sink.py",
                "import click\nval = 'x'\nclick.echo(f'out={val}')\n",
                "raw-output-sink",
                {"click.echo(dynamic)"},
            ),
            (
                "link_creation.py",
                (
                    "import os\nfrom pathlib import Path\n"
                    "os.symlink('a', 'b')\n"
                    "os.link('a', 'c')\n"
                    "Path('d').symlink_to('a')\n"
                    "Path('e').hardlink_to('a')\n"
                ),
                "raw-file-io",
                {
                    "os.symlink",
                    "os.link",
                    "pathlib.Path.symlink_to",
                    "pathlib.Path.hardlink_to",
                },
            ),
            (
                "disguised_exec.py",
                (
                    "import asyncio, importlib, os, subprocess\n"
                    "getattr(subprocess, 'run')(['echo'])\n"
                    "importlib.import_module('subprocess')\n"
                    "os.posix_spawn('/bin/echo', ['echo'], {})\n"
                    "asyncio.create_subprocess_exec('echo')\n"
                ),
                "raw-subprocess-exec",
                {
                    "getattr(subprocess, 'run')",
                    "importlib.import_module('subprocess')",
                    "os.posix_spawn",
                    "asyncio.create_subprocess_exec",
                },
            ),
            (
                "first_match_by_name.py",
                "match = next((r for r in rows if r.title == target), None)\n",
                "forbid-first-match-by-name",
                {"next(... if title == ...)"},
            ),
        ],
    )
    def test_gate_catches_all_seven_planted_probes(
        self,
        tmp_path: Path,
        probe_name: str,
        source: str,
        expected_rule: str,
        expected_targets: set[str],
    ) -> None:
        probe_file = tmp_path / probe_name
        probe_file.write_text(source, encoding="utf-8")
        gate_mod = self._load_gate()
        report = gate_mod.run_gate(tmp_path, [probe_name])  # type: ignore[attr-defined]
        assert report["status"] == "fail"
        seen = {v["target"] for v in report["violations"] if v["rule"] == expected_rule}
        assert expected_targets.issubset(seen), (expected_rule, expected_targets, report)

    def test_gate_avoids_false_positives_on_non_path_replace_and_os_constants(
        self, tmp_path: Path
    ) -> None:
        benign = tmp_path / "benign.py"
        benign.write_text(
            (
                "import dataclasses, os\n"
                "from datetime import UTC, datetime\n"
                "s = 'hello'.replace('h', 'j')\n"
                "dt = datetime.now(UTC).replace(tzinfo=UTC)\n"
                "x = dataclasses.replace(obj, a=1)\n"
                "flags = getattr(os, 'O_NOFOLLOW', 0)\n"
            ),
            encoding="utf-8",
        )
        gate_mod = self._load_gate()
        report = gate_mod.run_gate(tmp_path, ["benign.py"])  # type: ignore[attr-defined]
        assert report["status"] == "ok", report
        assert report["violation_count"] == 0

    @pytest.mark.parametrize(
        "source",
        [
            "import subprocess\nrunner = subprocess.run\nrunner(['echo', 'hi'])\n",
            "import subprocess\nrunner = run_fn or subprocess.run\nrunner(['echo', 'hi'])\n",
            "import subprocess\nrunner = subprocess.run if cond else safe\nrunner(['echo', 'hi'])\n",
            "import subprocess\na = subprocess.run\nb = a\nb(['echo', 'hi'])\n",
        ],
    )
    def test_a295_gate_catches_subprocess_aliases_and_conditionals(
        self, tmp_path: Path, source: str
    ) -> None:
        probe = tmp_path / "alias_probe.py"
        probe.write_text(source, encoding="utf-8")
        gate_mod = self._load_gate()
        report = gate_mod.run_gate(tmp_path, ["alias_probe.py"])  # type: ignore[attr-defined]
        assert report["status"] == "fail", report
        assert any(v["rule"] == "raw-subprocess-exec" for v in report["violations"]), report

    def test_a295_gate_clean_controls_for_alias_tracking(self) -> None:
        gate_mod = self._load_gate()
        safe_src = (
            "import subprocess\n"
            "runner = subprocess.run\n"
            "runner = safe_helper\n"
            "runner(['echo', 'hi'])\n"
        )
        assert gate_mod.scan_source(safe_src, "safe.py") == []  # type: ignore[attr-defined]
        repo_root = Path(__file__).resolve().parents[2]
        for rel in (
            "src/keeper_manifest/providers/_commander/transport_helpers.py",
            "src/keeper_manifest/providers/_commander_mixins/transport.py",
        ):
            src = (repo_root / rel).read_text(encoding="utf-8")
            assert gate_mod.scan_source(src, rel) == [], rel  # type: ignore[attr-defined]

    def test_c296_output_boundary_structured_redact_and_extra_secrets(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        output.emit_terminal({"password": "true"})  # pragma: allowlist secret
        out1 = capsys.readouterr().out
        assert "true" not in out1
        assert "***redacted***" in out1

        output.emit_terminal_raw(
            '{"password":"true"}',  # pragma: allowlist secret
            extra_secrets=("true",),
        )
        out2 = capsys.readouterr().out
        assert "true" not in out2
        assert "***redacted***" in out2 or "<redacted>" in out2

        output.emit_terminal({"note": "pin=42"}, extra_secrets=("42",))
        out3 = capsys.readouterr().out
        assert "42" not in out3
        assert "<redacted>" in out3

        # C296 raw pre-encoded JSON without extra_secrets must parse and redact keys.
        output.emit_terminal_raw('{"password":"true"}')  # pragma: allowlist secret
        out4 = capsys.readouterr().out
        assert "true" not in out4
        assert "***redacted***" in out4

        # Numeric csv_cell must honor explicit extra_secrets.
        assert output.csv_cell(42, extra_secrets=("42",)) != 42
        assert output.csv_cell(42) == 42

    def test_c307_sentinel_prefixed_explicit_secrets_redacted(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from keeper_manifest.cli._run.audit import write_audit_record
        from keeper_manifest.core.redact import (
            _ARGV_REDACTED,
            _INLINE_REDACTED,
            REDACTED,
            redact_command_output,
        )

        for prefix in (REDACTED, _ARGV_REDACTED, _INLINE_REDACTED):
            secret = f"{prefix}SYNTH_SUFFIX_517"
            out = redact_command_output(None, f"diagnostic={secret}", extra_secrets=(secret,))
            assert "SYNTH_SUFFIX_517" not in out
            assert secret not in out

            write_audit_record(
                {"password": secret, "message": f"diagnostic={secret}"},
                sink=None,
                extra_secrets=(secret,),
            )
            emitted = capsys.readouterr().err
            assert "SYNTH_SUFFIX_517" not in emitted
            assert secret not in emitted

    def test_gate_blocks_direct_legacy_boundary_imports(self) -> None:
        gate_mod = TestCoreBoundaryGatePlantedProbes._load_gate()
        for legacy_mod, replacement in (
            ("keeper_manifest.core.env_export", "keeper_manifest.core.boundaries.env_export"),
            ("keeper_manifest.core.identity", "keeper_manifest.core.boundaries.identity"),
        ):
            snippet = f"from {legacy_mod} import something\n"
            violations = gate_mod.scan_source(snippet, "src/keeper_manifest/cli/new_cmd.py")
            assert any(
                v.rule == "direct-legacy-boundary-import" and replacement in v.target
                for v in violations
            ), f"expected direct-legacy-boundary-import for {legacy_mod}, got {violations}"
            # Also catch `from keeper_manifest.core import <legacy>` and bare `import`.
            sub = legacy_mod.rsplit(".", 1)[1]
            violations_from = gate_mod.scan_source(
                f"from keeper_manifest.core import {sub}\n",
                "src/keeper_manifest/cli/new_cmd.py",
            )
            assert any(v.rule == "direct-legacy-boundary-import" for v in violations_from)
            violations_imp = gate_mod.scan_source(
                f"import {legacy_mod}\n",
                "src/keeper_manifest/cli/new_cmd.py",
            )
            assert any(v.rule == "direct-legacy-boundary-import" for v in violations_imp)
            # Owner modules remain allowed.
            owner_violations = gate_mod.scan_source(
                snippet, "src/keeper_manifest/core/boundaries/exec.py"
            )
            assert not any(v.rule == "direct-legacy-boundary-import" for v in owner_violations)

        # Self-shim re-exports remain allowed.
        for self_path, legacy_mod in (
            ("src/keeper_manifest/core/env_export.py", "keeper_manifest.core.env_export"),
            ("src/keeper_manifest/core/identity.py", "keeper_manifest.core.identity"),
        ):
            assert not any(
                v.rule == "direct-legacy-boundary-import"
                for v in gate_mod.scan_source(
                    f"from {legacy_mod.replace('.core.', '.core.boundaries.')} import x\n",
                    self_path,
                )
            )

    def test_direct_keepercommander_import_blocked_outside_vault_door(self) -> None:
        gate_mod = TestCoreBoundaryGatePlantedProbes._load_gate()
        for snippet in (
            "import keepercommander\n",
            "import keepercommander.api\n",
            "from keepercommander import api\n",
            "from keepercommander.commands.msp import MSPAddCommand\n",
            'import importlib\nimportlib.import_module("keepercommander.api")\n',
            'from importlib import import_module\nimport_module("keepercommander")\n',
            'import importlib as _il\n_il.import_module(name="keepercommander.vault")\n',
            'from importlib import import_module\nimport_module(".sub", package="keepercommander")\n',
        ):
            blocked = gate_mod.scan_source(snippet, "src/keeper_manifest/providers/other.py")
            assert any(v.rule == "direct-keepercommander-import" for v in blocked), (
                f"expected direct-keepercommander-import for {snippet!r}, got {blocked}"
            )
            assert not any(
                v.rule == "direct-keepercommander-import"
                for v in gate_mod.scan_source(
                    snippet, "src/keeper_manifest/providers/_commander_facade.py"
                )
            )
            assert not any(
                v.rule == "direct-keepercommander-import"
                for v in gate_mod.scan_source(
                    snippet, "src/keeper_manifest/providers/_gateway/vault_effects.py"
                )
            )

    def test_commander_facade_preserves_internal_import_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from keeper_manifest.providers._commander_facade import import_commander_attr

        pkg_dir = tmp_path / "km_facade_scratch_pkg"
        pkg_dir.mkdir()
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "broken_dep.py").write_text(
            "import km_nonexistent_dep_codex332_xyz\n", encoding="utf-8"
        )
        (pkg_dir / "broken_sym.py").write_text(
            "from os import km_nonexistent_symbol_codex332_xyz\n", encoding="utf-8"
        )
        monkeypatch.syspath_prepend(str(tmp_path))
        monkeypatch.setitem(sys.modules, "km_facade_scratch_pkg", None)  # type: ignore[arg-type]
        monkeypatch.delitem(sys.modules, "km_facade_scratch_pkg", raising=False)
        for mod_name in (
            "km_facade_scratch_pkg.broken_dep",
            "km_facade_scratch_pkg.broken_sym",
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

        with pytest.raises(ModuleNotFoundError, match="km_nonexistent_dep_codex332_xyz"):
            import_commander_attr("km_facade_scratch_pkg", "broken_dep")
        with pytest.raises(ImportError, match="km_nonexistent_symbol_codex332_xyz"):
            import_commander_attr("km_facade_scratch_pkg", "broken_sym")
        with pytest.raises(AttributeError, match="has no attribute 'truly_missing'"):
            import_commander_attr("km_facade_scratch_pkg", "truly_missing")

    def test_codex_424_emit_json_and_ndjson_roundtrip_losslessly_without_raw_controls(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json

        value = {
            "name": "left\u202eright",
            "ansi": "\x1b[31mred\x1b[0m",
            "line": "one\ntwo\tthree",
            "unicode": "za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144 / \u65e5\u672c\u8a9e",
            "long": "x" * 20000,
        }

        # Human terminal route intentionally strips bidi/ANSI (spoof protection).
        output.emit_terminal(value["name"])
        human_out = capsys.readouterr().out
        assert "\u202e" not in human_out
        assert human_out.strip() == "leftright"

        # Machine JSON route must preserve every non-secret value losslessly while
        # emitting ZERO raw ESC or bidi control bytes on the wire.
        output.emit_json(value)
        json_out = capsys.readouterr().out
        assert "\x1b" not in json_out
        assert "\u202e" not in json_out
        assert json.loads(json_out) == value

        # Pre-encoded JSON helper preserves semantics and escapes controls.
        output.emit_json_text(json.dumps(value, ensure_ascii=False))
        json_text_out = capsys.readouterr().out
        assert "\x1b" not in json_text_out
        assert "\u202e" not in json_text_out
        assert json.loads(json_text_out) == value

        # NDJSON emits one escaped line per record and round-trips identically.
        records = [value, {"k": "v\u202e\n\t"}]
        output.emit_ndjson(records)
        ndjson_lines = capsys.readouterr().out.splitlines()
        assert len(ndjson_lines) == 2
        for line, expected in zip(ndjson_lines, records, strict=True):
            assert "\x1b" not in line
            assert "\u202e" not in line
            assert json.loads(line) == expected

        # Redaction happens BEFORE serialization, honoring both key-based and extra_secrets.
        secret_payload = {
            "password": "pw\u202esecret",  # pragma: allowlist secret
            "note": "tok=customtok42",
            "display": "left\u202eright",
        }
        output.emit_json(secret_payload, extra_secrets=("customtok42",))
        redacted_raw = capsys.readouterr().out
        assert "pw" not in redacted_raw
        assert "customtok42" not in redacted_raw
        assert "\u202e" not in redacted_raw
        redacted_doc = json.loads(redacted_raw)
        assert redacted_doc["password"] == "***redacted***"
        assert "<redacted>" in redacted_doc["note"]
        assert redacted_doc["display"] == "left\u202eright"

    def test_rmdir_if_empty_no_follow_contract(self, tmp_path: Path) -> None:
        empty = tmp_path / "empty_dir"
        empty.mkdir()
        assert fs.rmdir_if_empty_no_follow(empty, label="test-empty") is True
        assert not empty.exists()
        assert fs.rmdir_if_empty_no_follow(empty, label="test-missing") is False

        nonempty = tmp_path / "nonempty_dir"
        nonempty.mkdir()
        keep = nonempty / "keep.txt"
        keep.write_text("keep", encoding="utf-8")
        with pytest.raises(OSError):
            fs.rmdir_if_empty_no_follow(nonempty, label="test-nonempty")
        assert keep.exists()

        target = tmp_path / "real_dir"
        target.mkdir()
        link = tmp_path / "link_dir"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks unavailable")
        with pytest.raises(ValueError, match="symlink"):
            fs.rmdir_if_empty_no_follow(link, label="test-link")
        assert target.exists()
