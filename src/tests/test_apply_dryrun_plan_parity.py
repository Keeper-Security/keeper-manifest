"""Dry-run parity tests for --plan / --expected-plan-sha256 verification."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest
from click.testing import CliRunner

from keeper_manifest.cli._apply.flow import _apply_spec, _run_apply_body
from keeper_manifest.cli.main import ApplyOptions, cli
from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.boundaries import fs, untrusted_input
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Change, ChangeKind, PreparedPlan, build_plan


def _write_manifest(path: Path, uid_ref: str = "rec.one", title: str = "Synthetic Login") -> str:
    content = (
        "schema: keeper-vault.v1\n"
        "records:\n"
        f"  - uid_ref: {uid_ref}\n"
        "    type: login\n"
        f"    title: {title}\n"
        "    fields:\n"
        "      - type: login\n"
        "        label: Login\n"
        "        value: ['alice@example.invalid']\n"
    )
    path.write_text(content, encoding="utf-8")
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _write_live_plan(
    tmp_path: Path,
    *,
    filename: str,
    plan_obj: Any,
    ctx_identity: DurableContextIdentity,
    source_digest: str,
) -> tuple[Path, str]:
    prepared = PreparedPlan.from_plan(plan_obj, context=ctx_identity)
    with fs.WorkspaceRoot(tmp_path) as root:
        return untrusted_input.write_prepared_plan(
            root,
            filename,
            prepared,
            tenant_id=ctx_identity.tenant_id,
            mc_context_id=ctx_identity.target_mc or None,
            max_deletes=len(plan_obj.deletes),
            manifest_sha256=source_digest,
        )


def _tamper_first_operation(plan_path: Path, *, uid_ref: str = "attacker-ref") -> str:
    payload = json.loads(plan_path.read_text(encoding="utf-8"))
    payload["operations"][0]["uid_ref"] = uid_ref
    plan_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return untrusted_input.compute_canonical_sha256(payload)


def _make_live_runtime(plan_obj: Any, provider_stub: Any, *, exit_plan: int = 2) -> SimpleNamespace:
    bundle = SimpleNamespace(provider=provider_stub, k8s_eso=None, terraform=None)

    def _build_plan(ctx: click.Context, _path: Path, *, allow_delete: bool = False) -> Any:
        del allow_delete
        ctx.obj["_plan_bundle"] = bundle
        return plan_obj

    return SimpleNamespace(
        CapabilityError=CapabilityError,
        ApplyEnvelopeManifestV1=type("_Env", (), {}),
        KeeperManifestSpecManifestV1=type("_Spec", (), {}),
        EXIT_OK=0,
        EXIT_GENERIC=1,
        EXIT_CONFLICT=4,
        EXIT_CAPABILITY=5,
        load_declarative_manifest=lambda _p: None,
        _enforce_plaintext_credentials_allowed=lambda *_a, **_kw: False,
        _resolve_credential_refs_in_memory=lambda *_a, **_kw: None,
        warn_if_mock_provider_skips_discovery=lambda *_a, **_kw: None,
        _maybe_seed_mock_from_state_manifest=lambda *_a, **_kw: None,
        _build_plan=_build_plan,
        _exit_from_plan=lambda p: 4 if p.conflicts else (0 if p.is_clean else exit_plan),
        _echo_capability_error=lambda prefix, exc: click.echo(f"{prefix}: {exc}", err=True),
        _enforce_lock_gate=lambda *_a, **_kw: None,
    )


class TestMockDryRunPlanParity:
    def test_positive_and_plain_dry_run_succeed(self, tmp_path: Path) -> None:
        manifest = tmp_path / "vault.yaml"
        _write_manifest(manifest)
        plan_path = tmp_path / "p.json"
        runner = CliRunner()

        plan_res = runner.invoke(
            cli, ["plan", str(manifest), "--provider", "mock", "--json", "--out", str(plan_path)]
        )
        assert plan_res.exit_code == 2, plan_res.output
        plan_sha = json.loads(plan_res.output)["plan_sha256"]

        # Positive --dry-run --plan --expected-plan-sha256 (JSON).
        dry_json = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--auto-approve",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                plan_sha,
                "--json",
            ],
        )
        assert dry_json.exit_code == 2, dry_json.output
        body = json.loads(dry_json.output)
        assert body["ok"] is True
        assert body["dry_run"] is True

        # Plain --dry-run without --plan / --expected-plan-sha256 still works.
        plain_dry = runner.invoke(
            cli, ["apply", str(manifest), "--provider", "mock", "--dry-run", "--json"]
        )
        assert plain_dry.exit_code == 2, plain_dry.output
        assert json.loads(plain_dry.output)["ok"] is True

    def test_tampered_plan_rejected_in_dry_run_and_apply(self, tmp_path: Path) -> None:
        manifest = tmp_path / "vault.yaml"
        _write_manifest(manifest)
        plan_path = tmp_path / "p.json"
        runner = CliRunner()

        plan_res = runner.invoke(
            cli, ["plan", str(manifest), "--provider", "mock", "--json", "--out", str(plan_path)]
        )
        assert plan_res.exit_code == 2, plan_res.output
        orig_sha = json.loads(plan_res.output)["plan_sha256"]

        tampered_sha = _tamper_first_operation(plan_path, uid_ref="attacker-ref")

        # 1. Tampered plan + original digest -> dry-run JSON exits 5 (parity with apply).
        dry_json = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--auto-approve",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                orig_sha,
                "--json",
            ],
        )
        assert dry_json.exit_code == 5, dry_json.output
        dry_body = json.loads(dry_json.output)
        assert dry_body["ok"] is False
        assert dry_body["dry_run"] is True
        assert "prepared plan verification failed" in dry_body["error"]

        # 2. Tampered plan + original digest -> dry-run text exits 5 without preview.
        dry_text = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--auto-approve",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                orig_sha,
            ],
        )
        assert dry_text.exit_code == 5, dry_text.output
        assert "prepared plan verification failed" in dry_text.output
        assert "rec.one" not in dry_text.output

        # 3. Non-dry-run apply also exits 5 (exact parity).
        real_apply = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--auto-approve",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                orig_sha,
                "--json",
            ],
        )
        assert real_apply.exit_code == 5, real_apply.output
        assert json.loads(real_apply.output)["ok"] is False

        # 4. Tampered plan even with recomputed digest fails operations drift check on dry-run.
        recomputed = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--auto-approve",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                tampered_sha,
                "--json",
            ],
        )
        assert recomputed.exit_code == 5, recomputed.output
        assert "operations drifted" in json.loads(recomputed.output)["error"]

    def test_missing_pair_manifest_drift_and_clean_manifest_rejected_on_dry_run(
        self, tmp_path: Path
    ) -> None:
        manifest = tmp_path / "vault.yaml"
        _write_manifest(manifest)
        plan_path = tmp_path / "p.json"
        runner = CliRunner()

        plan_res = runner.invoke(
            cli, ["plan", str(manifest), "--provider", "mock", "--json", "--out", str(plan_path)]
        )
        assert plan_res.exit_code == 2, plan_res.output
        orig_sha = json.loads(plan_res.output)["plan_sha256"]

        # --plan without --expected-plan-sha256 fails closed on dry-run.
        no_sha = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--plan",
                str(plan_path),
                "--json",
            ],
        )
        assert no_sha.exit_code == 5, no_sha.output
        assert "--expected-plan-sha256" in json.loads(no_sha.output)["error"]

        # --expected-plan-sha256 without --plan fails closed on dry-run.
        no_plan = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--expected-plan-sha256",
                orig_sha,
                "--json",
            ],
        )
        assert no_plan.exit_code == 5, no_plan.output
        assert "--plan" in json.loads(no_plan.output)["error"]

        # Clean manifest with stale/tampered --plan fails closed (not exit 0).
        clean_manifest = tmp_path / "clean.yaml"
        clean_manifest.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
        clean_res = runner.invoke(
            cli,
            [
                "apply",
                str(clean_manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                orig_sha,
                "--json",
            ],
        )
        assert clean_res.exit_code == 5, clean_res.output
        assert json.loads(clean_res.output)["ok"] is False

        # Modifying manifest after plan --out causes dry-run digest check to exit 5.
        _write_manifest(manifest, title="Modified After Plan")
        drifted = runner.invoke(
            cli,
            [
                "apply",
                str(manifest),
                "--provider",
                "mock",
                "--dry-run",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                orig_sha,
                "--json",
            ],
        )
        assert drifted.exit_code == 5, drifted.output
        assert json.loads(drifted.output)["ok"] is False


class TestLiveStubDryRunPlanParity:
    def test_live_run_apply_body_dry_run_positive_and_tampered(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        manifest = tmp_path / "live.yaml"
        source_digest = _write_manifest(manifest)
        verified_ctx = DurableContextIdentity(
            provider="commander",
            principal="acct-live-dryrun",
            tenant_id="tenant-live-dryrun",
            target_mc="mc-dryrun",
            folder_uid="fld-dryrun",
            provider_scope="scope-dryrun",
            account_binding_verified=True,
        )
        unverified_ctx = DurableContextIdentity(
            provider="commander",
            principal="acct-live-dryrun",
            tenant_id="tenant-live-dryrun",
            target_mc="mc-dryrun",
            folder_uid="fld-dryrun",
            provider_scope="scope-dryrun",
            account_binding_verified=False,
        )
        plan_obj = build_plan(
            "live-dryrun",
            [Change(ChangeKind.CREATE, "rec.one", "record", "Synthetic Login", after={"t": "1"})],
            ["rec.one"],
        )
        plan_obj._source_digest = source_digest  # type: ignore[attr-defined]
        plan_path, orig_sha = _write_live_plan(
            tmp_path,
            filename="live-plan.json",
            plan_obj=plan_obj,
            ctx_identity=verified_ctx,
            source_digest=source_digest,
        )

        class _LiveProviderStub:
            def __init__(self, ident: DurableContextIdentity) -> None:
                self._ident = ident

            def _durable_context_identity(self) -> DurableContextIdentity:
                return self._ident

        def _invoke(
            ident: DurableContextIdentity,
            *,
            p_file: Path | None,
            sha: str | None,
            as_json: bool = True,
        ) -> tuple[int, str, click.Context]:
            rt = _make_live_runtime(plan_obj, _LiveProviderStub(ident))
            ctx = click.Context(
                click.Command("apply"),
                obj={
                    "provider": "commander",
                    "renderer": SimpleNamespace(render_plan=lambda _p: "LIVE_PLAN_PREVIEW"),
                },
            )
            options = ApplyOptions(
                dry_run=True,
                auto_approve=True,
                as_json=as_json,
                plan_file=p_file,
                expected_plan_sha256=sha,
            )
            with pytest.raises(SystemExit) as exc_info:
                _run_apply_body(rt, ctx, manifest, options)
            captured = capsys.readouterr()
            return int(exc_info.value.code or 0), captured.out + captured.err, ctx

        # Positive live dry-run passes and does not leak _apply_plan_context_identity onto ctx.obj.
        code, out, ctx = _invoke(verified_ctx, p_file=plan_path, sha=orig_sha)
        assert code == 2, out
        assert json.loads(out)["ok"] is True
        assert "_apply_plan_context_identity" not in ctx.obj

        # Unverified live context fails closed on dry-run.
        code, out, _ = _invoke(unverified_ctx, p_file=plan_path, sha=orig_sha)
        assert code == 5, out
        assert "provider-verified tenant and principal" in json.loads(out)["error"]

        # Tampered live plan fails closed on dry-run (JSON and text, no preview leaked).
        tampered_sha = _tamper_first_operation(plan_path, uid_ref="attacker-ref")
        code, out, _ = _invoke(verified_ctx, p_file=plan_path, sha=orig_sha, as_json=True)
        assert code == 5, out
        assert json.loads(out)["ok"] is False

        code, out, _ = _invoke(verified_ctx, p_file=plan_path, sha=orig_sha, as_json=False)
        assert code == 5, out
        assert "LIVE_PLAN_PREVIEW" not in out

        code, out, _ = _invoke(verified_ctx, p_file=plan_path, sha=tampered_sha, as_json=True)
        assert code == 5, out
        assert "operations drifted" in json.loads(out)["error"]

    def test_apply_spec_dry_run_positive_and_tampered(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import keeper_manifest.cli._plan_context_helpers as pch
        import keeper_manifest.providers.keeper_manifest_spec_provider as spec_mod

        verified_ctx = DurableContextIdentity(
            provider="commander",
            principal="acct-spec-dryrun",
            tenant_id="tenant-spec-dryrun",
            target_mc="mc-spec",
            folder_uid="fld-spec",
            provider_scope="scope-spec",
            account_binding_verified=True,
        )
        source_digest = "a" * 64
        plan_obj = build_plan(
            "spec-dryrun",
            [Change(ChangeKind.CREATE, "spec.one", "spec", "Spec One", after={"k": "v"})],
            ["spec.one"],
        )
        plan_obj._source_digest = source_digest  # type: ignore[attr-defined]
        plan_path, orig_sha = _write_live_plan(
            tmp_path,
            filename="spec-plan.json",
            plan_obj=plan_obj,
            ctx_identity=verified_ctx,
            source_digest=source_digest,
        )

        class _SpecProviderStub:
            def plan(self, _manifest: Any, *, allow_delete: bool = False) -> Any:
                del allow_delete
                return plan_obj

            def _durable_context_identity(self) -> DurableContextIdentity:
                return verified_ctx

            def apply_plan(self, _plan: Any) -> Any:
                raise AssertionError("apply_plan must never run during --dry-run")

        monkeypatch.setattr(spec_mod, "spec_provider_for_cli", lambda **_kw: _SpecProviderStub())
        monkeypatch.setattr(pch, "_read_plan_lock_intents", lambda *_a, **_kw: None)
        rt = _make_live_runtime(plan_obj, _SpecProviderStub())

        def _invoke_spec(sha: str) -> tuple[int, str, click.Context]:
            ctx = click.Context(
                click.Command("apply"),
                obj={
                    "provider": "commander",
                    "renderer": SimpleNamespace(render_plan=lambda _p: "SPEC_PREVIEW"),
                },
            )
            options = ApplyOptions(
                dry_run=True,
                auto_approve=True,
                plan_file=plan_path,
                expected_plan_sha256=sha,
            )
            with pytest.raises(SystemExit) as exc_info:
                _apply_spec(
                    rt,
                    ctx,
                    tmp_path / "spec.yaml",
                    SimpleNamespace(name="spec-dryrun"),
                    options,
                    state_from=None,
                )
            captured = capsys.readouterr()
            return int(exc_info.value.code or 0), captured.out + captured.err, ctx

        code, out, ctx = _invoke_spec(orig_sha)
        assert code == 2, out
        assert "SPEC_PREVIEW" in out
        assert "_apply_plan_context_identity" not in ctx.obj

        _tamper_first_operation(plan_path, uid_ref="attacker-ref")
        code, out, ctx = _invoke_spec(orig_sha)
        assert code == 5, out
        assert "SPEC_PREVIEW" not in out
        assert "prepared plan verification failed" in out
        assert "_apply_plan_context_identity" not in ctx.obj
