"""Coverage for split-out plan/diff/import Click wrappers."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest
from click.testing import CliRunner

from keeper_manifest.cli import cmd_apply, cmd_plan
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome


def _manifest_path(tmp_path: Path) -> Path:
    path = tmp_path / "manifest.yaml"
    path.write_text("schema: pam-environment.v1\nname: cli-wrapper\n", encoding="utf-8")
    return path


class _Renderer:
    def render_plan(self, plan: object) -> str:
        return f"PLAN {getattr(plan, 'manifest_name', 'unknown')}"

    def render_outcomes(self, outcomes: object) -> str:
        return f"OUTCOMES {len(list(outcomes))}"


def test_plan_wrapper_warns_and_dispatches_with_options(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    calls: list[tuple[str, tuple[Any, ...]]] = []

    monkeypatch.setattr(
        cmd_plan,
        "_warn_credential_leakage",
        lambda path, quiet=False: calls.append(("warn", (path, quiet))),
    )

    def fake_dispatch(
        _ctx: object,
        manifest_path: Path,
        allow_delete: bool,
        as_json: bool,
        output_format: str | None,
        provider_override: str | None,
        state_from: Path | None,
        notify_webhook: str | None,
        dry_run: bool,
    ) -> None:
        calls.append(
            (
                "dispatch",
                (
                    manifest_path,
                    allow_delete,
                    as_json,
                    output_format,
                    provider_override,
                    state_from,
                    notify_webhook,
                    dry_run,
                ),
            )
        )

    monkeypatch.setattr(cmd_plan, "_dispatch_plan", fake_dispatch)

    result = CliRunner().invoke(
        cmd_plan.plan,
        [
            str(manifest),
            "--allow-delete",
            "--provider",
            "mock",
            "--state-from",
            str(manifest),
        ],
        obj={"provider": "mock"},
    )

    assert result.exit_code == cmd_plan.EXIT_OK
    assert calls == [
        ("warn", (manifest, False)),
        ("dispatch", (manifest, True, False, None, "mock", manifest, None, False)),
    ]


def test_plan_wrapper_quiets_warning_for_json_or_format(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    quiet_values: list[bool] = []
    monkeypatch.setattr(
        cmd_plan,
        "_warn_credential_leakage",
        lambda _path, quiet=False: quiet_values.append(bool(quiet)),
    )
    monkeypatch.setattr(cmd_plan, "_dispatch_plan", lambda *_args, **_kwargs: None)

    json_result = CliRunner().invoke(cmd_plan.plan, [str(manifest), "--json"])
    format_result = CliRunner().invoke(cmd_plan.plan, [str(manifest), "--format", "json"])

    assert json_result.exit_code == cmd_plan.EXIT_OK
    assert format_result.exit_code == cmd_plan.EXIT_OK
    assert quiet_values == [True, True]


def test_plan_wrapper_include_merges_and_dispatches_first_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base = tmp_path / "base.yaml"
    override = tmp_path / "override.yaml"
    base.write_text(
        "schema: pam-environment.v1\n"
        "version: '1'\n"
        "name: base-name\n"
        "gateways:\n"
        "  - uid_ref: base-project\n"
        "    name: Base Gateway\n",
        encoding="utf-8",
    )
    override.write_text(
        "schema: pam-environment.v1\n"
        "name: override-name\n"
        "gateways:\n"
        "  - uid_ref: override-project\n"
        "    name: Override Gateway\n",
        encoding="utf-8",
    )
    calls: list[tuple[Path, str]] = []
    monkeypatch.setattr(cmd_plan, "_warn_credential_leakage", lambda *_args, **_kwargs: None)

    def fake_dispatch(
        ctx: click.Context,
        manifest_path: Path,
        *_args: object,
        **_kwargs: object,
    ) -> None:
        calls.append((manifest_path, ctx.obj["_merged_manifest_document"]["name"]))

    monkeypatch.setattr(cmd_plan, "_dispatch_plan", fake_dispatch)

    result = CliRunner().invoke(
        cmd_plan.plan,
        ["--include", str(base), "--include", str(override)],
        obj={"provider": "mock"},
    )

    assert result.exit_code == cmd_plan.EXIT_OK
    assert calls == [(base, "override-name")]


def test_apply_wrapper_include_materializes_merged_manifest(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base = tmp_path / "base.yaml"
    override = tmp_path / "override.yaml"
    base.write_text(
        "schema: pam-environment.v1\n"
        "version: '1'\n"
        "name: base-name\n"
        "gateways:\n"
        "  - uid_ref: base-project\n"
        "    name: Base Gateway\n",
        encoding="utf-8",
    )
    override.write_text(
        "schema: pam-environment.v1\nname: override-name\n",
        encoding="utf-8",
    )
    seen: list[str] = []

    monkeypatch.setattr(
        cmd_apply, "_enforce_plaintext_credentials_allowed", lambda *_a, **_k: False
    )
    monkeypatch.setattr(cmd_apply, "_maybe_seed_mock_from_state_manifest", lambda *_a, **_k: None)
    monkeypatch.setattr(cmd_apply, "_resolve_credential_refs_in_memory", lambda _path: None)
    monkeypatch.setattr(cmd_apply, "_exit_from_plan", lambda _plan: cmd_apply.EXIT_OK)

    def fake_build_plan(ctx: click.Context, manifest_path: Path, *, allow_delete: bool) -> object:  # noqa: ARG001
        seen.append(manifest_path.read_text(encoding="utf-8"))
        ctx.obj["_plan_bundle"] = SimpleNamespace(k8s_eso=None, terraform=None)
        return SimpleNamespace(manifest_name="merged", is_clean=True)

    monkeypatch.setattr(cmd_apply, "_build_plan", fake_build_plan)

    result = CliRunner().invoke(
        cmd_apply.apply,
        ["--include", str(base), "--include", str(override), "--dry-run"],
        obj={"provider": "mock", "renderer": _Renderer()},
    )

    assert result.exit_code == cmd_apply.EXIT_OK
    assert seen and "name: override-name" in seen[0]


def test_diff_wrapper_dispatches_allow_delete_and_state_from(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    calls: list[tuple[Path, bool, Path | None]] = []
    monkeypatch.setattr(
        cmd_plan,
        "_dispatch_diff",
        lambda _ctx, path, allow_delete, state_from: calls.append((path, allow_delete, state_from)),
    )

    result = CliRunner().invoke(
        cmd_plan.diff,
        [str(manifest), "--allow-delete", "--state-from", str(manifest)],
    )

    assert result.exit_code == cmd_plan.EXIT_OK
    assert calls == [(manifest, True, manifest)]


def test_import_wrapper_rejects_unsupported_family(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    monkeypatch.setattr(cmd_plan, "read_manifest_document", lambda _path: {"schema": "x.v1"})
    monkeypatch.setattr(cmd_plan, "validate_manifest", lambda _document: "x.v1")

    result = CliRunner().invoke(cmd_plan.import_, [str(manifest)], obj={"provider": "mock"})

    assert result.exit_code == cmd_plan.EXIT_CAPABILITY
    assert "pam-environment.v1 only" in result.output


@pytest.mark.parametrize(
    ("family", "provider", "message"),
    [
        (cmd_plan.ENTERPRISE_FAMILY, "commander", "provider error"),
        (cmd_plan.MSP_FAMILY, "commander", "provider error"),
    ],
)
def test_import_wrapper_rejects_provider_unsupported_families_before_discovery(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    family: str,
    provider: str,
    message: str,
) -> None:
    manifest = _manifest_path(tmp_path)
    monkeypatch.setattr(cmd_plan, "read_manifest_document", lambda _path: {"schema": family})
    monkeypatch.setattr(cmd_plan, "validate_manifest", lambda _document: family)

    result = CliRunner().invoke(cmd_plan.import_, [str(manifest)], obj={"provider": provider})

    assert result.exit_code == cmd_plan.EXIT_CAPABILITY
    assert message in result.output


def test_import_wrapper_enterprise_mock_adoption_apply_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    adopted: list[object] = []
    provider = SimpleNamespace(
        discover_enterprise=lambda: {"roles": []},
        adopt_enterprise_plan=lambda plan: (
            adopted.append(plan)
            or [
                ApplyOutcome(
                    uid_ref="role.admin",
                    keeper_uid="ROLE_UID",
                    action="adopted",
                )
            ]
        ),
    )
    enterprise_manifest = object()
    monkeypatch.setattr(cmd_plan, "read_manifest_document", lambda _path: {"schema": "enterprise"})
    monkeypatch.setattr(
        cmd_plan,
        "validate_manifest",
        lambda _document: cmd_plan.ENTERPRISE_FAMILY,
    )
    monkeypatch.setattr(cmd_plan, "load_enterprise_manifest", lambda _document: enterprise_manifest)
    monkeypatch.setattr(cmd_plan, "build_enterprise_graph", lambda _manifest: None)
    monkeypatch.setattr(cmd_plan, "enterprise_apply_order", lambda _manifest: ["role.admin"])
    monkeypatch.setattr(cmd_plan, "_make_provider", lambda *_args, **_kwargs: provider)
    monkeypatch.setattr(
        cmd_plan,
        "compute_enterprise_diff",
        lambda *_args, **_kwargs: [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="role.admin",
                resource_type="enterprise_role",
                title="Admin",
                reason="adoption: write ownership marker",
            )
        ],
    )

    result = CliRunner().invoke(
        cmd_plan.import_,
        [str(manifest), "--auto-approve"],
        obj={"provider": "mock", "renderer": _Renderer()},
    )

    assert result.exit_code == cmd_plan.EXIT_OK
    assert adopted
    assert "adoption: role.admin" in result.output
    assert "OUTCOMES 1" in result.output


def test_import_wrapper_msp_adoption_apply_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    adopted: list[object] = []
    provider = SimpleNamespace(
        adopt_managed_companies=lambda plan: (
            adopted.append(plan)
            or [
                ApplyOutcome(
                    uid_ref="mc.acme",
                    keeper_uid="MC_UID",
                    action="adopted",
                )
            ]
        )
    )
    bundle = SimpleNamespace(
        msp=object(),
        live_msp={},
        manifest_name="msp-live",
        order=["mc.acme"],
        provider=provider,
    )
    monkeypatch.setattr(cmd_plan, "read_manifest_document", lambda _path: {"schema": "msp"})
    monkeypatch.setattr(cmd_plan, "validate_manifest", lambda _document: cmd_plan.MSP_FAMILY)
    monkeypatch.setattr(cmd_plan, "_load_plan_context", lambda *_args, **_kwargs: bundle)
    monkeypatch.setattr(
        cmd_plan,
        "compute_msp_diff",
        lambda *_args, **_kwargs: [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="mc.acme",
                resource_type="managed_company",
                title="Acme",
                reason="adoption: write ownership marker",
            )
        ],
    )

    result = CliRunner().invoke(
        cmd_plan.import_,
        [str(manifest), "--auto-approve"],
        obj={"provider": "mock", "renderer": _Renderer()},
    )

    assert result.exit_code == cmd_plan.EXIT_OK
    assert adopted
    assert "OUTCOMES 1" in result.output


def test_import_wrapper_pam_adoption_apply_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _manifest_path(tmp_path)
    applied: list[object] = []
    provider = SimpleNamespace(
        apply_plan=lambda plan, *, dry_run=False: (
            applied.append((plan, dry_run))
            or [
                ApplyOutcome(
                    uid_ref="pam.host",
                    keeper_uid="HOST_UID",
                    action="adopted",
                )
            ]
        )
    )
    bundle = SimpleNamespace(
        pam=SimpleNamespace(name="pam-live"),
        live=[],
        order=["pam.host"],
        provider=provider,
    )
    monkeypatch.setattr(cmd_plan, "read_manifest_document", lambda _path: {"schema": "pam"})
    monkeypatch.setattr(cmd_plan, "validate_manifest", lambda _document: cmd_plan.PAM_FAMILY)
    monkeypatch.setattr(cmd_plan, "_load_plan_context", lambda *_args, **_kwargs: bundle)
    monkeypatch.setattr(
        cmd_plan,
        "compute_diff",
        lambda *_args, **_kwargs: [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="pam.host",
                resource_type="pamMachine",
                title="Host",
                reason="adoption: write ownership marker",
            )
        ],
    )

    dry_run_result = CliRunner().invoke(
        cmd_plan.import_,
        [str(manifest), "--dry-run"],
        obj={"provider": "mock", "renderer": _Renderer()},
    )
    assert dry_run_result.exit_code == cmd_plan.EXIT_OK
    assert applied == []

    result = CliRunner().invoke(
        cmd_plan.import_,
        [str(manifest), "--auto-approve"],
        obj={"provider": "mock", "renderer": _Renderer()},
    )

    assert result.exit_code == cmd_plan.EXIT_OK
    assert applied and applied[0][1] is False
    assert "OUTCOMES 1" in result.output


def test_a2_09_execute_native_import_hydrates_cold_vault_and_redacts_command_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from keepercommander.error import CommandError
    from keepercommander.params import KeeperParams

    cold_params = KeeperParams()
    cold_params.session_token = "native-import-cold-tok"  # pragma: allowlist secret
    assert cold_params.record_cache == {}

    sync_calls: list[object] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache["FOLDER_1"] = {"record_uid": "FOLDER_1"}

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)
    monkeypatch.setattr(
        cmd_plan,
        "_make_provider",
        lambda *_a, **_kw: SimpleNamespace(_get_keeper_params=lambda: cold_params),
    )

    executed: list[dict[str, Any]] = []

    class CheckingAwsImport:
        def execute(self, p: KeeperParams, **kw: Any) -> None:
            assert "FOLDER_1" in p.record_cache, "cold vault session must sync before native import"
            executed.append(dict(kw))

    fake_aws = types.ModuleType("keepercommander.commands.aws_import")
    fake_aws.AwsSecretsImportCommand = CheckingAwsImport  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.aws_import", fake_aws)

    ctx = click.Context(cmd_plan.import_, obj={"provider": "commander", "folder_uid": "FOLDER_1"})
    cmd_plan._execute_native_import(
        ctx,
        "keepercommander.commands.aws_import.AwsSecretsImportCommand",
        {"folder": "FOLDER_1", "dry_run": False},
    )
    assert len(sync_calls) == 1
    assert executed == [{"folder": "FOLDER_1", "dry_run": False}]

    # CommandError echoing secret must raise redacted ClickException without raw secret leak.
    secret_val = "e" * 32  # pragma: allowlist secret

    class FailingAwsImport:
        def execute(self, _p: KeeperParams, **_kw: Any) -> None:
            raise CommandError("aws-secrets-import", f"aws_secret_access_key={secret_val} failed")

    fake_aws.AwsSecretsImportCommand = FailingAwsImport  # type: ignore[attr-defined]
    with pytest.raises(click.ClickException) as exc_info:
        cmd_plan._execute_native_import(
            ctx,
            "keepercommander.commands.aws_import.AwsSecretsImportCommand",
            {"folder": "FOLDER_1", "dry_run": False},
        )
    assert secret_val not in exc_info.value.format_message()
