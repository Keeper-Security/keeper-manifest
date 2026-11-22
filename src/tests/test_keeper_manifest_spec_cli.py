from __future__ import annotations

import importlib
import json
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main


@pytest.mark.parametrize("library", [False, True])
def test_spec_apply_dry_run_reports_pending_changes_without_mutation(
    tmp_path, monkeypatch, library
):
    cli = importlib.import_module("keeper_manifest.cli.main")
    from keeper_manifest.providers.keeper_manifest_spec_provider import make_mock_provider

    provider = make_mock_provider("cli-spec-delta")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.spec_provider_for_cli",
        lambda **kwargs: provider,
    )
    path = tmp_path / "spec.yaml"
    _write_spec(path, inner_name="new")
    if library:
        code = cli._apply_manifest(path, "mock", cli.ApplyOptions(dry_run=True))
    else:
        code = (
            CliRunner()
            .invoke(main, ["--provider", "mock", "apply", str(path), "--dry-run"])
            .exit_code
        )
    assert code == 2
    assert provider.backend.create_calls == []


def test_spec_apply_declined_confirmation_never_writes(tmp_path, monkeypatch):
    from keeper_manifest.providers.keeper_manifest_spec_provider import make_mock_provider

    provider = make_mock_provider("cli-spec-delta")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.spec_provider_for_cli",
        lambda **kwargs: provider,
    )
    path = tmp_path / "spec.yaml"
    _write_spec(path, inner_name="new")
    result = CliRunner().invoke(main, ["--provider", "mock", "apply", str(path)], input="n\n")
    assert result.exit_code != 0
    assert provider.backend.create_calls == []


def _write_spec(path: Path, *, inner_name: str) -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            schema: keeper-manifest-spec.v1
            name: cli-spec-delta
            specs:
              - uid_ref: spec.web
                title: Web editable spec
                manifest_yaml: |
                  schema: ai-token.v1
                  name: {inner_name}
                  tokens: []
            """
        ),
        encoding="utf-8",
    )


def test_spec_plan_state_from_identical_exits_zero(tmp_path: Path) -> None:
    desired = tmp_path / "desired.yaml"
    state = tmp_path / "state.yaml"
    _write_spec(desired, inner_name="same")
    _write_spec(state, inner_name="same")

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(desired),
            "--state-from",
            str(state),
            "--json",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"] == {
        "create": 0,
        "update": 0,
        "delete": 0,
        "conflict": 0,
        "noop": 1,
        "skip": 0,
    }
    assert payload["changes"][0]["kind"] == "noop"


def test_spec_plan_state_from_changed_exits_two(tmp_path: Path) -> None:
    desired = tmp_path / "desired.yaml"
    state = tmp_path / "state.yaml"
    _write_spec(desired, inner_name="new-spec")
    _write_spec(state, inner_name="old-spec")

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(desired),
            "--state-from",
            str(state),
            "--json",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["update"] == 1
    assert payload["changes"][0]["kind"] == "update"
    assert "old-spec" in payload["changes"][0]["before"]["manifest_yaml"]
    assert "new-spec" in payload["changes"][0]["after"]["manifest_yaml"]


def test_spec_diff_state_from_changed_uses_standard_redacted_shape(tmp_path: Path) -> None:
    desired = tmp_path / "desired.yaml"
    state = tmp_path / "state.yaml"
    _write_spec(desired, inner_name="new-spec")
    _write_spec(state, inner_name="old-spec")

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "diff",
            str(desired),
            "--state-from",
            str(state),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 2, result.output
    assert "update" in result.output
    assert "keeper_manifest_spec" in result.output
    assert "before:" in result.output
    assert "after:" in result.output
    assert "old-spec" in result.output
    assert "new-spec" in result.output


def test_spec_provider_for_cli_forwards_explicit_and_env_folder_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import commander_cli
    from keeper_manifest.providers.keeper_manifest_spec_provider import (
        ENV_FOLDER_UID,
        CommanderSpecBackend,
        spec_provider_for_cli,
    )

    fake_params = object()

    class FakeCommanderCliProvider:
        def __init__(self, *, folder_uid: str = "", **_kwargs: object) -> None:
            self._folder_uid = folder_uid

        def _get_keeper_params(self) -> object:
            return fake_params

    monkeypatch.setattr(commander_cli, "CommanderCliProvider", FakeCommanderCliProvider)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)

    explicit = spec_provider_for_cli(
        provider_name="commander",
        manifest_name="spec-cli-explicit",
        folder_uid="ExplicitFolderUid12345",
    )
    assert isinstance(explicit.backend, CommanderSpecBackend)
    assert explicit.backend._folder_uid == "ExplicitFolderUid12345"

    monkeypatch.setenv("KEEPER_DECLARATIVE_FOLDER", "EnvFolderUid67890")
    from_env = spec_provider_for_cli(
        provider_name="commander",
        manifest_name="spec-cli-env",
        folder_uid=None,
    )
    assert isinstance(from_env.backend, CommanderSpecBackend)
    assert from_env.backend._folder_uid == "EnvFolderUid67890"

    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    unset = spec_provider_for_cli(
        provider_name="commander",
        manifest_name="spec-cli-unset",
        folder_uid=None,
    )
    assert isinstance(unset.backend, CommanderSpecBackend)
    assert unset.backend._folder_uid is None
