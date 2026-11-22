"""Vault capability audit: record_types plan path, keeper_fill CapabilityError, UnsupportedFamilyError taxonomy."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import EXIT_CHANGES, EXIT_SCHEMA
from keeper_manifest.cli.main import main as cli
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    ManifestError,
    UnsupportedFamilyError,
)
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers import commander_cli as commander_cli_mod
from keeper_manifest.providers.commander_cli import (
    CommanderCliProvider,
    _is_keeper_fill_change,
)

# Mirrors tests/test_vault_diff_record_types.py::_record_type with uid_ref rt.svc-login.
VAULT_WITH_RECORD_TYPE_YAML = """\
schema: keeper-vault.v1
records: []
record_types:
  - uid_ref: rt.svc-login
    scope: enterprise
    record_type_id: 3000001
    content:
      $id: serviceLogin
      categories: [login]
      description: w3ab
      fields:
        - $ref: login
          required: true
        - $ref: password
          required: true
"""

UNSUPPORTED_PLAN_YAML = """\
schema: keeper-fictional.v99
name: fictional-test
"""


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_plan_vault_with_record_types_emits_add_row(tmp_path: Path) -> None:
    path = _write(tmp_path, "vault.yaml", VAULT_WITH_RECORD_TYPE_YAML)
    runner = CliRunner()
    result = runner.invoke(cli, ["--provider", "mock", "plan", str(path)], catch_exceptions=False)
    assert result.exit_code == EXIT_CHANGES
    out = f"{result.output}{result.stderr or ''}"
    assert "record_type" in out
    assert "serviceLogin" in out or "rt.svc-login" in out


def test_plan_vault_record_types_no_drift_clean(tmp_path: Path) -> None:
    """Mock discover yields no live_record_type_defs - desired record_types[] stay create rows."""
    path = _write(tmp_path, "vault.yaml", VAULT_WITH_RECORD_TYPE_YAML)
    runner = CliRunner()
    result = runner.invoke(cli, ["--provider", "mock", "plan", str(path)], catch_exceptions=False)
    assert result.exit_code == EXIT_CHANGES
    assert "create" in (result.output or "").lower()


def test_keeper_fill_create_raises_capability_error() -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    with pytest.raises(CapabilityError) as excinfo:
        provider._vault_apply_keeper_fill_create({"settings": []})
    text = str(excinfo.value)
    assert "keeper_fill" in text
    assert "Commander writer" in text


def test_keeper_fill_update_raises_capability_error() -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    with pytest.raises(CapabilityError) as excinfo:
        provider._vault_apply_keeper_fill_update("uid-fake", {"settings": []})
    assert "keeper_fill" in str(excinfo.value)


def test_record_type_apply_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commander apply must not fall through to login path for record_types rows."""
    monkeypatch.setattr(
        commander_cli_mod,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    plan = build_plan(
        "vault.yaml",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="rt.svc-login",
                resource_type="record_type",
                title="t",
                after={},
            )
        ],
        ["rt.svc-login"],
    )
    p = CommanderCliProvider.__new__(CommanderCliProvider)
    p._folder_uid = "FOLDER"
    p._manifest_source = {"schema": "keeper-vault.v1"}
    with pytest.raises(CapabilityError, match="record_type"):
        p._apply_vault_plan(plan, dry_run=False)  # noqa: SLF001


def test_is_keeper_fill_change_detection() -> None:
    def row(*, uid_ref: str = "r1", resource_type: str = "login", title: str = "t") -> Change:
        return Change(
            kind=ChangeKind.ADD,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
        )

    assert _is_keeper_fill_change(row(resource_type="keeper_fill")) is True
    assert _is_keeper_fill_change(row(resource_type="keeper_fill_setting")) is True
    assert _is_keeper_fill_change(row(resource_type="login", uid_ref="keeper_fill:tenant")) is True
    assert (
        _is_keeper_fill_change(row(resource_type="login", uid_ref="keeper_fill:tenant:k")) is True
    )
    assert _is_keeper_fill_change(row(resource_type="login", uid_ref="r1")) is False


def test_plan_unknown_family_schema_exits_schema_validation(tmp_path: Path) -> None:
    """Unknown ``schema`` is rejected during manifest validation (exit 2), before planning."""
    path = _write(tmp_path, "enterprise.yaml", UNSUPPORTED_PLAN_YAML)
    runner = CliRunner()
    result = runner.invoke(cli, ["--provider", "mock", "plan", str(path)], catch_exceptions=False)
    assert result.exit_code == EXIT_SCHEMA, (
        f"expected EXIT_SCHEMA (2) for unknown manifest family, got {result.exit_code}: "
        f"{result.output}{result.stderr or ''}"
    )
    out = f"{result.output}{result.stderr or ''}"
    assert "validation failed" in out


def test_unsupported_family_error_class_is_manifest_error_subclass() -> None:
    assert issubclass(UnsupportedFamilyError, ManifestError)


# ---------------------------------------------------------------------------
# BUG-01: keeper-vault.v1 shared_folders Phase 7 scaffold
# ---------------------------------------------------------------------------

VAULT_WITH_SHARED_FOLDERS_YAML = """\
schema: keeper-vault.v1
records: []
shared_folders:
  - uid_ref: "sf.engineering"
    title: "Engineering Secrets"
    manager: "admin@example.com"
"""


def test_vault_schema_accepts_shared_folders(tmp_path: Path) -> None:
    """Schema validation must not reject shared_folders (additionalProperties guard removed)."""
    path = _write(tmp_path, "vault.yaml", VAULT_WITH_SHARED_FOLDERS_YAML)
    runner = CliRunner()
    result = runner.invoke(
        cli, ["--provider", "mock", "validate", str(path)], catch_exceptions=False
    )
    assert result.exit_code == 0, (
        f"expected clean validate, got exit {result.exit_code}: "
        f"{result.output}{result.stderr or ''}"
    )


def test_vault_apply_shared_folders_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """apply must raise CapabilityError with Phase 7 guidance when shared_folders is present."""
    monkeypatch.setattr(
        commander_cli_mod,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    plan = build_plan("vault.yaml", [], [])
    p = CommanderCliProvider.__new__(CommanderCliProvider)
    p._folder_uid = "FOLDER"
    p._manifest_source = {
        "schema": "keeper-vault.v1",
        "shared_folders": [{"name": "Engineering Secrets", "uid_ref": "sf.engineering"}],
    }
    with pytest.raises(CapabilityError) as excinfo:
        p._apply_vault_plan(plan, dry_run=False)  # noqa: SLF001
    msg = str(excinfo.value)
    assert "Phase 7" in msg
    assert "Commander CLI" in msg


# ---------------------------------------------------------------------------
# BUG-12: _run_pam_list_in_process calls query_enterprise before gateway lookup
# ---------------------------------------------------------------------------


def test_pam_list_in_process_calls_query_enterprise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: _run_pam_list_in_process must call api.query_enterprise so gateway
    records are hydrated in params.enterprise before PAMGatewayListCommand.execute."""
    import types

    import keeper_manifest.providers._commander_mixins.transport as transport_mod

    calls: list[str] = []

    fake_api = types.SimpleNamespace(
        sync_down=lambda params: calls.append("sync_down"),
        query_enterprise=lambda params: calls.append("query_enterprise"),
    )

    class FakeGatewayCmd:
        def execute(self, params, **kw):
            return '[{"uid":"gw1"}]'

    class FakePAMConfigCmd:
        def execute(self, params, **kw):
            return "[]"

    monkeypatch.setattr(transport_mod, "io", __import__("io"))

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._service_mode = False

    def fake_get_keeper_params():
        return object()

    provider._get_keeper_params = fake_get_keeper_params  # type: ignore[method-assign]

    def fake_with_refresh(fn, *a, **kw):
        return fn()

    provider._with_keeper_session_refresh = fake_with_refresh  # type: ignore[method-assign]

    import sys

    fake_keepercommander = types.ModuleType("keepercommander")
    fake_keepercommander.api = fake_api  # type: ignore[attr-defined]
    fake_api_module = types.ModuleType("keepercommander.api")
    fake_api_module.sync_down = fake_api.sync_down  # type: ignore[attr-defined]
    fake_api_module.query_enterprise = fake_api.query_enterprise  # type: ignore[attr-defined]
    fake_cmd_module = types.ModuleType("keepercommander.commands.discoveryrotation")
    fake_cmd_module.PAMGatewayListCommand = FakeGatewayCmd  # type: ignore[attr-defined]
    fake_cmd_module.PAMConfigurationListCommand = FakePAMConfigCmd  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", fake_keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", fake_cmd_module)

    provider._run_pam_list_in_process(  # noqa: SLF001
        ["pam", "gateway", "list", "--format", "json"]
    )
    assert "query_enterprise" in calls, (
        "BUG-12 regression: query_enterprise was not called before gateway list lookup"
    )
    assert "sync_down" in calls
    assert calls.index("query_enterprise") > calls.index("sync_down"), (
        "query_enterprise must be called after sync_down"
    )


@pytest.mark.parametrize(
    "family,example_rel",
    [
        ("ai-agent.v1", "examples/ai-agent/smoke-minimal.yaml"),
        ("agent-memory-policy.v1", "examples/ai-coding-agents/acme-memory-policy.yaml"),
        ("ai-act-profile.v1", "examples/ai-act/acme-ai-act-profile.yaml"),
        ("ai-agent-trust-chain.v1", "examples/trust-chain/acme-trust-chain.yaml"),
        ("keeper-agent-kit.v1", "examples/agent-kit/acme-agent-kit.yaml"),
        ("pqc-policy.v1", "examples/pqc/acme-pqc-policy.yaml"),
        ("pipeline-ephemeral-environment.v1", "examples/pipeline-envs/acme-pipeline-envs.yaml"),
        ("spiffe-binding.v1", "examples/spiffe/acme-spiffe-binding.yaml"),
        ("jit-access.v1", "examples/jit/jit-access.yaml"),
    ],
)
def test_km14_cli_plan_and_apply_refuse_static_unsupported_before_provider_construction(
    family: str,
    example_rel: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-14: Static unsupported families refuse on commander/service BEFORE provider construction."""
    from keeper_manifest.cli import plan_context as plan_context_mod
    from keeper_manifest.cli.main import EXIT_CAPABILITY

    repo_root = Path(__file__).resolve().parents[2]
    src_manifest = repo_root / example_rel
    assert src_manifest.is_file(), f"missing fixture {src_manifest}"
    manifest_path = tmp_path / src_manifest.name
    manifest_path.write_text(src_manifest.read_text(encoding="utf-8"), encoding="utf-8")

    provider_calls: list[str] = []

    def _forbidden_make_provider(*args, **kwargs):
        provider_calls.append("called")
        raise AssertionError(
            f"_make_provider must NOT be invoked for static unsupported family {family}"
        )

    monkeypatch.setattr(plan_context_mod, "_make_provider", _forbidden_make_provider)

    runner = CliRunner()
    for provider_name in ("commander", "service"):
        plan_res = runner.invoke(
            cli,
            ["--provider", provider_name, "plan", str(manifest_path)],
            catch_exceptions=False,
        )
        assert plan_res.exit_code == EXIT_CAPABILITY, (
            f"{family} plan on {provider_name} exited {plan_res.exit_code}: {plan_res.output}"
        )
        assert provider_calls == [], f"{family} plan on {provider_name} constructed provider!"
        combined_plan = f"{plan_res.output}{plan_res.stderr or ''}".lower()
        assert "capability error" in combined_plan
        assert "--provider mock" in combined_plan or "mock" in combined_plan

        apply_res = runner.invoke(
            cli,
            ["--provider", provider_name, "apply", "--auto-approve", str(manifest_path)],
            catch_exceptions=False,
        )
        assert apply_res.exit_code == EXIT_CAPABILITY, (
            f"{family} apply on {provider_name} exited {apply_res.exit_code}: {apply_res.output}"
        )
        assert provider_calls == [], f"{family} apply on {provider_name} constructed provider!"

    # Meanwhile --provider mock plans cleanly (when _make_provider is restored).
    monkeypatch.undo()
    mock_res = runner.invoke(
        cli,
        ["--provider", "mock", "plan", str(manifest_path)],
        catch_exceptions=False,
    )
    assert mock_res.exit_code in (0, 2), (
        f"{family} mock plan failed ({mock_res.exit_code}): {mock_res.output}"
    )


def test_km14_service_provider_refuses_unsupported_commander_family_before_api_key_or_init(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-14: --provider service refuses unsupported families before CommanderServiceProvider init."""
    from keeper_manifest.cli import plan_context as plan_context_mod
    from keeper_manifest.cli.main import EXIT_CAPABILITY

    repo_root = Path(__file__).resolve().parents[2]
    scim_example = repo_root / "examples/enterprise/acme-scim.yaml"
    calls: list[str] = []

    def _forbidden_make_provider(*args, **kwargs):
        calls.append("called")
        raise AssertionError("service provider must not be constructed for keeper-scim.v1")

    monkeypatch.setattr(plan_context_mod, "_make_provider", _forbidden_make_provider)
    res = CliRunner().invoke(
        cli,
        ["--provider", "service", "plan", str(scim_example)],
        catch_exceptions=False,
    )
    assert res.exit_code == EXIT_CAPABILITY
    assert calls == []
    assert "service" in f"{res.output}{res.stderr or ''}".lower()


def test_km14_runtime_capability_preflight_blocks_missing_cnapp_and_binary_only_sdk_before_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-14: Runtime CapabilityProfile preflight refuses missing CNAPP or binary-only Commander before _make_provider."""
    import click

    from keeper_manifest.cli import plan_context as plan_context_mod
    from keeper_manifest.cli.main import EXIT_CAPABILITY
    from keeper_manifest.providers import commander_version

    cspm_cnapp_yaml = """\
schema: cspm-remediation.v1
name: acme-wiz-cnapp
cnapp:
  uid_ref: cnapp.wiz.prod
  network_uid: NetUid1234567890abcdef
  provider: wiz
  client_id: wiz-client-id
  api_endpoint_url: https://api.us1.app.wiz.io/graphql
  cnapp_config_record_uid: EncRecUid1234567890abc
"""
    cspm_path = _write(tmp_path, "cspm-cnapp.yaml", cspm_cnapp_yaml)
    vault_path = _write(
        tmp_path,
        "vault-basic.yaml",
        "schema: keeper-vault.v1\nrecords: []\n",
    )

    provider_calls: list[str] = []

    def _forbidden_make_provider(*args, **kwargs):
        provider_calls.append("called")
        raise AssertionError("_make_provider must not be invoked when runtime preflight fails")

    monkeypatch.setattr(plan_context_mod, "_make_provider", _forbidden_make_provider)

    # 1. Missing pam_cnapp capability fails cspm-remediation.v1 (with cnapp block) before _make_provider.
    monkeypatch.setattr(commander_version, "supports_pam_cnapp_commands", lambda: False)
    cnapp_res = CliRunner().invoke(
        cli,
        ["--provider", "commander", "plan", str(cspm_path)],
        catch_exceptions=False,
    )
    assert cnapp_res.exit_code == EXIT_CAPABILITY, cnapp_res.output
    assert provider_calls == []
    assert "pam_cnapp" in f"{cnapp_res.output}{cnapp_res.stderr or ''}"

    # 2. Standalone keeper binary 18.1.9 CANNOT fake in-process SDK when package is missing (0.0.0) or >=19.
    monkeypatch.setattr(commander_version, "supports_pam_cnapp_commands", lambda: True)
    monkeypatch.setattr(commander_version, "keeper_binary_version", lambda: "18.1.9")
    for bad_pkg_ver in ("0.0.0", "19.0.0"):
        monkeypatch.setattr(commander_version, "commander_version", lambda v=bad_pkg_ver: v)
        commander_version.get_commander_version.cache_clear()
        plan_res = CliRunner().invoke(
            cli,
            ["--provider", "commander", "plan", str(vault_path)],
            catch_exceptions=False,
        )
        assert plan_res.exit_code == EXIT_CAPABILITY, plan_res.output
        assert provider_calls == []

        apply_res = CliRunner().invoke(
            cli,
            ["--provider", "commander", "apply", "--auto-approve", str(vault_path)],
            catch_exceptions=False,
        )
        assert apply_res.exit_code == EXIT_CAPABILITY, apply_res.output
        assert provider_calls == []

    # 3. Unknown provider passed directly to _load_plan_context fails closed before make_provider.
    ctx = click.Context(cli, obj={"provider": "bogus-provider"})
    with pytest.raises(SystemExit) as sys_exc:
        plan_context_mod._load_plan_context(
            ctx,
            vault_path,
            make_provider=_forbidden_make_provider,
        )
    assert sys_exc.value.code == EXIT_CAPABILITY
    assert provider_calls == []


def test_c2b_cap01_pam_connection_ai_preflight_refuses_before_provider_and_preserves_positive_controls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2B-CAP-01: PAM connection.ai preflight refuses before make_provider when pam_connection_ai is absent."""
    import click

    from keeper_manifest.cli import plan_context as plan_context_mod
    from keeper_manifest.cli.main import EXIT_CAPABILITY
    from keeper_manifest.core.capabilities import CapabilityProfile
    from keeper_manifest.providers import commander_version

    class _ProviderReachedError(RuntimeError):
        pass

    pam_ai_yaml = """\
schema: pam-environment.v1
version: "1"
name: acme-pam-ai
gateways:
  - uid_ref: gw.main
    name: main-gw
    mode: reference_existing
    keeper_uid: GwUid1234567890abcdefg
pam_configurations:
  - uid_ref: cfg.local
    environment: local
    title: LocalCfg
    gateway_uid_ref: gw.main
resources:
  - uid_ref: res.rbi
    type: pamRemoteBrowser
    title: AdminPortal
    url: https://portal.internal
    pam_configuration_uid_ref: cfg.local
    pam_settings:
      connection:
        ai:
          enabled: true
"""
    pam_no_ai_yaml = """\
schema: pam-environment.v1
version: "1"
name: acme-pam-no-ai
gateways:
  - uid_ref: gw.main
    name: main-gw
    mode: reference_existing
    keeper_uid: GwUid1234567890abcdefg
pam_configurations:
  - uid_ref: cfg.local
    environment: local
    title: LocalCfg
    gateway_uid_ref: gw.main
resources:
  - uid_ref: res.rbi
    type: pamRemoteBrowser
    title: AdminPortal
    url: https://portal.internal
    pam_configuration_uid_ref: cfg.local
"""
    pam_ai_path = _write(tmp_path, "pam_ai.yaml", pam_ai_yaml)
    pam_no_ai_path = _write(tmp_path, "pam_no_ai.yaml", pam_no_ai_yaml)

    sdk_only_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed"}),
    )
    ai_capable_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed", "pam_connection_ai"}),
    )

    provider_calls: list[str] = []

    def _marker_make_provider(*args, **kwargs):
        provider_calls.append("reached")
        raise _ProviderReachedError("provider boundary reached")

    monkeypatch.setattr(plan_context_mod, "_make_provider", _marker_make_provider)
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda provider="commander": sdk_only_profile,
    )

    # 1. Negative controls: _load_plan_context + CLI plan + CLI apply refuse BEFORE make_provider.
    ctx_cmd = click.Context(cli, obj={"provider": "commander"})
    with pytest.raises(SystemExit) as exc_ctx:
        plan_context_mod._load_plan_context(
            ctx_cmd,
            pam_ai_path,
            make_provider=_marker_make_provider,
        )
    assert exc_ctx.value.code == EXIT_CAPABILITY
    assert provider_calls == []

    plan_res = CliRunner().invoke(
        cli,
        ["--provider", "commander", "plan", str(pam_ai_path)],
        catch_exceptions=False,
    )
    assert plan_res.exit_code == EXIT_CAPABILITY, plan_res.output
    assert "pam_connection_ai" in f"{plan_res.output}{plan_res.stderr or ''}"
    assert provider_calls == []

    apply_res = CliRunner().invoke(
        cli,
        ["--provider", "commander", "apply", "--auto-approve", str(pam_ai_path)],
        catch_exceptions=False,
    )
    assert apply_res.exit_code == EXIT_CAPABILITY, apply_res.output
    assert "pam_connection_ai" in f"{apply_res.output}{apply_res.stderr or ''}"
    assert provider_calls == []

    # 2. Positive control 1: PAM manifest without AI reaches provider boundary under sdk_only_profile.
    with pytest.raises(_ProviderReachedError):
        plan_context_mod._load_plan_context(
            click.Context(cli, obj={"provider": "commander"}),
            pam_no_ai_path,
            make_provider=_marker_make_provider,
        )
    assert provider_calls == ["reached"]

    # 3. Positive control 2: PAM manifest WITH AI reaches provider boundary when pam_connection_ai present.
    provider_calls.clear()
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda provider="commander": ai_capable_profile,
    )
    with pytest.raises(_ProviderReachedError):
        plan_context_mod._load_plan_context(
            click.Context(cli, obj={"provider": "commander"}),
            pam_ai_path,
            make_provider=_marker_make_provider,
        )
    assert provider_calls == ["reached"]
