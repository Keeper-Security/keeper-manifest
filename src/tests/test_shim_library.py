"""Unit tests for the ``keeper_manifest.shim`` library API."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core.planner import Plan
from keeper_manifest.shim import (
    ApplyResult,
    AuditExplanation,
    ImportResult,
    VerifyResult,
    adopt,
    apply,
    audit_explain,
    plan,
    report,
    shim_info,
    verify,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MINISIGN_RUNDIR = REPO_ROOT / "src" / "tests" / "fixtures" / "minisign-rehearsal"
LEGACY_RUNDIR = REPO_ROOT / "src" / "tests" / "fixtures" / "adopt_rehearsal"


def _write_vault_manifest(tmp_path: Path) -> Path:
    path = tmp_path / "vault.yaml"
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: shim.v.login
    type: login
    title: Shim API Login
""",
        encoding="utf-8",
    )
    return path


def _write_audit_log(log_path: Path, event: dict[str, Any]) -> None:
    payload = {**event, "prev_hash": ""}
    payload["signature"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    log_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")


def test_adopt_dry_run_generates_manifest(tmp_path: Path) -> None:
    output = tmp_path / "manifest.yaml"

    result = adopt(MINISIGN_RUNDIR, output=output, dry_run=True)

    assert isinstance(result, ImportResult)
    assert result.exit_code == 0
    assert result.output == output
    assert result.manifest_yaml is not None
    assert "schema: keeper-vault.v1" in result.manifest_yaml
    assert "Synthetic Admin Login" in result.manifest_yaml


def test_adopt_old_contract_version_still_succeeds() -> None:
    result = adopt(LEGACY_RUNDIR, dry_run=True)

    assert result.exit_code == 0
    assert "no records adopted, nothing to write" in result.stdout


def test_verify_returns_structured_result() -> None:
    result = verify_result = verify(MINISIGN_RUNDIR)

    assert isinstance(verify_result, VerifyResult)
    assert result.exit_code == 0
    assert "verify ok" in result.stdout


def test_audit_explain_returns_summary() -> None:
    result = audit_explain(MINISIGN_RUNDIR / "audit.log")

    assert isinstance(result, AuditExplanation)
    assert result.entry_count > 0
    assert result.failure_count == 0
    assert isinstance(result.operation_counts, dict)


def test_audit_explain_resolves_records_export_audit_log(tmp_path: Path) -> None:
    records_export = tmp_path / "records_export"
    records_export.mkdir()
    _write_audit_log(records_export / "audit.log", {"event": "MIGRATION_START"})

    result = audit_explain(tmp_path / "audit.log")

    assert result.path == records_export / "audit.log"
    assert result.entry_count == 1
    assert result.failure_count == 0


def test_plan_returns_core_plan(tmp_path: Path) -> None:
    manifest = _write_vault_manifest(tmp_path)

    result = plan(manifest)

    assert isinstance(result, Plan)
    assert len(result.creates) == 1


def test_apply_dry_run_uses_existing_cli(tmp_path: Path) -> None:
    manifest = _write_vault_manifest(tmp_path)

    result = apply(manifest, dry_run=True)

    assert isinstance(result, ApplyResult)
    assert result.exit_code == 2
    assert result.manifest_path == manifest
    assert "Shim API Login" in result.stdout


def test_apply_live_rejects_sealed_manifest_without_ack(tmp_path: Path) -> None:
    manifest = tmp_path / "vault-sealed.yaml"
    manifest.write_text(
        """
sealed: true
schema: keeper-vault.v1
records:
  - uid_ref: shim.v.sealed
    type: login
    title: Shim Sealed Login
    fields:
      - type: password
        value: [hunter2]
""",
        encoding="utf-8",
    )

    result = apply(manifest, dry_run=False, auto_approve=True)

    assert result.exit_code == 1
    assert "--ack-sealed" in result.stderr
    assert "hunter2" not in result.stderr
    assert "hunter2" not in result.stdout


def test_apply_live_accepts_sealed_manifest_with_ack(tmp_path: Path) -> None:
    manifest = tmp_path / "vault-sealed.yaml"
    manifest.write_text(
        """
sealed: true
schema: keeper-vault.v1
records:
  - uid_ref: shim.v.sealed
    type: login
    title: Shim Sealed Login
    fields:
      - type: password
        value: [hunter2]
""",
        encoding="utf-8",
    )

    result = apply(manifest, dry_run=False, auto_approve=True, ack_sealed=True)

    assert result.exit_code == 0
    assert "--ack-sealed" in result.args
    assert "hunter2" not in result.stdout
    assert "hunter2" not in result.stderr


def test_apply_requires_manifest_path_for_prebuilt_plan() -> None:
    with pytest.raises(ValueError, match="requires a manifest path"):
        apply(object())


def test_report_runs_read_only_report_subcommand() -> None:
    result = report("ksm-usage", ("--json",))

    assert result.exit_code == 0
    assert json.loads(result.stdout)["command"] == "ksm-usage"


def test_shim_info_is_json_serializable() -> None:
    info: dict[str, Any] = shim_info()

    assert info["verbs"]["apply"]["is_idempotent"] is False


def _km29_named_vault_manifest(tmp_path: Path) -> Path:
    manifest = tmp_path / "km29-vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\nrecords:\n"
        "  - uid_ref: selected\n    type: login\n    title: Selected\n"
        "  - uid_ref: other\n    type: login\n    title: Other\n",
        encoding="utf-8",
    )
    return manifest


@pytest.mark.parametrize("module_name", ["shim", "api"])
def test_km29_plan_merges_include_paths_in_process(tmp_path: Path, module_name: str) -> None:
    import importlib
    import inspect

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    base = _km29_named_vault_manifest(tmp_path)
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text(
        "schema: keeper-vault.v1\nrecords:\n"
        "  - uid_ref: extra\n    type: login\n    title: Extra\n",
        encoding="utf-8",
    )
    assert {c.uid_ref for c in module.plan(base, provider="mock").creates} == {"selected", "other"}
    for name in ("include_paths", "state_from", "context_overrides", "ksm_creds_record_uid"):
        assert (
            inspect.signature(module.plan).parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
        )

    result = module.plan(base, include_paths=(overlay,), provider="mock")

    assert isinstance(result, Plan)
    assert {c.uid_ref for c in result.creates} == {"selected", "other", "extra"}


@pytest.mark.parametrize("module_name", ["shim", "api"])
def test_km29_plan_seeds_state_from_in_process(tmp_path: Path, module_name: str) -> None:
    import importlib

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    manifest = _km29_named_vault_manifest(tmp_path)
    unseeded = module.plan(manifest, provider="mock")
    assert {c.uid_ref for c in unseeded.creates} == {"selected", "other"}

    seeded = module.plan(
        manifest,
        provider="mock",
        state_from=manifest,
        context_overrides=(),
        ksm_creds_record_uid=None,
    )

    assert seeded.is_clean
    assert {c.uid_ref for c in seeded.noops} == {"selected", "other"}


@pytest.mark.parametrize("module_name", ["shim", "api"])
def test_km29_apply_honors_supplied_conflict_plan_before_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module_name: str
) -> None:
    import importlib

    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.providers.mock import MockProvider

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    manifest = _km29_named_vault_manifest(tmp_path)
    conflict = Change(
        ChangeKind.CONFLICT, "blocked", "vault_record", "Blocked", reason="duplicate uid_ref"
    )
    supplied = Plan(module.plan(manifest, provider="mock").manifest_name, [conflict], ["blocked"])
    writes = []
    actual = MockProvider.apply_plan

    def apply_spy(self, plan, *, dry_run=False):
        writes.append(plan)
        return actual(self, plan, dry_run=dry_run)

    monkeypatch.setattr(MockProvider, "apply_plan", apply_spy)
    result = module.apply(supplied, manifest_path=manifest, auto_approve=True, provider="mock")

    assert result.exit_code == 4
    assert writes == []
    assert {c.uid_ref for c in supplied.conflicts} == {"blocked"}


@pytest.mark.parametrize("module_name", ["shim", "api"])
@pytest.mark.parametrize("blocker", ["manifest", "origin_mutation"])
def test_km29_apply_refuses_mismatched_or_mutated_prepared_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module_name: str, blocker: str
) -> None:
    import importlib

    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan
    from keeper_manifest.providers.mock import MockProvider

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    manifest = _km29_named_vault_manifest(tmp_path)
    origin = module.plan(manifest, provider="mock")
    if blocker == "manifest":
        origin.manifest_name = "foreign-manifest"
    prepared = PreparedPlan.from_plan(origin, context=ContextIdentity(provider="mock"))
    if blocker == "origin_mutation":
        origin.changes[0].after["title"] = "Changed after preparation"
    writes = []
    actual = MockProvider.apply_plan

    def apply_spy(self, plan, *, dry_run=False):
        writes.append(plan)
        return actual(self, plan, dry_run=dry_run)

    monkeypatch.setattr(MockProvider, "apply_plan", apply_spy)
    result = module.apply(prepared, manifest_path=manifest, auto_approve=True, provider="mock")

    assert result.exit_code == 5
    assert writes == []
    assert prepared.manifest_name == (
        "foreign-manifest" if blocker == "manifest" else origin.manifest_name
    )


@pytest.mark.parametrize("module_name", ["shim", "api"])
@pytest.mark.parametrize("prepared", [False, True], ids=["plan", "prepared"])
@pytest.mark.parametrize("clean", [False, True], ids=["actionable", "clean"])
def test_km29_apply_executes_supplied_plan_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module_name: str,
    prepared: bool,
    clean: bool,
) -> None:
    import importlib

    from keeper_manifest.providers.mock import MockProvider

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    cli = importlib.import_module("keeper_manifest.cli.main")
    manifest = _km29_named_vault_manifest(tmp_path)
    full = module.plan(manifest, provider="mock")
    selected = next(change for change in full.creates if change.uid_ref == "selected")
    supplied = Plan(full.manifest_name, [] if clean else [selected], [] if clean else ["selected"])
    if prepared:
        from keeper_manifest.core.interfaces import ContextIdentity
        from keeper_manifest.core.planner import PreparedPlan

        supplied = PreparedPlan.from_plan(supplied, context=ContextIdentity(provider="mock"))
    provider = MockProvider()
    monkeypatch.setattr(cli, "_make_provider", lambda *_args, **_kwargs: provider)

    result = module.apply(supplied, manifest_path=manifest, auto_approve=True, provider="mock")

    assert result.exit_code == 0, result.stderr
    assert {record.title for record in provider.discover()} == (set() if clean else {"Selected"})


@pytest.fixture
def _km29_r3_live_service_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import importlib

    from keeper_manifest import shim
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.providers.commander_service import CommanderServiceProvider
    from tests.test_commander_service_contract import RecordService

    manifest = tmp_path / "r3-service.yaml"
    manifest.write_text(
        'version: "1"\nname: r3-service\nresources:\n'
        '  - uid_ref: res.new\n    type: pamMachine\n    title: New\n    host: a.example\n    port: "22"\n',
        encoding="utf-8",
    )
    client = RecordService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    cli = importlib.import_module("keeper_manifest.cli.main")
    monkeypatch.setattr(cli, "_make_provider", lambda *_args, **_kwargs: provider)
    full = shim.plan(manifest, provider="service", folder_uid="FOLDER")
    assert {change.uid_ref for change in full.creates} == {"res.new"}
    # Supply the exact record subset derived from the live plan (C327 strict intent match).
    selected = next(change for change in full.creates if change.uid_ref == "res.new")
    origin = Plan(full.manifest_name, [selected], ["res.new"])
    ctx = ContextIdentity(provider="service", folder_uid="FOLDER")
    assert provider.prepare_plan(origin).context == ctx
    assert client.records == {}
    client.commands.clear()
    return manifest, origin, provider, client


@pytest.mark.parametrize("module_name", ["shim", "api"])
def test_km29_r3_shim_and_api_apply_refuse_contextless_prepared_plan_on_live_target(
    _km29_r3_live_service_target, module_name: str
) -> None:
    import importlib

    from keeper_manifest.core.planner import PreparedPlan

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    manifest, origin, _provider, client = _km29_r3_live_service_target
    unbound = PreparedPlan.from_plan(origin)
    assert unbound.context is None

    try:
        result = module.apply(
            unbound,
            manifest_path=manifest,
            provider="service",
            folder_uid="FOLDER",
            dry_run=False,
            auto_approve=True,
        )
        assert result.exit_code == 5, result.stderr
        assert "context" in result.stderr.lower()
    finally:
        assert [
            c for c in client.commands if c.split()[0] in {"record-add", "record-update", "rm"}
        ] == []
        assert client.records == {}


@pytest.mark.parametrize("module_name", ["shim", "api"])
@pytest.mark.parametrize("dry_run", [False, True], ids=["bound-live", "unbound-dry-run"])
def test_km29_r3_shim_and_api_prepared_plan_healthy_controls(
    _km29_r3_live_service_target, module_name: str, dry_run: bool
) -> None:
    import importlib

    from keeper_manifest.core.planner import PreparedPlan

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    manifest, origin, provider, client = _km29_r3_live_service_target
    prepared = PreparedPlan.from_plan(origin) if dry_run else provider.prepare_plan(origin)

    result = module.apply(
        prepared,
        manifest_path=manifest,
        provider="service",
        folder_uid="FOLDER",
        dry_run=dry_run,
        auto_approve=True,
    )

    assert result.exit_code == (2 if dry_run else 0), result.stderr
    writes = [c for c in client.commands if c.split()[0] in {"record-add", "record-update", "rm"}]
    assert len(writes) == (0 if dry_run else 1)
    assert len(client.records) == (0 if dry_run else 1)


def test_km29_discover_preserves_folder_uid_in_root_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import click

    from keeper_manifest import shim
    from keeper_manifest.cli.discover import discover_cmd

    input_path = tmp_path / "input.json"
    input_path.write_text('{"resources": [], "users": []}', encoding="utf-8")
    output = tmp_path / "discovered.yaml"
    scopes = []
    actual = discover_cmd.callback

    def observe(*args, **kwargs):
        root = click.get_current_context().find_root()
        scopes.append((root.obj or {}).get("folder_uid"))
        return actual(*args, **kwargs)

    monkeypatch.setattr(discover_cmd, "callback", observe)
    result = shim.discover(
        output=output,
        provider="mock",
        folder_uid="FLD_SCOPE_1",
        input_path=input_path,
    )

    assert result.exit_code == 0, result.stderr
    assert scopes == ["FLD_SCOPE_1"]
    assert result.args[result.args.index("--folder-uid") + 1] == "FLD_SCOPE_1"
    assert output.exists()


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"output": "--json"}, "must not start with '-'"),
        ({"output": " --json"}, "must not start with '-'"),
        ({"output": "out\n.yaml"}, "control characters"),
        ({"output": "out.yaml", "folder_uid": "--provider"}, "must not start with '-'"),
        ({"output": "out.yaml", "provider": "-m"}, "must not start with '-'"),
        ({"output": "out.yaml", "input_path": "--evil"}, "must not start with '-'"),
        ({"output": "out.yaml", "name": "--help"}, "must not start with '-'"),
        ({"output": "out.yaml", "name": "bad\x00name"}, "control characters"),
    ],
)
def test_discover_rejects_leading_dash_and_control_chars(
    kwargs: dict[str, str],
    match: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.shim import _discover

    called: list[list[str]] = []
    monkeypatch.setattr(_discover, "_run_keeper_manifest_main", called.append)
    with pytest.raises(ValueError, match=match):
        _discover.discover(**kwargs)
    assert called == []


@pytest.mark.parametrize("module_name", ["shim", "api"])
def test_km29_diff_exposes_context_options_and_honors_seeded_state(
    tmp_path: Path,
    module_name: str,
) -> None:
    import importlib
    import inspect

    module = importlib.import_module(f"keeper_manifest.{module_name}")
    for name in ("context_overrides", "state_from", "ksm_creds_record_uid"):
        assert (
            inspect.signature(module.diff).parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
        )
    manifest = _km29_named_vault_manifest(tmp_path)
    assert module.diff(manifest, provider="mock").exit_code == 2
    result = module.diff(
        manifest,
        provider="mock",
        state_from=manifest,
        context_overrides=(),
        ksm_creds_record_uid=None,
    )
    assert result.exit_code == 0, result.stderr


def test_km29_importing_api_and_shim_keeps_cli_and_providers_lazy() -> None:
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            "import json\n"
            "import sys\n"
            "import keeper_manifest\n"
            "import keeper_manifest.api\n"
            "import keeper_manifest.shim\n"
            "print(json.dumps(sorted(sys.modules)))\n",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    modules = json.loads(result.stdout)
    assert "keeper_manifest.cli.main" not in modules
    assert "keeper_manifest.providers.commander_cli" not in modules
    assert "keeper_manifest.providers.commander_version" not in modules


def _p3a_public_service_target(tmp_path, monkeypatch):
    import importlib

    from keeper_manifest.providers.commander_service import CommanderServiceProvider
    from tests.test_commander_service_contract import RecordService

    source = tmp_path / "public-service.yaml"
    source.write_text(
        'version: "1"\nname: p3a-service\nresources:\n'
        '  - uid_ref: res.new\n    type: pamMachine\n    title: New\n    host: a.example\n    port: "22"\n'
    )
    client = RecordService()
    client.base_url, client.api_key = (
        "https://synthetic-service.example",
        "synthetic-key",
    )
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    cli = importlib.import_module("keeper_manifest.cli.main")
    monkeypatch.setattr(cli, "_make_provider", lambda *a, **k: provider)
    full = plan(source, provider="service", folder_uid="FOLDER")
    selected = next(change for change in full.creates if change.uid_ref == "res.new")
    supplied = Plan(full.manifest_name, [selected], ["res.new"])
    client.commands.clear()
    return source, supplied, provider, client


def test_p3a_shim_apply_lock_journal_parity(tmp_path, monkeypatch):
    from keeper_manifest.core.lock import ApplyLockError, FileLock
    from tests.test_checkpoint import _p3a_assert_intent

    source, supplied, provider, client = _p3a_public_service_target(tmp_path, monkeypatch)
    original = client._post_async
    writes = []

    def post(command, filedata=None):
        if command.startswith("record-add"):
            _p3a_assert_intent(source, "res.new")
            probe = FileLock(str(source))
            with pytest.raises(ApplyLockError):
                probe.acquire()
            writes.append(True)
        return original(command, filedata)

    monkeypatch.setattr(client, "_post_async", post)
    from keeper_manifest.core.planner import ContextIdentity, PreparedPlan

    result = apply(
        PreparedPlan.from_plan(
            supplied, context=ContextIdentity(provider="service", folder_uid="FOLDER")
        ),
        manifest_path=source,
        provider="service",
        folder_uid="FOLDER",
        auto_approve=True,
    )
    assert result.exit_code == 0, result.stderr
    assert writes == [True]
    assert len(client.records) == 1
    with FileLock(str(source)):
        pass


@pytest.mark.parametrize("kind", ["spec", "envelope"])
def test_p3a_shim_spec_and_envelope_stable_anchor(tmp_path, kind):
    from keeper_manifest.core.lock import FileLock
    from tests.test_apply_lock import _p3a_write_source

    source = _p3a_write_source(tmp_path, kind)
    with FileLock(str(source)):
        result = apply(source, provider="mock", auto_approve=True)
    assert result.exit_code != 0
    assert "lock" in result.stderr.lower() or "held" in result.stderr.lower()


def test_p3a_shim_prepared_uid_context_guards_preserved(_km29_r3_live_service_target):
    from dataclasses import replace

    from keeper_manifest.core.planner import PreparedPlan

    source, supplied, provider, client = _km29_r3_live_service_target
    prepared = provider.prepare_plan(supplied)
    assert isinstance(prepared, PreparedPlan)
    foreign = replace(prepared, context=replace(prepared.context, folder_uid="FOREIGN"))
    result = apply(
        foreign, manifest_path=source, provider="service", folder_uid="FOLDER", auto_approve=True
    )
    assert result.exit_code != 0
    assert client.records == {}
    assert not any(c.startswith("record-add") for c in client.commands)


@pytest.mark.parametrize(
    "case", ["valid", "wrong-context", "missing-context", "origin-mutation", "changed-target"]
)
def test_p3a_r3_prepared_native_bridge_guards_context_and_targets(tmp_path, monkeypatch, case):
    from dataclasses import replace

    from keeper_manifest import shim
    from keeper_manifest.core.planner import PreparedPlan
    from tests.test_api_module import _p3a_r3_assert_native_intent, _p3a_r3_native_vault_target
    from tests.test_checkpoint import _p3a_r3_attempt

    source, plan, provider, context, writes, rows = _p3a_r3_native_vault_target(
        tmp_path, monkeypatch
    )
    bound = {0: "EXISTING1"} if case == "changed-target" else None
    prepared = PreparedPlan.from_plan(plan, context=context, target_uids=bound)
    if case == "valid":
        _p3a_r3_assert_native_intent(shim, source, prepared, writes, rows, provider)
        return
    if case == "wrong-context":
        prepared = replace(prepared, context=replace(context, folder_uid="FOREIGN"))
    elif case == "missing-context":
        prepared = PreparedPlan.from_plan(plan)
    elif case == "origin-mutation":
        plan.changes[0].after["fields"][0]["value"][0] = "mutated-after-prepare"
    else:
        assert prepared.changes[0].bound_target_uid == "EXISTING1"
        rows[0] = replace(rows[0], keeper_uid="REPLACED1")
    result = _p3a_r3_attempt(
        lambda: shim.apply(
            prepared, manifest_path=source, provider="commander", folder_uid="F1", auto_approve=True
        )
    )
    assert writes == [], "prepared guards must refuse before the first effect"
    assert result["returned"], "an AttributeError is not a supported prepared-plan refusal"
    assert result["value"].exit_code != 0
    assert any(
        word in result["value"].stderr.lower()
        for word in ("context", "mutat", "target", "bound", "uid")
    )


def test_p3a_r3_shim_native_ordinary_plan_intent_control(tmp_path, monkeypatch):
    from keeper_manifest import shim
    from tests.test_api_module import _p3a_r3_assert_native_intent, _p3a_r3_native_vault_target

    source, plan, provider, _, writes, rows = _p3a_r3_native_vault_target(tmp_path, monkeypatch)
    _p3a_r3_assert_native_intent(shim, source, plan, writes, rows, provider)
