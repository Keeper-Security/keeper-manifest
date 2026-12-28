"""Tests for pam_core apply dispatch."""

from __future__ import annotations

from pathlib import Path

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.providers._commander_mixins import pam_core as pam_core_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("pam-apply", list(changes), [c.uid_ref or "" for c in changes])


def _pam_change(kind: ChangeKind = ChangeKind.CREATE) -> Change:
    return Change(
        kind=kind,
        uid_ref="cfg.1",
        resource_type="pam_configuration",
        title="Config One",
        after={"uid_ref": "cfg.1", "title": "Config One"},
    )


def _gateway_change() -> Change:
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref="gw.new",
        resource_type="gateway",
        title="New Gateway",
        after={
            "uid_ref": "gw.new",
            "name": "New Gateway",
            "mode": "create",
            "ksm_application_name": "Gateway App",
        },
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(pam_core_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(
        pam_core_mixin,
        "_detect_unsupported_capabilities",
        lambda *_args, **_kwargs: [],
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_manifest_source", {"name": "pam-apply"})
    setattr(provider, "_folder_uid", "folder-uid")
    setattr(provider, "last_resolved_folder_uid", None)
    setattr(provider, "last_resolved_users_folder_uid", None)
    return provider


def test_apply_pam_core_dry_run_returns_dry_run_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    calls: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")

    outcomes = provider.apply_plan(_plan(_pam_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)
    assert calls and calls[0][-1] == "--dry-run"


def test_apply_pam_core_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_run_cmd", lambda _args: "")

    assert provider.apply_plan(_plan()) == []


def test_apply_pam_core_commander_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)

    def _raise(_args: list[str]) -> str:
        raise CapabilityError(reason="pam project import failed")

    monkeypatch.setattr(provider, "_run_cmd", _raise)

    with pytest.raises(CapabilityError, match="pam project import failed"):
        provider.apply_plan(_plan(_pam_change()), dry_run=True)


def test_apply_pam_core_dispatches_vault_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    setattr(provider, "_manifest_source", {"schema": "keeper-vault.v1"})
    expected = [ApplyOutcome(uid_ref="login.1", keeper_uid="", action="create")]
    monkeypatch.setattr(
        provider,
        "_apply_vault_plan",
        lambda plan, *, dry_run, checkpoint: expected,
    )

    assert provider.apply_plan(_plan(), dry_run=True) == expected


def test_bug11_gateway_create_auto_creates_ksm_app(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "version": "1",
        "name": "pam-apply",
        "gateways": [
            {
                "uid_ref": "gw.new",
                "name": "New Gateway",
                "mode": "create",
                "ksm_application_name": "Gateway App",
            }
        ],
    }
    created_apps: list[str] = []
    gateway_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(provider, "_ksm_app_rows", lambda: [])
    monkeypatch.setattr(
        provider,
        "_create_ksm_app",
        lambda app_name: created_apps.append(app_name) or "app-uid",
        raising=False,
    )
    monkeypatch.setattr(
        provider,
        "_pam_gateway_new",
        lambda name, app_name, *, node_id=None: gateway_calls.append((name, app_name)) or "token",
    )

    caplog.set_level("INFO")

    provider.apply_plan(_plan(_gateway_change()))

    assert created_apps == ["Gateway App"]
    assert gateway_calls == [("New Gateway", "Gateway App")]
    assert "Auto-creating KSM application 'Gateway App' for gateway 'New Gateway'" in caplog.text


def test_bug13_pam_config_create_with_reference_existing_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "version": "1",
        "name": "pam-apply",
        "gateways": [
            {
                "uid_ref": "gw.existing",
                "name": "Existing Gateway",
                "mode": "reference_existing",
                "keeper_uid": "existing-gw-uid",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "title": "Config One",
                "environment": "local",
                "gateway_uid_ref": "gw.existing",
            }
        ],
    }
    calls: list[list[str]] = []
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [
            {
                "gateway_uid": "existing-gw-uid",
                "gateway_name": "Existing Gateway",
                "app_uid": "app-uid",
                "app_title": "Gateway App",
            }
        ],
    )
    monkeypatch.setattr(provider, "_pam_config_rows", lambda: [])
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")

    provider.apply_plan(_plan(_pam_change()), dry_run=True)

    assert any(call[:5] == ["pam", "project", "extend", "--config", "Config One"] for call in calls)
    assert not any(call[:3] == ["pam", "project", "import"] for call in calls)


@pytest.mark.parametrize("accepts_checkpoint", [True, False])
def test_km15_apply_with_checkpoint_forwards_supported_keyword_and_checks_postconditions(
    monkeypatch: pytest.MonkeyPatch, tmp_path, accepts_checkpoint: bool
) -> None:
    from keeper_manifest.core import outcome_helpers
    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    provider = _provider(monkeypatch)
    origin = _plan(_pam_change(ChangeKind.UPDATE))
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15")
    checkpoint.mark_applied("prior", "update")
    outcomes = [VerifiedOutcome("cfg.1", "K1", "update")]
    calls = []
    checks = []
    actual_assert = outcome_helpers.assert_outcomes_postconditions

    def check(results, *, dry_run):
        checks.append((results, dry_run))
        return actual_assert(results, dry_run=dry_run)

    monkeypatch.setattr(outcome_helpers, "assert_outcomes_postconditions", check)
    monkeypatch.setattr(pam_core_mixin, "assert_outcomes_postconditions", check, raising=False)

    def with_checkpoint(plan, *, dry_run, checkpoint):
        assert checkpoint.is_applied("prior")
        calls.append((plan, dry_run, checkpoint))
        return outcomes

    def legacy(plan, *, dry_run):
        calls.append((plan, dry_run, None))
        return outcomes

    result = provider._apply_with_checkpoint(
        with_checkpoint if accepts_checkpoint else legacy,
        origin,
        dry_run=False,
        checkpoint=checkpoint,
    )

    assert result == outcomes
    assert result is outcomes
    assert calls == [(origin, False, checkpoint if accepts_checkpoint else None)]
    assert checks == [(outcomes, False)]
    assert not checkpoint._path.exists()


@pytest.mark.parametrize("state", ["mismatch", "accepted_unverified"])
def test_km15_apply_with_checkpoint_keeps_verified_progress_on_bad_postconditions(
    monkeypatch: pytest.MonkeyPatch, tmp_path, state: str
) -> None:
    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import ApplyOutcome, VerifiedOutcome

    provider = _provider(monkeypatch)
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15")
    checkpoint.mark_applied("prior", "update")
    before = checkpoint._path.read_bytes()
    clears = []
    actual_clear = checkpoint.clear

    def clear():
        clears.append(True)
        actual_clear()

    monkeypatch.setattr(checkpoint, "clear", clear)
    results = [
        VerifiedOutcome("prior", "K1", "update"),
        ApplyOutcome("cfg.1", "K2", "update", {}, True, state != "accepted_unverified", state),
    ]
    with pytest.raises(CapabilityError):
        provider._apply_with_checkpoint(
            lambda plan, *, dry_run: results,
            _plan(_pam_change()),
            dry_run=False,
            checkpoint=checkpoint,
        )
    assert clears == []
    assert checkpoint.is_applied("prior") and not checkpoint.is_applied("cfg.1")
    assert checkpoint._path.read_bytes() == before
    assert [
        e.uid_ref for e in ApplyCheckpoint.load_or_create(checkpoint.manifest_path, "km15").entries
    ] == ["prior"]


@pytest.mark.parametrize(
    "details,state",
    [
        ({"dry_run": True}, "verified"),
        ({"dry_run": False}, "dry_run"),
        ({"dry_run": False}, "pending"),
    ],
    ids=["dry-run-marker", "dry-run-state", "unknown-state"],
)
def test_km15_r3_apply_with_checkpoint_refuses_explicit_dry_run_or_unknown_state_and_preserves_prior(
    monkeypatch: pytest.MonkeyPatch, tmp_path, details, state
) -> None:
    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    provider = _provider(monkeypatch)
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15-r3")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    old_bytes = checkpoint._path.read_bytes()
    result = VerifiedOutcome("cfg.1", "K1", "update", details, verification_state=state)

    try:
        with pytest.raises(CapabilityError):
            provider._apply_with_checkpoint(
                lambda plan, *, dry_run: [result],
                _plan(_pam_change(ChangeKind.UPDATE)),
                dry_run=False,
                checkpoint=checkpoint,
            )
    finally:
        assert checkpoint._path.exists(), "live refusal must preserve the prior checkpoint"
        assert checkpoint._path.read_bytes() == old_bytes


@pytest.mark.parametrize("result_kind", ["empty", "truncated", "conflict", "skipped"])
def test_km15_r3_apply_with_checkpoint_requires_all_actionable_rows_before_clearing(
    monkeypatch: pytest.MonkeyPatch, tmp_path, result_kind: str
) -> None:
    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    provider = _provider(monkeypatch)
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15-r3")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    old_bytes = checkpoint._path.read_bytes()
    changes = [
        Change(ChangeKind.UPDATE, uid, "gateway_ha_cluster", uid) for uid in ("ha.one", "ha.two")
    ]
    results = [] if result_kind == "empty" else [VerifiedOutcome("ha.one", "K1", "update")]
    if result_kind == "conflict":
        results.append(ApplyOutcome("ha.two", "K2", "conflict"))
    elif result_kind == "skipped":
        results.append(ApplyOutcome("ha.two", "K2", "noop", {"skipped": "skip"}))

    try:
        with pytest.raises(CapabilityError):
            provider._apply_with_checkpoint(
                lambda plan, *, dry_run: results,
                _plan(*changes),
                dry_run=False,
                checkpoint=checkpoint,
            )
    finally:
        assert checkpoint._path.exists(), "incomplete live results must preserve prior progress"
        assert checkpoint._path.read_bytes() == old_bytes


@pytest.mark.parametrize("completion", ["empty", "noop", "resume", "verified", "legacy"])
def test_km15_r3_apply_with_checkpoint_healthy_completion_controls(
    monkeypatch: pytest.MonkeyPatch, tmp_path, completion: str
) -> None:
    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    provider = _provider(monkeypatch)
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15-r3")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    changes = [
        Change(ChangeKind.UPDATE, uid, "gateway_ha_cluster", uid) for uid in ("ha.one", "ha.two")
    ]
    if completion == "empty":
        changes, results = [], []
    elif completion == "noop":
        changes = [Change(ChangeKind.NOOP, "ha.one", "gateway_ha_cluster", "Unchanged")]
        results = [ApplyOutcome("ha.one", "K1", "noop")]
    else:
        outcome_type = ApplyOutcome if completion == "legacy" else VerifiedOutcome
        results = [
            outcome_type(uid, keeper_uid, "update")
            for uid, keeper_uid in (("ha.one", "K1"), ("ha.two", "K2"))
        ]
        if completion == "resume":
            assert checkpoint.record_outcome(VerifiedOutcome("ha.one", "K1", "update"))
            assert checkpoint.is_applied("ha.one")
            results[0] = ApplyOutcome("ha.one", "K1", "noop", {"skipped": "already_applied"})

    actual = provider._apply_with_checkpoint(
        lambda plan, *, dry_run, checkpoint: results,
        _plan(*changes),
        dry_run=False,
        checkpoint=checkpoint,
    )

    assert actual is results
    assert not checkpoint._path.exists()


def test_bug17_import_uses_extend_for_existing_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "version": "1",
        "name": "pam-apply",
        "gateways": [
            {
                "uid_ref": "gw.existing",
                "name": "Existing Gateway",
                "mode": "create",
                "keeper_uid": "existing-gw-uid",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "title": "Config One",
                "environment": "local",
                "gateway_uid_ref": "gw.existing",
            }
        ],
    }
    calls: list[list[str]] = []
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [
            {
                "gateway_uid": "existing-gw-uid",
                "gateway_name": "Existing Gateway",
                "app_uid": "app-uid",
                "app_title": "Gateway App",
            }
        ],
    )
    monkeypatch.setattr(provider, "_pam_config_rows", lambda: [])
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")

    provider.apply_plan(_plan(_pam_change()), dry_run=True)

    assert any(call[:5] == ["pam", "project", "extend", "--config", "Config One"] for call in calls)
    assert not any(call[:3] == ["pam", "project", "import"] for call in calls)


def test_p3a_pam_session_forwarding_and_nonblind_resume(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_bind_session_if_available

    provider = _provider(monkeypatch)
    provider._manifest_name = "pam-apply"
    provider._manifest_source = {"schema": "gateway-ha.v1"}
    source = tmp_path / "pam.yaml"
    source.write_text("schema: gateway-ha.v1\nname: pam-apply\n")
    session = _p3a_bind_session_if_available(provider, source, "gateway-ha:clusters")
    reached = []

    def pilot(plan, *, dry_run, checkpoint=None):
        reached.append(True)
        assert checkpoint is not None
        assert getattr(checkpoint, "journal", None) is not None, (
            "KM16 mixin forwarded legacy membership checkpoint without journal"
        )
        assert provider._apply_run_session is session
        assert not checkpoint.is_applied("cfg.1")
        raise CapabilityError(reason="synthetic stop before remote mutation")

    monkeypatch.setattr(provider, "apply_gateway_ha_plan", pilot)
    with pytest.raises(CapabilityError, match="synthetic stop"):
        provider.apply_plan(_plan(_pam_change()))
    assert reached == [True]


def test_p3a_pam_clear_never_discards_uncertain_journal(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_begin, _p3a_components, _p3a_context, _p3a_journal

    journal, source, digest = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    journal.record_uncertain(operation, reason="interrupted")
    session = _p3a_components()[0].ApplyRunSession(
        journal=journal,
        registry=None,
        source_path=source,
        source_digest=digest,
        context=_p3a_context(),
        family="keeper-vault:records",
    )
    provider = _provider(monkeypatch)
    provider._apply_run_session = session
    checkpoint = session.checkpoint
    # Empty current result cannot clear an unresolved prior operation.
    try:
        provider._apply_with_checkpoint(
            lambda plan, **kw: [], _plan(), dry_run=False, checkpoint=checkpoint
        )
    except CapabilityError:
        pass
    import json

    data = json.loads((tmp_path / "source.yaml.keeper-manifest-journal").read_bytes())
    assert any(e["operation_id"] == operation and e["phase"] == "uncertain" for e in data["events"])
    assert not any(run["status"] == "complete" for run in data["runs"])


def test_p3a_pam_bootstrap_and_row_intent_before_side_effect(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_bind_session_if_available, _p3a_r3_phases

    provider = _provider(monkeypatch)
    provider._manifest_name = "pam-apply"
    source = tmp_path / "pam.yaml"
    source.write_text("version: '1'\nname: pam-apply\n")
    session = _p3a_bind_session_if_available(provider, source, "keeper-pam:gateways")
    journal = source.with_name(source.name + ".keeper-manifest-journal")
    state = source.with_name(source.name + ".keeper-manifest-state")
    before_journal = journal.read_bytes()
    before_state = state.read_bytes() if state.exists() else None
    before_registry = dict(session.registry.mappings)
    calls = []
    monkeypatch.setattr(provider, "_ksm_app_rows", lambda: [])

    def create_app(name):
        calls.append("app")
        return "APP1"

    def create_gateway(*args, **kwargs):
        calls.append("gateway")
        return "token/config-is-not-controller-uid"

    monkeypatch.setattr(provider, "_create_ksm_app", create_app)
    monkeypatch.setattr(provider, "_pam_gateway_new", create_gateway)
    change = _gateway_change()
    # Pinned --config-init b64 returns token/config, never a controller UID.
    # No stable native ownership binding exists for a durable CREATE here.
    with pytest.raises(CapabilityError, match="stable UID ownership contract"):
        provider._apply_gateway_lifecycle_changes(_plan(change), [change], dry_run=False)
    assert calls == []
    assert journal.read_bytes() == before_journal
    assert (state.read_bytes() if state.exists() else None) == before_state
    assert session.registry.mappings == before_registry
    assert _p3a_r3_phases(session) == []


def test_p3a_pam_project_import_persists_every_row_before_bootstrap(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    provider = _provider(monkeypatch)
    provider._manifest_name = "pam-apply"
    source = tmp_path / "project.yaml"
    source.write_text("version: '1'\nname: pam-apply\n")
    _p3a_bind_session_if_available(provider, source, "keeper-pam:resources")
    handler = provider._pam_core_handler()
    monkeypatch.setattr(provider, "_pam_core_handler", lambda: handler)
    machine = Change(
        ChangeKind.CREATE,
        "machine.1",
        "pamMachine",
        "Machine",
        after={"type": "pamMachine", "title": "Machine", "host": "synthetic.example"},
    )
    reached = []

    def import_transport(plan, changes, **kwargs):
        _p3a_assert_intent(source, "cfg.1")
        _p3a_assert_intent(source, "machine.1")
        reached.append(True)
        raise KeyboardInterrupt("synthetic stop before project bootstrap/import")

    monkeypatch.setattr(handler, "_apply_pam_import_or_extend", import_transport)
    with pytest.raises(KeyboardInterrupt):
        provider.apply_plan(_plan(_pam_change(), machine))
    assert reached == [True]


def test_p3a_dispatch_binds_resolved_mc_context_before_pilot_effect(tmp_path):
    from types import SimpleNamespace

    import click

    from keeper_manifest.cli._dispatch.apply_runner import _dispatch_apply_plan
    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.capabilities import DISPATCH_ATTR_TO_FAMILY
    from keeper_manifest.core.checkpoint import ApplyRunSession
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.manifest import load_declarative_manifest
    from tests.test_checkpoint import _p3a_context, _p3a_journal

    source = tmp_path / "source.yaml"
    source.write_text(
        "schema: keeper-ksm.v1\ntarget_mc: '42'\napps:\n  - uid_ref: app\n    name: App\n"
    )
    journal, source, digest = _p3a_journal(tmp_path)
    typed = load_declarative_manifest(source)
    params = SimpleNamespace(
        account_uid="ACCOUNT",
        enterprise_id="ROOT",
        user="login",
        rest_context=SimpleNamespace(server_base="https://synthetic-keeper.example"),
    )
    entered = []

    class Native:
        _folder_uid = "FOLDER"

        def _get_keeper_params(self):
            return params

        def _context_identity_for_params(self, active=None):
            return ContextIdentity(
                provider="commander:synthetic-instance",
                principal="login",
                tenant_id=params.enterprise_id,
                target_mc="42" if params.enterprise_id == "42" else "",
                folder_uid="FOLDER",
            )

        def _with_mc_context(self, target, operation):
            assert str(target) == "42"
            old = params.enterprise_id
            params.enterprise_id = "42"
            try:
                return operation()
            finally:
                params.enterprise_id = old

        def apply_ksm_plan(self, plan, *, dry_run=False, manifest=None):
            assert self._apply_run_session.context.tenant_id == "42"
            assert self._apply_run_session.context.target_mc == "42"
            entered.append(True)
            raise KeyboardInterrupt("synthetic stop before MC pilot effect")

    provider = Native()
    bundle = SimpleNamespace(**{key: None for key in DISPATCH_ATTR_TO_FAMILY})
    bundle.ksm, bundle.manifest_name = typed, "source"
    parent = ApplyRunSession(
        journal, ApplyStateRegistry(), source, digest, _p3a_context(), "keeper-ksm:apps"
    )
    ctx = click.Context(
        click.Command("apply"), obj={"provider": "commander", "_apply_run_session": parent}
    )
    selected = Plan(
        "source",
        [
            Change(
                ChangeKind.CREATE, "app", "ksm_app", "App", after={"uid_ref": "app", "name": "App"}
            )
        ],
        ["app"],
    )
    with ctx, pytest.raises(KeyboardInterrupt):
        _dispatch_apply_plan(
            bundle,
            provider,
            selected,
            provider_name="commander",
            manifest_path=source,
            dry_run=False,
        )
    assert entered == [True] and params.enterprise_id == "ROOT"
    assert not hasattr(provider, "_apply_run_session")


def _p3a_r3_project_case(tmp_path, case):
    from types import SimpleNamespace
    from unittest.mock import patch

    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
    from keeper_manifest.providers._commander.provider_helpers import _pilot_row
    from keeper_manifest.providers._commander_handlers import pam_core as pam_module
    from tests.test_checkpoint import _p3a_r3_bind
    from tests.test_checkpoint import _p3a_r3_marker as marker

    handler = pam_module.PamCoreHandler.__new__(pam_module.PamCoreHandler)
    expected = {"type": "pamMachine", "title": "New Title", "host": "host.test", "port": "22"}
    observed = dict(expected)
    title = expected["title"]
    if case == "wrong-title":
        title = observed["title"] = "Old Title"
    elif case == "wrong-type":
        observed["type"] = "pamDatabase"
    elif case == "wrong-host":
        observed["host"] = "different.test"
    elif case == "normalized-port-and-refs":
        # Keep the semantic scalar normalization control schema-valid. Native
        # configuration membership is covered by the typed R4 relation cases.
        observed.update(port=22)
    observed["_vault_owner_verified"] = True
    row = LiveRecord(
        "PAM1",
        title,
        observed["type"],
        "FOLDER",
        observed,
        marker("machine", "pamMachine"),
        owned=True,
    )
    handler._discover = lambda: [row]
    handler._get_keeper_params = lambda: SimpleNamespace()
    handler._journal_manifest_name = "probe"
    session = _p3a_r3_bind(handler, tmp_path, "keeper-pam:resources")
    change = Change(
        ChangeKind.UPDATE,
        "machine",
        "pamMachine",
        "New Title",
        keeper_uid="PAM1",
        before={"title": "Old Title"},
        after=expected,
    )
    results = []
    error = None
    with patch.object(
        pam_module, "keeper_api_module", return_value=SimpleNamespace(sync_down=lambda p: None)
    ):

        def observer(c, r):
            return handler._observe_project_row(c, r, session=session)

        try:
            with _pilot_row(handler, change, results, dry_run=False, observer=observer):
                results.append(
                    ApplyOutcome(
                        "machine",
                        "PAM1",
                        "update",
                        {
                            "marker_written": case == "healthy",
                            "reason": "record not found after apply" if case != "healthy" else "",
                        },
                    )
                )
        except Exception as exc:
            error = str(exc)
    return error, results, session


@pytest.mark.parametrize("case", ["wrong-title", "wrong-type"])
def test_p3a_r3_project_verification_requires_requested_title_and_native_type(tmp_path, case):
    from tests.test_checkpoint import _p3a_r3_phases

    error, results, session = _p3a_r3_project_case(tmp_path, case)
    assert "verified" not in _p3a_r3_phases(session), (
        "owned prior UID hid requested title/type mismatch"
    )
    assert error and results[-1].verification_state != "verified"


@pytest.mark.parametrize("case", ["healthy", "wrong-host", "normalized-port-and-refs"])
def test_p3a_r3_project_matching_and_wrong_host_controls(tmp_path, case):
    from tests.test_checkpoint import _p3a_r3_phases

    error, results, session = _p3a_r3_project_case(tmp_path, case)
    if case in {"healthy", "normalized-port-and-refs"}:
        assert error is None and results[-1].verification_state == "verified"
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    else:
        assert error and _p3a_r3_phases(session)[-1] == "uncertain"


def _p3a_ag_pam(rows, effects, **overrides):
    import inspect

    from keeper_manifest.providers._commander_handlers import pam_core as pam_module
    from tests.test_checkpoint import _p3a_r3_unavailable as unavailable

    kwargs = {key: unavailable for key in inspect.signature(pam_module.PamCoreHandler).parameters}
    kwargs.update(
        get_apply_manifest_path=lambda: None,
        get_manifest_source=lambda: {},
        manifest_source_is_ai_agent=lambda *a: False,
        manifest_source_is_nhi=lambda *a: False,
        detect_unsupported_capabilities=lambda *a, **k: [],
        rotation_apply_is_enabled=lambda: False,
        ensure_keepercommander_version_for_apply=lambda: None,
        discover=lambda: list(rows),
        run_cmd=lambda args: effects.append(args) or "",
    )
    kwargs.update(overrides)
    h = pam_module.PamCoreHandler(**kwargs)
    h._journal_manifest_name = "probe"
    return h


@pytest.mark.parametrize("absent", [True, False])
def test_p3a_ag03_effect_requires_postcondition(tmp_path, monkeypatch, absent):
    from types import SimpleNamespace

    from keeper_manifest.core import Change, ChangeKind, Plan
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.providers._commander_handlers import pam_core
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker, _p3a_r3_phases

    rows = [
        LiveRecord(
            "PAM1",
            "Machine",
            "pamMachine",
            "FOLDER",
            {"title": "Machine", "_vault_owner_verified": True},
            _p3a_r3_marker("machine", "pamMachine"),
            owned=True,
        )
    ]
    effects, cache = [], {"PAM1": {"record_uid": "PAM1"}}
    params = SimpleNamespace(
        record_cache=cache,
        record_owner_cache={"PAM1": SimpleNamespace(owner=True)},
    )
    monkeypatch.setattr(
        pam_core, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )

    def remove(argv):
        assert argv == ["rm", "--force", "PAM1"]
        effects.append(argv)
        if absent:
            rows.clear()
            cache.clear()
        return ""

    h = _p3a_ag_pam(
        rows,
        effects,
        run_cmd=remove,
        get_keeper_params=lambda: params,
        get_provider_attr=lambda name: remove if name == "_run_cmd" else None,
    )
    session = _p3a_r3_bind(h, tmp_path, "keeper-pam:resources")
    change = Change(
        ChangeKind.DELETE,
        "machine",
        "pamMachine",
        "Machine",
        keeper_uid="PAM1",
        before={"title": "Machine"},
    )
    result = _p3a_r3_attempt(lambda: h.apply_plan(Plan("probe", [change], ["machine"])))
    assert len(effects) == 1
    if absent:
        assert result["returned"], result
        assert result["value"][0].verification_state == "verified"
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    else:
        assert not result["returned"] and _p3a_r3_phases(session)[-1] == "uncertain"


@pytest.mark.parametrize("case", ["create", "noop-update", "name-delete", "bound-delete"])
def test_p3a_ag04_gateway_uid_and_noop(tmp_path, case):
    from keeper_manifest.core import Change, ChangeKind, Plan
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_phases

    rows = [] if case == "create" else [{"gateway_uid": "GW1", "gateway_name": "edge"}]
    effects = []

    def new(name, app, **kwargs):
        effects.append("gateway")
        rows.append({"gateway_uid": "GW1", "gateway_name": name})
        return "ONE_TIME_TOKEN"

    def remove(uid):
        effects.append(uid)
        rows.clear()
        return ""

    h = _p3a_ag_pam(
        [],
        effects,
        pam_gateway_rows=lambda: list(rows),
        ksm_app_rows=lambda: [],
        create_ksm_app=lambda name: effects.append("app") or "APP1",
        pam_gateway_new=new,
        pam_gateway_remove=remove,
        invalidate_pam_gateway_rows_cache=lambda: None,
    )
    if case == "create":
        change = Change(
            ChangeKind.CREATE,
            "gateway",
            "gateway",
            "edge",
            after={"name": "edge", "ksm_application_name": "app", "mode": "create"},
        )
    elif case == "noop-update":
        change = Change(ChangeKind.UPDATE, "gateway", "gateway", "edge", keeper_uid="GW1", after={})
    else:
        change = Change(
            ChangeKind.DELETE,
            "gateway",
            "gateway",
            "edge",
            keeper_uid="GW1" if case == "bound-delete" else None,
            before={"name": "edge"},
        )
    session = _p3a_r3_bind(h, tmp_path, "keeper-pam:gateways")
    result = _p3a_r3_attempt(
        lambda: h.apply_gateway_lifecycle_changes(
            Plan("probe", [change], ["gateway"]), [change], dry_run=False
        )
    )
    if case == "bound-delete":
        assert result["returned"] and effects == ["GW1"], result
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    elif case == "noop-update":
        assert result["returned"] and result["value"][0].action == "noop", result
        assert not effects and _p3a_r3_phases(session) == []
    else:
        assert not result["returned"] and effects == [], result
        assert _p3a_r3_phases(session) == []


def _p3a_sec_r4_pam_session(provider, params, tmp_path, family):
    import hashlib

    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider

    provider._manifest_name, provider._folder_uid, provider._session_generation = (
        "probe",
        "FOLDER",
        0,
    )
    provider._keeper_params = params
    provider._get_keeper_params = lambda: params
    provider._with_keeper_session_refresh = lambda fn: fn()
    source = tmp_path / "source.yaml"
    source.write_text("version: '1'\nname: probe\n")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    session = ApplyRunSession(
        RunJournal.open(source, digest),
        ApplyStateRegistry(),
        source,
        digest,
        _durable_context_for_provider(provider),
        family,
        runtime_context=provider._context_identity_for_params(params),
        _identity_resolver=lambda: _durable_context_for_provider(provider),
        _runtime_resolver=lambda: provider._context_identity_for_params(params),
    )
    session.registry = session.registry.for_scope(session.context, family)
    provider._apply_run_session = session
    return session


def _p3a_sec_r4_gateway_cache(tmp_path, monkeypatch, case):
    from types import SimpleNamespace

    from keepercommander import api as native_api
    from keepercommander import utils
    from keepercommander.commands import discoveryrotation as native
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.params import KeeperParams
    from keepercommander.proto import pam_pb2

    provider = _provider(monkeypatch)
    provider._manifest_source = {"version": "1", "name": "probe"}
    params = KeeperParams()
    params.account_uid = "synthetic-account"
    params.rest_context.server_base = "https://synthetic.invalid/api/rest/"
    session = _p3a_sec_r4_pam_session(provider, params, tmp_path, "keeper-pam:gateways")
    uid_bytes, app_bytes = b"0123456789abcdef", b"fedcba9876543210"  # pragma: allowlist secret
    uid = utils.base64_url_encode(uid_bytes)
    params.record_cache[utils.base64_url_encode(app_bytes)] = {
        "version": 5,
        "data_unencrypted": b'{"type":"app","title":"App"}',
    }
    state = {
        "outage_reads": 0,
        "rows": [
            pam_pb2.PAMController(
                controllerUid=uid_bytes, controllerName="Old", applicationUid=app_bytes
            )
        ],
        "calls": [],
        "writes": [],
    }

    def rest(active, request, endpoint, **kwargs):
        assert active is params
        state["calls"].append(endpoint)
        if endpoint == "pam/get_controllers":
            if case == "post-outage" and state["writes"]:
                state["outage_reads"] += 1
                raise CapabilityError(reason="synthetic readback unavailable")
            return pam_pb2.PAMControllersResponse(controllers=state["rows"])
        state["writes"].append(endpoint)
        if endpoint == "pam/modify_controller":
            assert request.controllerUid == uid_bytes
            if case != "no-effect":
                state["rows"] = [
                    pam_pb2.PAMController(
                        controllerUid=uid_bytes,
                        controllerName=request.controllerName,
                        applicationUid=app_bytes,
                    )
                ]
            return None
        if endpoint == "pam/remove_controller":
            assert request.uid == uid_bytes
            state["rows"] = []
            return pam_pb2.PAMRemoveControllerResponse()
        raise AssertionError("Unexpected native endpoint: " + endpoint)

    def command(argv):
        assert argv == ["pam", "gateway", "list", "--format", "json"]
        return native.PAMGatewayListCommand().execute(params, format="json")

    monkeypatch.setattr(native_api, "communicate_rest", rest)
    monkeypatch.setattr(native_api, "sync_down", lambda p: None)
    monkeypatch.setattr(
        native, "router_get_connected_gateways", lambda *a, **k: SimpleNamespace(controllers=[])
    )
    monkeypatch.setattr(
        native.router_helper, "get_router_url", lambda *a, **k: "https://synthetic.invalid"
    )
    monkeypatch.setattr(
        native.KSMCommand, "get_ksm_app_display_info", lambda *a, **k: ("App", True, "App")
    )
    monkeypatch.setattr(native, "ensure_gateway_management_allowed", lambda *a, **k: True)
    monkeypatch.setattr(provider, "_run_cmd", command)
    gateway_helper.invalidate_gateway_cache()
    try:
        assert provider._pam_gateway_rows()[0]["gateway_uid"] == uid
        if case == "warm-stale":
            state["rows"][0].controllerName = "New"
        desired = "Old" if case == "already-desired" else "New"
        kind = ChangeKind.DELETE if case == "delete" else ChangeKind.UPDATE
        change = Change(
            kind,
            "gateway.main",
            "gateway",
            "Old",
            keeper_uid=uid,
            before={"name": "Old"},
            after={"name": desired} if kind is ChangeKind.UPDATE else {},
        )
        error, outcomes = None, []
        try:
            outcomes = provider.apply_plan(Plan("probe", [change], ["gateway.main"]))
        except CapabilityError as exc:
            error = str(exc)
        return state, session, outcomes, error
    finally:
        gateway_helper.invalidate_gateway_cache()


@pytest.mark.parametrize("case", ["update", "delete", "warm-stale"])
def test_p3a_sec_r4_02_provider_gateway_reads_fresh_before_and_after(tmp_path, monkeypatch, case):
    state, session, outcomes, error = _p3a_sec_r4_gateway_cache(tmp_path, monkeypatch, case)
    assert state["writes"], "native mutation was not reached"
    assert state["calls"].count("pam/get_controllers") >= 3, (
        "P3A-SEC-02: warm provider/SDK caches replaced fresh pre/post native observations",
        state,
    )
    assert error is None and outcomes[-1].verification_state == "verified", error
    assert session.journal._data["events"][-1]["phase"] == "verified"
    if case == "delete":
        assert state["rows"] == [] and not session.registry.mappings
    else:
        assert state["rows"][0].controllerName == "New" and session.registry.mappings


@pytest.mark.parametrize("case", ["already-desired", "no-effect", "post-outage"])
def test_p3a_sec_r4_02_native_gateway_controls(tmp_path, monkeypatch, case):
    state, session, outcomes, error = _p3a_sec_r4_gateway_cache(tmp_path, monkeypatch, case)
    phases = [e["phase"] for e in session.journal._data["events"]]
    if case == "already-desired":
        assert error is None and outcomes[-1].verification_state == "verified"
        assert state["rows"][0].controllerName == "Old"
    else:
        assert error and "verified" not in phases and phases[-1] == "uncertain"
        assert not session.registry.mappings
        if case == "post-outage":
            assert state["outage_reads"] > 0, (
                "P3A-SEC-02: cached postread never attempted authoritative outage readback"
            )


def _p3a_sec_r4_relation(tmp_path, monkeypatch, relation, case, *, scalar_only_update=False):
    import importlib
    import json
    from types import SimpleNamespace

    from keepercommander import api as native_api
    from keepercommander import utils, vault
    from keepercommander.commands import discoveryrotation as native_commands
    from keepercommander.commands.pam import config_helper, gateway_helper
    from keepercommander.commands.pam.config_facades import PamConfigurationRecordFacade
    from keepercommander.keeper_dag import EdgeType
    from keepercommander.params import KeeperParams
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.manifest import load_declarative_manifest_string
    from keeper_manifest.core.metadata import (
        MARKER_FIELD_LABEL,
        encode_marker,
        serialize_marker,
    )
    from keeper_manifest.core.models import (
        Manifest,
        PamConfigurationLocal,
        PamConfigurationReference,
        PamMachine,
    )
    from keeper_manifest.core.schema import validate_manifest

    graph_module = importlib.import_module(
        "keepercommander.commands.tunnel.port_forward.TunnelGraph"
    )
    tunnel_helpers = importlib.import_module(
        "keepercommander.commands.tunnel.port_forward.tunnel_helpers"
    )
    provider = _provider(monkeypatch)
    params = KeeperParams()
    params.account_uid, params.user = "synthetic-account", "offline"
    params.account_uid_bytes = b"synthetic-owner"
    params.rest_context.server_base = "https://synthetic.invalid/api/rest/"
    # Exact-UID references still require native owner/member proof for both
    # scaffold folders before project extend can perform any mutation.
    for folder_uid in ("FOLDER", "USERS"):
        params.folder_cache[folder_uid] = SimpleNamespace(
            uid=folder_uid, type="shared_folder", parent_uid=""
        )
        params.shared_folder_cache[folder_uid] = {
            "shared_folder_uid": folder_uid,
            "owner_username": params.user,
            "users": [],
            "teams": [],
        }
    # These exact scaffold folders are owned in this fixture independently of
    # the record/controller relationship being tested. Do not infer authority
    # from cached owner_username or prove any other folder UID. The negative
    # record marker, scalar and native relationship cases remain unchanged.
    server_owners = {
        folder_uid: utils.base64_url_encode(params.account_uid_bytes)
        for folder_uid in ("FOLDER", "USERS")
    }
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_apply._pam_shared_folder_owner_uids",
        lambda active, api: dict(server_owners) if active is params else {},
    )
    session = _p3a_sec_r4_pam_session(
        provider,
        params,
        tmp_path,
        "keeper-pam:configs" if relation == "configuration" else "keeper-pam:resources",
    )
    config_uid, resource_uid, gateway_uid, foreign_uid = [
        utils.base64_url_encode(bytes([i]) * 16) for i in (31, 32, 33, 34)
    ]
    state = {"effects": [], "reads": [], "post": False}
    params.record_owner_cache[resource_uid] = SimpleNamespace(owner=True)

    def graph_load(dag, *args, **kwargs):
        state["reads"].append(("dag", dag.uid, state["post"]))
        assert dag.conn.params is params and dag.uid == config_uid
        if case == "missing-graph":
            return None
        if case in {"failed-read", "known-unavailable"}:
            raise CapabilityError(reason="synthetic DAG read unavailable")
        config = dag.add_vertex(uid=config_uid)
        resource = dag.add_vertex(uid=resource_uid)
        if case not in {"wrong-relation", "missing-link"}:
            resource.belongs_to(config, EdgeType.LINK)
        elif case == "wrong-relation":
            foreign = dag.add_vertex(uid=foreign_uid)
            resource.belongs_to(foreign, EdgeType.LINK)
        return None

    def tokens(active):
        assert active is params
        if case == "known-unavailable":
            raise CapabilityError(reason="synthetic native relationship authority unavailable")
        return b"synthetic-session", b"synthetic-transmission", b"0" * 32

    monkeypatch.setattr(graph_module.DAG, "load", graph_load)
    monkeypatch.setattr(
        tunnel_helpers,
        "get_config_uid",
        lambda *a: (_ for _ in ()).throw(AssertionError("must use expected config is_config=True")),
    )
    monkeypatch.setattr(tunnel_helpers, "get_keeper_tokens", tokens)
    monkeypatch.setattr(graph_module, "get_config_uid", tunnel_helpers.get_config_uid)
    record = vault.TypedRecord()
    record.record_uid, record.type_name, record.title = (
        config_uid,
        "pamNetworkConfiguration",
        "Config",
    )
    record.fields = [
        vault.TypedField.new_field(
            "pamResources",
            [
                {
                    "controllerUid": foreign_uid
                    if case == "wrong-relation"
                    else ""
                    if case == "missing-controller"
                    else gateway_uid,
                    "folderUid": "FOLDER",
                    "resourceRef": [],
                }
            ],
        )
    ]
    facade = PamConfigurationRecordFacade()
    facade.record = record

    def rest(active, request, endpoint, **kwargs):
        assert active is params
        if endpoint == "pam/get_controllers":
            state["reads"].append(("gateway-list", gateway_uid, state["post"]))
            return pam_pb2.PAMControllersResponse(
                controllers=[
                    pam_pb2.PAMController(
                        controllerUid=utils.base64_url_decode(gateway_uid),
                        controllerName="Gateway",
                        applicationUid=b"a" * 16,
                    )
                ]
            )
        assert endpoint == "pam/get_configuration_controller"
        assert request.uid == utils.base64_url_decode(config_uid)
        state["reads"].append(("controller", config_uid, state["post"]))
        if case in {"known-unavailable", "failed-read"}:
            raise CapabilityError(reason="synthetic controller endpoint unavailable")
        value = facade.controller_uid
        return pam_pb2.PAMController(controllerUid=utils.base64_url_decode(value) if value else b"")

    monkeypatch.setattr(native_api, "communicate_rest", rest)
    monkeypatch.setattr(native_api, "sync_down", lambda active, **kw: None)
    monkeypatch.setattr(native_api, "query_enterprise", lambda *a, **kw: None)
    monkeypatch.setattr(
        native_commands,
        "router_get_connected_gateways",
        lambda *a, **kw: SimpleNamespace(controllers=[]),
    )
    monkeypatch.setattr(
        native_commands.router_helper,
        "get_router_url",
        lambda *a, **kw: "https://synthetic.invalid",
    )
    monkeypatch.setattr(
        native_commands.KSMCommand,
        "get_ksm_app_display_info",
        lambda *a, **kw: ("App", True, "App"),
    )
    monkeypatch.setattr(native_commands, "ensure_gateway_management_allowed", lambda *a, **kw: True)
    gateway_helper.invalidate_gateway_cache()

    def load_record(active, uid):
        assert active is params
        if uid == config_uid:
            state["reads"].append(("controller-facade", uid, state["post"]))
            return None if case in {"known-unavailable", "failed-read"} else record
        if uid == resource_uid:
            machine = vault.TypedRecord()
            machine.record_uid, machine.type_name, machine.title = uid, "pamMachine", "Machine"
            machine.custom = [
                vault.TypedField.new_field("text", serialize_marker(row.marker), MARKER_FIELD_LABEL)
            ]
            return machine
        return None

    monkeypatch.setattr(vault.KeeperRecord, "load", staticmethod(load_record))
    # Calibrate actual native readers independently of the desired-derived discover row.
    if relation == "resource":
        tdag = graph_module.TunnelDAG(
            params, b"s", b"t", config_uid, is_config=True, transmission_key=b"0" * 32
        )
        authoritative = bool(tdag.resource_belongs_to_config(resource_uid))
        assert authoritative is (
            case
            not in {
                "wrong-relation",
                "missing-link",
                "missing-graph",
                "failed-read",
                "known-unavailable",
            }
        )
    else:
        assert facade.resource_ref == []  # Legacy refs cannot prove membership.
        if case not in {"known-unavailable", "failed-read"}:
            response = config_helper.configuration_controller_get(
                params, utils.base64_url_decode(config_uid)
            )
            assert response.controllerUid == (
                utils.base64_url_decode(facade.controller_uid) if facade.controller_uid else b""
            )
    expected = {
        "uid_ref": "machine.main",
        "type": "pamMachine",
        "title": "Machine",
        "host": "host.test",
        "pam_configuration_uid_ref": "config.main",
    }
    resource_type, uid, ref = "pamMachine", resource_uid, "machine.main"
    if relation == "configuration":
        expected = {
            "uid_ref": "config.main",
            "title": "Config",
            "environment": "local",
            "gateway_uid_ref": "gateway.main",
        }
        resource_type, uid, ref = "pam_configuration", config_uid, "config.main"
    observed = {k: v for k, v in expected.items() if not k.endswith("_uid_ref")}
    if case == "wrong-scalar":
        observed["host"] = "wrong.test"
    row = LiveRecord(
        uid,
        expected["title"],
        resource_type,
        "FOLDER",
        observed,
        encode_marker(
            uid_ref=ref,
            manifest="foreign" if case == "wrong-owner" else "probe",
            resource_type=resource_type,
        ),
        owned=True,
    )
    provider._manifest_source = {
        "version": "1",
        "name": "probe",
        "gateways": [
            {
                "uid_ref": "gateway.main",
                "name": "Gateway",
                "mode": "reference_existing",
                "keeper_uid": gateway_uid,
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "config.main",
                "title": "Config",
                "mode": "reference_existing",
                "keeper_uid": config_uid,
            }
            if relation == "resource"
            else dict(expected)
        ],
        "resources": [expected] if relation == "resource" else [],
    }
    if case == "local-colon-ref":
        if relation == "resource":
            provider._manifest_source["pam_configurations"][0]["uid_ref"] = "config:main"
            expected["pam_configuration_uid_ref"] = "config:main"
        else:
            provider._manifest_source["gateways"][0]["uid_ref"] = "gateway:main"
            expected["gateway_uid_ref"] = "gateway:main"
            provider._manifest_source["pam_configurations"][0]["gateway_uid_ref"] = "gateway:main"
    assert validate_manifest(provider._manifest_source) == "pam-environment.v1"
    typed = load_declarative_manifest_string(json.dumps(provider._manifest_source), suffix=".json")
    assert isinstance(typed, Manifest)
    configuration = typed.pam_configurations[0]
    if relation == "resource":
        assert isinstance(configuration, PamConfigurationReference)
        assert configuration.keeper_uid == config_uid and not hasattr(
            configuration, "gateway_uid_ref"
        )
        assert isinstance(typed.resources[0], PamMachine)
        assert typed.resources[0].pam_configuration_uid_ref == configuration.uid_ref
    else:
        assert isinstance(configuration, PamConfigurationLocal)
        assert configuration.gateway_uid_ref == typed.gateways[0].uid_ref
        assert "mode" not in provider._manifest_source["pam_configurations"][0]
        assert "keeper_uid" not in provider._manifest_source["pam_configurations"][0]
    state["typed_schema_valid"] = True
    state["typed_configuration"] = type(configuration).__name__
    state["validated_manifest"] = json.loads(json.dumps(provider._manifest_source))
    monkeypatch.setattr(provider, "discover", lambda: [row])
    monkeypatch.setattr(provider, "_resolve_project_resources_folder", lambda project: "FOLDER")
    monkeypatch.setattr(
        provider, "_pam_apply_manifest_shared_folder_permissions", lambda **kw: None
    )
    monkeypatch.setattr(provider, "_write_marker", lambda *a, **kw: None)
    for name in (
        "_apply_rotation_settings",
        "_apply_rotation_scripts",
        "_apply_resource_attachments",
        "_apply_pam_user_saas_plugins",
    ):
        monkeypatch.setattr(provider, name, lambda *a, **kw: [])
    monkeypatch.setattr(
        provider,
        "_resolve_pam_config_by_keeper_uid",
        lambda uid: {
            "config_uid": config_uid,
            "config_name": "Config",
            "existing_resources_folder_title": "Resources",
            "existing_users_folder_title": "Users",
            "existing_resources_folder_uid": "FOLDER",
            "existing_users_folder_uid": "USERS",
            "app_uid": "APP_UID",
        },
    )
    monkeypatch.setattr(
        provider,
        "_pam_config_rows",
        # This table resolves identity only; controller authority must come from
        # the fresh exact-UID facade or native endpoint configured above.
        lambda: [{"config_uid": config_uid, "config_name": "Config"}],
    )

    # This fixture supplies one authenticated params object throughout; a folder
    # scaffold lookup cannot perform a login or replace that synthetic session.
    monkeypatch.setattr(provider, "_invalidate_keeper_params", lambda: None)
    monkeypatch.setattr(
        provider,
        "_ensure_reference_project_scaffold",
        lambda **kw: {
            "resources_uid": "FOLDER",
            "users_uid": "USERS",
            "resources_name": "Resources",
            "users_name": "Users",
        },
    )

    def command(argv):
        if argv == ["pam", "gateway", "list", "--format", "json"]:
            return native_commands.PAMGatewayListCommand().execute(params, format="json")
        assert argv[:2] == ["pam", "project"] and argv[2] in {"import", "extend", "update"}, argv
        state["effects"].append(list(argv))
        if "--file" in argv:
            payload = json.loads(
                __import__("pathlib").Path(argv[argv.index("--file") + 1]).read_text()
            )
            assert isinstance(payload, dict)
        state["post"] = True
        return ""

    monkeypatch.setattr(provider, "_run_cmd", command)
    change_before = {"title": expected["title"]}
    change_after = expected
    if scalar_only_update:
        change_before = {"host": "old.test"} if relation == "resource" else {"environment": "aws"}
        change_after = {"host": "host.test"} if relation == "resource" else {"environment": "local"}
        assert "pam_configuration_uid_ref" not in change_after
        assert "gateway_uid_ref" not in change_after
    change = Change(
        ChangeKind.UPDATE,
        ref,
        resource_type,
        expected["title"],
        keeper_uid=uid,
        before=change_before,
        after=change_after,
    )
    error, outcomes = None, []
    try:
        outcomes = provider.apply_plan(Plan("probe", [change], [ref]))
    except (CapabilityError, OwnershipError) as exc:
        error = str(exc)
    finally:
        gateway_helper.invalidate_gateway_cache()
    return state, session, outcomes, error


@pytest.mark.parametrize(
    "relation,case",
    [
        ("resource", "wrong-relation"),
        ("resource", "missing-link"),
        ("resource", "missing-graph"),
        ("resource", "failed-read"),
        ("resource", "known-unavailable"),
        ("configuration", "wrong-relation"),
        ("configuration", "missing-controller"),
        ("configuration", "known-unavailable"),
    ],
)
def test_p3a_sec_r4_03_native_relationship_authority_required(
    tmp_path, monkeypatch, relation, case, record_property
):
    state, session, outcomes, error = _p3a_sec_r4_relation(tmp_path, monkeypatch, relation, case)
    record_property("pam_relationship", __import__("json").dumps(state, sort_keys=True))
    phases = [e["phase"] for e in session.journal._data["events"]]
    assert "verified" not in phases and not session.registry.mappings, (
        "P3A-SEC-03: native requested relationship absent/unavailable but row verified",
        relation,
        case,
        phases,
    )
    assert error
    if case == "known-unavailable":
        assert state["effects"] == [] and phases == []
    elif state["effects"]:
        assert phases[-1] == "uncertain"


@pytest.mark.parametrize(
    "relation,case",
    [
        ("resource", "healthy"),
        ("configuration", "healthy"),
        ("resource", "wrong-scalar"),
        ("resource", "wrong-owner"),
    ],
)
def test_p3a_sec_r4_03_native_relationship_controls(
    tmp_path, monkeypatch, relation, case, record_property
):
    state, session, outcomes, error = _p3a_sec_r4_relation(tmp_path, monkeypatch, relation, case)
    record_property("pam_relationship", __import__("json").dumps(state, sort_keys=True))
    phases = [e["phase"] for e in session.journal._data["events"]]
    assert state["typed_schema_valid"]
    if case == "healthy":
        assert error is None and outcomes[-1].verification_state == "verified", error
        assert phases[-1] == "verified" and session.registry.mappings
    else:
        assert error and "verified" not in phases and not session.registry.mappings


@pytest.mark.parametrize("relation", ["resource", "configuration"])
def test_p3a_sec_r4_03_consumer_reads_native_relation_after_mutation(
    tmp_path, monkeypatch, relation
):
    state, session, outcomes, error = _p3a_sec_r4_relation(
        tmp_path, monkeypatch, relation, "healthy"
    )
    assert error is None and outcomes[-1].verification_state == "verified", error
    accepted_readers = {"dag"} if relation == "resource" else {"controller", "controller-facade"}
    assert any(post and reader in accepted_readers for reader, uid, post in state["reads"]), (
        "P3A-SEC-03: verified consumer never read native relationship after mutation",
        relation,
    )


@pytest.mark.parametrize("relation", ["resource", "configuration"])
def test_p3a_sec_r4_03_schema_valid_local_colon_refs_keep_native_authority(
    tmp_path, monkeypatch, relation
):
    state, session, outcomes, error = _p3a_sec_r4_relation(
        tmp_path, monkeypatch, relation, "local-colon-ref"
    )
    assert state["typed_schema_valid"]
    assert error is None and outcomes[-1].verification_state == "verified", (
        "P3A-SEC-03: schema-valid local colon reference rejected despite native authority",
        error,
    )
    assert session.journal._data["events"][-1]["phase"] == "verified"


@pytest.mark.parametrize("relation", ["resource", "configuration"])
def test_p3a_sec_08_scalar_only_update_mismatched_edge_returns_uncertain(
    tmp_path, monkeypatch, relation
):
    state, session, outcomes, error = _p3a_sec_r4_relation(
        tmp_path, monkeypatch, relation, "wrong-relation", scalar_only_update=True
    )
    phases = [e["phase"] for e in session.journal._data["events"]]
    assert error and "verified" not in phases and not session.registry.mappings, (
        "P3A-SEC-03/08: scalar-only UPDATE omitted _DIFF_IGNORED_FIELDS ref and skipped edge verification",
        relation,
        phases,
        outcomes,
    )
    assert state["effects"] and phases[-1] == "uncertain"

    (healthy_dir := tmp_path / "healthy").mkdir()
    state_ok, session_ok, outcomes_ok, error_ok = _p3a_sec_r4_relation(
        healthy_dir, monkeypatch, relation, "healthy", scalar_only_update=True
    )
    assert error_ok is None and outcomes_ok[-1].verification_state == "verified", error_ok
    assert session_ok.journal._data["events"][-1]["phase"] == "verified"
    accepted_readers = {"dag"} if relation == "resource" else {"controller", "controller-facade"}
    assert any(post and reader in accepted_readers for reader, _, post in state_ok["reads"])


def test_pilot_project_batch_verifies_pam_configuration_before_consumers(
    tmp_path, monkeypatch
) -> None:
    from types import SimpleNamespace

    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.interfaces import ApplyOutcome
    from keeper_manifest.providers._commander.provider_helpers import (
        _pilot_observation,
        _pilot_project_batch,
    )
    from keeper_manifest.providers._commander_handlers import pam_core as pam_module
    from tests.test_checkpoint import _p3a_r3_bind

    observed_order: list[str] = []
    seen_cfg_in_registry: list[str] = []
    owner = SimpleNamespace(_get_manifest_source=lambda: {}, _get_keeper_params=lambda: object())
    session = _p3a_r3_bind(owner, tmp_path, "keeper-pam:resources")
    session.registry = ApplyStateRegistry()

    def observe(change, result, *, session):
        observed_order.append(change.resource_type)
        if change.resource_type == "pamMachine":
            view = session.registry.for_scope(session.context, "keeper-pam:configs")
            seen_cfg_in_registry.append(view.resolve_ref("lab-cfg"))
        return _pilot_observation(session, change, result, [result], owned=True, desired=True)

    owner._observe_project_row = observe
    monkeypatch.setattr(
        pam_module, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    cfg_change = Change(ChangeKind.CREATE, "lab-cfg", "pam_configuration", "Lab Config")
    mac_change = Change(ChangeKind.CREATE, "lab-mac", "pamMachine", "Lab Machine")
    # Pass consumer BEFORE producer to verify producer-first observation ordering.
    outcomes: list[ApplyOutcome] = []
    with _pilot_project_batch(
        owner,
        Plan("smoke", [mac_change, cfg_change], ["lab-cfg", "lab-mac"]),
        [mac_change, cfg_change],
        outcomes,
        dry_run=False,
    ):
        outcomes.append(ApplyOutcome("lab-mac", "MAC_UID_00000000000001", "create"))
        outcomes.append(ApplyOutcome("lab-cfg", "CFG_UID_00000000000001", "create"))

    assert observed_order == ["pam_configuration", "pamMachine"]
    assert seen_cfg_in_registry == ["CFG_UID_00000000000001"]


def test_apply_pam_import_or_extend_restores_pinned_folder_uid_for_identity_check(
    tmp_path, monkeypatch
) -> None:
    """Scaffold folder selection must not mutate provider._folder_uid across _assert_identity."""
    from types import SimpleNamespace
    from unittest.mock import Mock

    from keeper_manifest.core.apply_state import DurableContextIdentity
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.providers._commander_handlers._pam_core_apply import _PamCoreApplyMixin

    state = {"_folder_uid": "PINNED_INITIAL_FOLDER"}
    handler = _PamCoreApplyMixin()
    handler._get_provider_attr = lambda name: state.get(name)
    handler._set_folder_uid = lambda uid: state.__setitem__("_folder_uid", uid)
    handler._set_last_resolved_folder_uid = Mock()
    handler._set_resolved_resources_folder_uid = Mock()
    handler._set_last_resolved_users_folder_uid = Mock()
    handler._get_last_resolved_folder_uid = lambda: "SCAFFOLD_RES_UID"
    handler._get_last_resolved_users_folder_uid = lambda: "SCAFFOLD_USR_UID"
    handler._get_manifest_source = lambda: {
        "pam_configurations": [{"mode": "reference_existing", "keeper_uid": "cfg"}]
    }
    handler._to_pam_import_json = lambda _src: {}
    handler._all_gateways_reference_existing = lambda: False
    handler._rotation_apply_is_enabled = lambda: False
    handler._resolve_pam_config_by_keeper_uid = lambda _uid: {
        "config_uid": "cfg",
        "config_name": "cfg",
        "existing_resources_folder_uid": "SCAFFOLD_RES_UID",
        "existing_users_folder_uid": "SCAFFOLD_USR_UID",
    }
    handler._pam_apply_manifest_shared_folder_permissions = Mock()
    handler._utc_timestamp = lambda: "2026-12-19T00:00:00Z"
    params = SimpleNamespace(
        account_uid_bytes=b"owner",
        user="owner@example.test",
        folder_cache={
            "SCAFFOLD_RES_UID": SimpleNamespace(
                uid="SCAFFOLD_RES_UID", type="shared_folder", parent_uid="", subfolders=[]
            ),
            "SCAFFOLD_USR_UID": SimpleNamespace(
                uid="SCAFFOLD_USR_UID", type="shared_folder", parent_uid="", subfolders=[]
            ),
        },
        shared_folder_cache={
            "SCAFFOLD_RES_UID": {
                "shared_folder_uid": "SCAFFOLD_RES_UID",
                "owner_account_uid": "b3duZXI",
                "users": [],
                "teams": [],
            },
            "SCAFFOLD_USR_UID": {
                "shared_folder_uid": "SCAFFOLD_USR_UID",
                "owner_account_uid": "b3duZXI",
                "users": [],
                "teams": [],
            },
        },
    )
    handler._get_keeper_params = lambda: params
    handler._get_cached_keeper_params = lambda: params
    handler._apply_rotation_settings = lambda *_a: []
    handler._apply_rotation_scripts = lambda *_a: []
    handler._apply_resource_attachments = lambda *_a: []
    handler._apply_pam_user_saas_plugins = lambda *_a: []
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_apply._pam_shared_folder_owner_uids",
        lambda _p, _a=None: {"SCAFFOLD_RES_UID": "b3duZXI", "SCAFFOLD_USR_UID": "b3duZXI"},
    )
    run1 = tmp_path / "run1"
    run1.mkdir()
    run2 = tmp_path / "run2"
    run2.mkdir()
    run3 = tmp_path / "run3"
    run3.mkdir()
    dirs = iter([str(run1), str(run2), str(run3)])
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tempfile.mkdtemp",
        lambda **kw: next(dirs),
    )
    seen_during_cmd: list[str] = []
    handler._run_cmd = lambda _cmd: seen_during_cmd.append(state["_folder_uid"]) or "ok"

    def _resolve_identity():
        return DurableContextIdentity(
            provider="commander",
            principal="b3duZXI",
            tenant_id="1",
            folder_uid=state["_folder_uid"],
            account_binding_verified=True,
        )

    import hashlib

    source = tmp_path / "m.yaml"
    source.write_text("schema: pam-environment.v1\n", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    journal = RunJournal.open(source, digest)
    session = ApplyRunSession(
        journal,
        None,
        source,
        digest,
        _resolve_identity(),
        "keeper-pam:resources",
        _identity_resolver=_resolve_identity,
    )

    def _discover_after():
        session._assert_identity()
        # Simulate _maybe_resolve_project_resources_folder() mutating _folder_uid during discover().
        state["_folder_uid"] = "SCAFFOLD_RES_UID"
        return []

    handler._discover = _discover_after
    change = Change(ChangeKind.CREATE, "machine", "pam_machine", "Machine")
    handler._apply_pam_import_or_extend(
        Plan("Project", [change], ["machine"]),
        [change],
        dry_run=False,
        checkpoint=None,
        outcomes=[],
    )
    assert seen_during_cmd == ["SCAFFOLD_RES_UID"]
    assert state["_folder_uid"] == "PINNED_INITIAL_FOLDER"
    session._assert_identity()

    # Strictness preserved: unexpected folder_uid drift still raises.
    state["_folder_uid"] = "HIJACKED_FOLDER"
    with pytest.raises(CapabilityError, match="account/context identity changed"):
        session._assert_identity()


def test_advance_verified_runtime_context_advances_only_when_identity_matches(tmp_path) -> None:
    import hashlib
    from types import SimpleNamespace

    from keeper_manifest.core.apply_state import DurableContextIdentity
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.providers._commander_handlers._pam_core_apply import (
        _advance_verified_runtime_context,
    )

    state = {"_folder_uid": "PINNED", "principal": "acct-1", "generation": 1}

    def _durable():
        return DurableContextIdentity(
            provider="commander",
            principal=state["principal"],
            tenant_id="1",
            folder_uid=state["_folder_uid"],
            account_binding_verified=True,
        )

    def _runtime():
        return ("commander", state["principal"], state["_folder_uid"], state["generation"])

    source = tmp_path / "m.yaml"
    source.write_text("schema: pam-environment.v1\n", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    journal = RunJournal.open(source, digest)
    old_runtime = _runtime()
    session = ApplyRunSession(
        journal,
        None,
        source,
        digest,
        _durable(),
        "keeper-pam:resources",
        runtime_context=old_runtime,
        _identity_resolver=_durable,
        _runtime_resolver=_runtime,
    )
    journal._runtime_contexts["op-1"] = old_runtime
    owner = SimpleNamespace(
        _apply_run_session=session,
        _get_provider_attr=lambda name: state.get(name),
        _set_folder_uid=lambda uid: state.__setitem__("_folder_uid", uid),
        _get_keeper_params=lambda: None,
    )

    # Intentional refresh increments generation with identical principal/folder_uid -> advances.
    state["generation"] = 2
    state["_folder_uid"] = "TEMP_SCAFFOLD"
    _advance_verified_runtime_context(owner, prev_folder_uid="PINNED", had_prev_folder_uid=True)
    assert session.runtime_context == ("commander", "acct-1", "PINNED", 2)
    assert journal._runtime_contexts["op-1"] == ("commander", "acct-1", "PINNED", 2)
    assert state["_folder_uid"] == "TEMP_SCAFFOLD"

    # Principal switch during refresh must fail closed without advancing runtime_context.
    state["generation"] = 3
    state["principal"] = "evil-acct"
    with pytest.raises(CapabilityError, match="account/context identity changed"):
        _advance_verified_runtime_context(owner, prev_folder_uid="PINNED", had_prev_folder_uid=True)
    assert session.runtime_context == ("commander", "acct-1", "PINNED", 2)


def test_pilot_project_batch_propagates_advanced_runtime_context_to_child_session(
    tmp_path, monkeypatch
) -> None:
    from types import SimpleNamespace

    from keeper_manifest.core.interfaces import ApplyOutcome, ContextIdentity
    from keeper_manifest.providers._commander.provider_helpers import (
        _pilot_observation,
        _pilot_project_batch,
    )
    from keeper_manifest.providers._commander_handlers import pam_core as pam_module
    from tests.test_checkpoint import _p3a_r3_bind

    seen_child_rt: list[object] = []
    owner = SimpleNamespace(_get_manifest_source=lambda: {}, _get_keeper_params=lambda: object())
    session = _p3a_r3_bind(owner, tmp_path, "keeper-pam:resources")
    old_rt = ContextIdentity(
        provider="commander:1",
        principal="synthetic-account",
        tenant_id="synthetic-tenant",
        folder_uid="FOLDER",
        session_generation=0,
    )
    new_rt = ContextIdentity(
        provider="commander:1",
        principal="synthetic-account",
        tenant_id="synthetic-tenant",
        folder_uid="FOLDER",
        session_generation=1,
    )
    session.runtime_context = old_rt
    session._runtime_resolver = lambda: new_rt

    def observe(change, result, *, session):
        seen_child_rt.append(session.runtime_context)
        return _pilot_observation(session, change, result, [result], owned=True, desired=True)

    owner._observe_project_row = observe
    monkeypatch.setattr(
        pam_module, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    change = Change(ChangeKind.CREATE, "lab-mac", "pamMachine", "Lab Machine")
    outcomes: list[ApplyOutcome] = []
    with _pilot_project_batch(
        owner, Plan("smoke", [change], ["lab-mac"]), [change], outcomes, dry_run=False
    ):
        # Simulate Commit 15 advancing the outer session's verified runtime_context.
        session.runtime_context = new_rt
        for op_id in list(session.journal._runtime_contexts):
            session.journal._runtime_contexts[op_id] = new_rt
        outcomes.append(ApplyOutcome("lab-mac", "MAC_UID_00000000000001", "create"))

    assert seen_child_rt == [new_rt]


def test_pam_extend_shares_explicit_folder_uid_with_ksm_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit shared_folders.resources.keeper_uid differing from scaffold must be shared to KSM app before extend."""
    import keeper_manifest.providers.commander_version as cv_mod

    shared_calls: list[tuple[str, str]] = []
    ran_cmds: list[list[str]] = []

    monkeypatch.setattr(cv_mod, "supports_pam_project_extend_folders", lambda: True)
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "shared_folders": {
            "resources": {
                "uid_ref": "sf.explicit",
                "keeper_uid": "EXPLICIT_SF_0000000001",
            },
            "users": {
                "uid_ref": "sf.default-users",
            },
        },
        "gateways": [
            {
                "uid_ref": "gw.one",
                "name": "GW-ONE",
                "mode": "reference_existing",
                "keeper_uid": "GW_UID_000000000000001",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.one",
                "title": "Cfg One",
                "environment": "local",
                "gateway_uid_ref": "gw.one",
            }
        ],
    }
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [
            {
                "gateway_uid": "GW_UID_000000000000001",
                "gateway_name": "GW-ONE",
                "app_uid": "APP_UID_00000000000001",
                "app_title": "GW App",
            }
        ],
    )
    monkeypatch.setattr(
        provider,
        "_pam_config_rows",
        lambda: [
            {
                "config_uid": "CFG_UID_00000000000001",
                "config_name": "Cfg One",
                "gateway_uid": "GW_UID_000000000000001",
            }
        ],
    )
    monkeypatch.setattr(
        provider,
        "_create_pam_configuration_for_existing_gateway",
        lambda **_kw: "CFG_UID_00000000000001",
    )
    monkeypatch.setattr(
        provider,
        "_ensure_reference_project_scaffold",
        lambda **_kw: {
            "resources_uid": "SCAFFOLD_RES_000000001",
            "users_uid": "SCAFFOLD_USR_000000001",
            "resources_name": "demo - Resources",
            "users_name": "demo - Users",
        },
    )
    monkeypatch.setattr(
        provider,
        "_share_folder_to_ksm_app",
        lambda *, folder_uid, app_uid: shared_calls.append((folder_uid, app_uid)),
    )
    monkeypatch.setattr(
        provider, "_pam_apply_manifest_shared_folder_permissions", lambda **_kw: None
    )
    monkeypatch.setattr(provider, "_invalidate_keeper_params", lambda: None)
    monkeypatch.setattr(provider, "_run_cmd", lambda argv: ran_cmds.append(list(argv)) or "")
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_handlers._pam_core_gateway import (
        _PamCoreGatewayMixin,
    )

    provider._keeper_params = SimpleNamespace()
    monkeypatch.setattr(provider, "_write_marker", lambda *_a, **_kw: None)
    monkeypatch.setattr(provider, "discover", lambda: [])
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: SimpleNamespace())
    monkeypatch.setattr(_PamCoreGatewayMixin, "_project_relationships", lambda *_a, **_kw: None)

    changes = [
        Change(
            ChangeKind.CREATE,
            "res.ssh",
            "pamMachine",
            "ssh-1",
            after={
                "uid_ref": "res.ssh",
                "type": "pamMachine",
                "title": "ssh-1",
                "pam_configuration_uid_ref": "cfg.one",
                "shared_folder": "resources",
            },
        ),
    ]
    plan = Plan("demo", changes, ["res.ssh"])

    # Dry-run must NEVER call _share_folder_to_ksm_app
    provider.apply_plan(plan, dry_run=True)
    assert shared_calls == []

    # Live apply must share EXPLICIT_SF_0000000001 (NOT re-share SCAFFOLD_USR_000000001)
    ran_cmds.clear()
    provider.apply_plan(plan, dry_run=False)
    assert shared_calls == [("EXPLICIT_SF_0000000001", "APP_UID_00000000000001")]
    extend_cmd = next(c for c in ran_cmds if c[:3] == ["pam", "project", "extend"])
    assert "EXPLICIT_SF_0000000001" in extend_cmd


def _make_discover_handler_for_synthetic_merge(
    monkeypatch: pytest.MonkeyPatch,
    *,
    live_item: dict[str, object],
    owner_verified: bool | None,
    synthetic_record: LiveRecord,
    folder_uid: str = "SF_RES_00000000000001",
) -> object:
    import json
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_handlers import _pam_core_discover as disc_mod
    from keeper_manifest.providers._commander_handlers.pam_core import PamCoreHandler

    uid = str(live_item["record_uid"])
    params = SimpleNamespace(
        record_cache={uid: {"data_unencrypted": json.dumps(live_item)}},
        record_owner_cache=(
            {uid: SimpleNamespace(owner=owner_verified)} if owner_verified is not None else {}
        ),
    )
    monkeypatch.setattr(
        disc_mod, "keeper_api_module", lambda: SimpleNamespace(get_record_shares=None)
    )

    def _run_cmd(argv: list[str]) -> str:
        if argv[0] == "ls":
            return json.dumps(
                [
                    {
                        "type": "record",
                        "uid": uid,
                        "name": live_item["title"],
                        "details": f"Type:{live_item['type']}",
                    }
                ]
            )
        if argv[0] == "get":
            return json.dumps(live_item)
        return "[]"

    handler = PamCoreHandler.__new__(PamCoreHandler)
    handler._get_manifest_source = lambda: {"schema": "pam-environment.v1"}
    handler._get_manifest_name = lambda: "demo"
    handler._discover_folder_uids = lambda: [folder_uid]
    handler._discover_sharing_rows = lambda: []
    handler.validate_pam_discovery_folders = lambda fuids: (params, frozenset(fuids))
    handler._get_cached_keeper_params = lambda: params
    handler._get_provider_attr = lambda name: (
        _run_cmd if name == "_run_cmd" else True if name == "_service_mode" else None
    )
    handler._set_provider_attr = lambda _name, _val: None
    handler._run_cmd = _run_cmd
    handler._synthetic_reference_configuration_record = lambda: synthetic_record
    handler._keeper_uid_reference_pam_config_records = lambda: []
    handler._manifest_has_resource_entries = lambda: False
    handler._enrich_pam_remote_browser_dag_options = lambda _recs: None
    handler._enrich_pam_user_rotation_settings = lambda _recs: None
    return handler


def test_discover_merges_owned_synthetic_reference_config_without_duplicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core._diff_classify import _raise_live_record_collisions
    from keeper_manifest.core.metadata import (
        MARKER_FIELD_LABEL,
        encode_marker,
        serialize_marker,
    )

    cfg_uid = "CFG_UID_00000000000001"
    real_marker = encode_marker(
        uid_ref="cfg.ws", manifest="demo", resource_type="pam_configuration"
    )
    live_item = {
        "record_uid": cfg_uid,
        "type": "pamNetworkConfiguration",
        "title": "Demo - Core PAM Configuration",
        "fields": [],
        "custom": [{"label": MARKER_FIELD_LABEL, "value": [serialize_marker(real_marker)]}],
    }
    synthetic = LiveRecord(
        keeper_uid=cfg_uid,
        title="Demo - Core PAM Configuration",
        resource_type="pam_configuration",
        folder_uid=None,
        payload={"title": "Demo - Core PAM Configuration", "environment": "local"},
        marker=encode_marker(uid_ref="cfg.ws", manifest="demo", resource_type="pam_configuration"),
    )
    handler = _make_discover_handler_for_synthetic_merge(
        monkeypatch, live_item=live_item, owner_verified=True, synthetic_record=synthetic
    )
    rows = handler.discover()  # type: ignore[attr-defined]
    assert len(rows) == 1
    row = rows[0]
    assert row.keeper_uid == cfg_uid
    assert row.resource_type == "pam_configuration"
    assert row.folder_uid == "SF_RES_00000000000001"
    assert row.owned is True
    assert row.payload["_vault_owner_verified"] is True
    assert row.marker == real_marker
    _raise_live_record_collisions(rows)


def test_discover_synthetic_merge_preserves_unowned_and_foreign_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.metadata import (
        MARKER_FIELD_LABEL,
        encode_marker,
        serialize_marker,
    )

    cfg_uid = "CFG_UID_00000000000002"
    foreign_marker = encode_marker(
        uid_ref="cfg.other", manifest="other-manifest", resource_type="pam_configuration"
    )
    live_item = {
        "record_uid": cfg_uid,
        "type": "pamNetworkConfiguration",
        "title": "Foreign Config",
        "fields": [],
        "custom": [{"label": MARKER_FIELD_LABEL, "value": [serialize_marker(foreign_marker)]}],
    }
    synthetic = LiveRecord(
        keeper_uid=cfg_uid,
        title="Foreign Config",
        resource_type="pam_configuration",
        folder_uid=None,
        payload={"title": "Foreign Config", "environment": "local"},
        marker=encode_marker(uid_ref="cfg.ws", manifest="demo", resource_type="pam_configuration"),
    )
    handler = _make_discover_handler_for_synthetic_merge(
        monkeypatch, live_item=live_item, owner_verified=False, synthetic_record=synthetic
    )
    rows = handler.discover()  # type: ignore[attr-defined]
    assert len(rows) == 1
    row = rows[0]
    assert row.owned is False
    assert row.payload["_vault_owner_verified"] is False
    assert row.marker == foreign_marker


def test_discover_synthetic_merge_uses_synthetic_marker_when_real_unmarked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.metadata import encode_marker

    cfg_uid = "CFG_UID_00000000000003"
    syn_marker = encode_marker(uid_ref="cfg.ws", manifest="demo", resource_type="pam_configuration")
    live_item = {
        "record_uid": cfg_uid,
        "type": "pamNetworkConfiguration",
        "title": "Unmarked Config",
        "fields": [],
        "custom": [],
    }
    synthetic = LiveRecord(
        keeper_uid=cfg_uid,
        title="Unmarked Config",
        resource_type="pam_configuration",
        folder_uid=None,
        payload={"title": "Unmarked Config", "environment": "local"},
        marker=syn_marker,
    )
    handler = _make_discover_handler_for_synthetic_merge(
        monkeypatch, live_item=live_item, owner_verified=True, synthetic_record=synthetic
    )
    rows = handler.discover()  # type: ignore[attr-defined]
    assert len(rows) == 1
    row = rows[0]
    assert row.owned is True
    assert row.payload["_vault_owner_verified"] is True
    assert row.marker == syn_marker
    assert row.folder_uid == "SF_RES_00000000000001"


def test_apply_pam_import_refuses_tuning_and_marking_preexisting_or_unowned(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from types import SimpleNamespace
    from unittest.mock import Mock

    from keeper_manifest.core.errors import OwnershipError
    from keeper_manifest.providers._commander_handlers._pam_core_apply import _PamCoreApplyMixin

    handler = _PamCoreApplyMixin()
    handler._get_provider_attr = lambda _name: None
    handler._set_folder_uid = Mock()
    handler._set_last_resolved_folder_uid = Mock()
    handler._set_resolved_resources_folder_uid = Mock()
    handler._set_last_resolved_users_folder_uid = Mock()
    handler._get_last_resolved_folder_uid = lambda: "SCAFFOLD_RES_UID"
    handler._get_last_resolved_users_folder_uid = lambda: "SCAFFOLD_USR_UID"
    handler._get_manifest_source = lambda: {
        "name": "proj-a",
        "pam_configurations": [{"uid_ref": "cfg.1", "title": "Cfg"}],
        "resources": [
            {
                "uid_ref": "res.victim",
                "type": "pamMachine",
                "title": "victim-title",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {"options": {"connections": True}},
            }
        ],
    }
    handler._to_pam_import_json = lambda _src: {"resources": []}
    handler._all_gateways_reference_existing = lambda: False
    handler._rotation_apply_is_enabled = lambda: False
    handler._pam_apply_manifest_shared_folder_permissions = Mock()
    handler._pam_scaffold_folders = Mock()
    handler._resolve_project_resources_folder = Mock()
    handler._utc_timestamp = lambda: "2026-12-25T00:00:00Z"
    handler._get_keeper_params = lambda: SimpleNamespace(folder_cache={}, shared_folder_cache={})
    handler._get_cached_keeper_params = lambda: None
    handler._apply_rotation_settings = lambda *_a: []
    handler._apply_rotation_scripts = lambda *_a: []
    handler._apply_resource_attachments = lambda *_a: []
    handler._apply_pam_user_saas_plugins = lambda *_a: []
    run1 = tmp_path / "run1"
    run1.mkdir()
    run2 = tmp_path / "run2"
    run2.mkdir()
    run3 = tmp_path / "run3"
    run3.mkdir()
    dirs = iter([str(run1), str(run2), str(run3)])
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tempfile.mkdtemp",
        lambda **kw: next(dirs),
    )
    calls: list[list[str]] = []
    markers: list[str] = []
    handler._run_cmd = lambda cmd: calls.append(list(cmd)) or "ok"
    handler._write_marker = lambda uid, _marker: markers.append(uid)
    handler._discover = lambda: [
        LiveRecord("CFG_UID", "Cfg", "pam_configuration", "F", {}, owned=True),
        LiveRecord("PRE_UID", "victim-title", "pamMachine", "F", {}, owned=True),
    ]
    change = Change(ChangeKind.CREATE, "res.victim", "pamMachine", "victim-title")
    with pytest.raises(OwnershipError, match="pre-existing record"):
        handler._apply_pam_import_or_extend(
            Plan("proj-a", [change], ["res.victim"]),
            [change],
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    assert not any(c[:3] == ["pam", "connection", "edit"] for c in calls)
    assert markers == []

    # Explicit owned=False newly appearing record is also refused before tuning/marking.
    discover_calls = {"n": 0}

    def _discover_unowned() -> list[LiveRecord]:
        discover_calls["n"] += 1
        if discover_calls["n"] == 1:
            return [LiveRecord("CFG_UID", "Cfg", "pam_configuration", "F", {})]
        return [
            LiveRecord("CFG_UID", "Cfg", "pam_configuration", "F", {}),
            LiveRecord("FOREIGN_UID", "victim-title", "pamMachine", "F", {}, owned=False),
        ]

    calls.clear()
    handler._discover = _discover_unowned
    with pytest.raises(OwnershipError, match="ownership"):
        handler._apply_pam_import_or_extend(
            Plan("proj-a", [change], ["res.victim"]),
            [change],
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    assert not any(c[:3] == ["pam", "connection", "edit"] for c in calls)
    assert markers == []

    # Unknown ownership (owned=None) newly appearing record is also refused before tuning/marking.
    discover_calls["n"] = 0

    def _discover_unknown_owner() -> list[LiveRecord]:
        discover_calls["n"] += 1
        if discover_calls["n"] == 1:
            return [LiveRecord("CFG_UID", "Cfg", "pam_configuration", "F", {}, owned=True)]
        return [
            LiveRecord("CFG_UID", "Cfg", "pam_configuration", "F", {}, owned=True),
            LiveRecord("D" * 22, "victim-title", "pamMachine", "F", {}, owned=None),
        ]

    calls.clear()
    handler._discover = _discover_unknown_owner
    with pytest.raises(OwnershipError, match="ownership"):
        handler._apply_pam_import_or_extend(
            Plan("proj-a", [change], ["res.victim"]),
            [change],
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    assert not any(c[:3] == ["pam", "connection", "edit"] for c in calls)
    assert markers == []
    assert markers == []


@pytest.mark.parametrize("owner_flag", [True, False])
def test_c364_pam_discover_fast_path_binds_active_params_for_synthetic_ref_config(
    monkeypatch: pytest.MonkeyPatch,
    owner_flag: bool,
) -> None:
    """C364: in_memory_records fast path must bind active_params for synthetic ref config owner check."""
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_handlers import _pam_core_discover

    cfg_uid = "CFG_SYNTH_UID_12345678"
    folder_uid = "FOLDER_UID_1234567890A"
    verified_params = SimpleNamespace(
        record_cache={},
        record_owner_cache={cfg_uid: SimpleNamespace(owner=owner_flag)},
    )
    stale_params = SimpleNamespace(
        record_cache={},
        record_owner_cache={cfg_uid: SimpleNamespace(owner=not owner_flag)},
    )

    monkeypatch.setattr(
        _pam_core_discover,
        "_is_default_run_cmd_fn",
        lambda _fn: True,
    )
    monkeypatch.setattr(
        _pam_core_discover,
        "_discover_folder_tree_in_memory",
        lambda params, f_uids: (
            [] if params is verified_params and f_uids == (folder_uid,) else None
        ),
    )

    synthetic_cfg = LiveRecord(
        keeper_uid=cfg_uid,
        title="Ref Config",
        resource_type="pam_configuration",
        folder_uid=folder_uid,
        payload={},
        owned=None,
    )

    provider = _provider(monkeypatch)
    setattr(provider, "_manifest_source", {"schema": "pam-environment.v1", "name": "c364-test"})
    setattr(provider, "_service_mode", False)
    setattr(provider, "_get_cached_keeper_params", lambda: stale_params)
    setattr(provider, "_last_in_process_params", stale_params)
    setattr(
        provider, "_validate_pam_discovery_folders", lambda _f: (verified_params, (folder_uid,))
    )
    setattr(provider, "_synthetic_reference_configuration_record", lambda: synthetic_cfg)
    setattr(provider, "_keeper_uid_reference_pam_config_records", lambda: [])
    setattr(provider, "_enrich_pam_remote_browser_dag_options", lambda _recs: None)
    setattr(provider, "_enrich_pam_user_rotation_settings", lambda _recs: None)

    handler = _pam_core_discover._PamCoreDiscoverMixin()
    handler._get_provider_attr = lambda name: getattr(provider, name, None)
    handler._set_provider_attr = lambda name, value: setattr(provider, name, value)
    handler._get_manifest_source = lambda: getattr(provider, "_manifest_source")
    handler._get_cached_keeper_params = lambda: stale_params
    handler._get_folder_uid = lambda: folder_uid
    handler._get_last_resolved_folder_uid = lambda: None
    handler._get_last_resolved_users_folder_uid = lambda: None
    handler._get_run_cmd = lambda: None
    handler._discover_folder_uids = lambda: (folder_uid,)
    handler.validate_pam_discovery_folders = lambda f_uids: (verified_params, (folder_uid,))
    handler._synthetic_reference_configuration_record = lambda: synthetic_cfg
    handler._keeper_uid_reference_pam_config_records = lambda: []
    handler._enrich_pam_remote_browser_dag_options = lambda _recs: None
    handler._enrich_pam_user_rotation_settings = lambda _recs: None
    handler._manifest_has_resource_entries = lambda: False

    # Call the real discover() path via the handler mixin.
    records = handler.discover()
    assert len(records) == 1
    assert records[0].keeper_uid == cfg_uid
    # Ownership MUST come from verified_params (pam_params), never stale_params.
    assert records[0].owned is owner_flag
    assert records[0].payload["_vault_owner_verified"] is owner_flag
