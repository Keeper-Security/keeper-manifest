"""Public API alias contract."""

from __future__ import annotations


def test_api_reexports_shim_tier1_objects() -> None:
    from keeper_manifest import shim
    from keeper_manifest.api import (
        adopt,
        apply,
        audit_explain,
        bundle,
        diff,
        drift_watch,
        plan,
        rehearse_report,
    )

    assert adopt is shim.adopt
    assert apply is shim.apply
    assert audit_explain is shim.audit_explain
    assert bundle is shim.bundle
    assert diff is shim.diff
    assert drift_watch is shim.drift_watch
    assert plan is shim.plan
    assert rehearse_report is shim.rehearse_report


def test_km29_api_exact_exports_aliases_and_preserved_keyword_signatures() -> None:
    import inspect

    from keeper_manifest import api, shim

    required = {
        "adopt",
        "apply",
        "audit_explain",
        "bundle",
        "diff",
        "drift_watch",
        "plan",
        "rehearse_report",
    }
    assert set(api.__all__) == required
    assert len(api.__all__) == 8
    for name in required:
        assert getattr(api, name) is getattr(shim, name)
    existing = {
        "plan": {"target_state", "allow_delete", "provider", "folder_uid"},
        "apply": {
            "plan",
            "manifest_path",
            "dry_run",
            "allow_delete",
            "auto_approve",
            "allow_plaintext_credentials",
            "ack_sealed",
            "provider",
            "folder_uid",
        },
        "diff": {"manifest_path", "allow_delete", "provider", "folder_uid"},
    }
    for name, old_parameters in existing.items():
        signature = inspect.signature(getattr(api, name))
        assert old_parameters <= set(signature.parameters)
        assert signature == inspect.signature(getattr(shim, name))
        leading = (
            "target_state" if name == "plan" else "plan" if name == "apply" else "manifest_path"
        )
        assert list(signature.parameters)[0] == leading
        assert signature.parameters[leading].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
        for parameter in old_parameters - {leading}:
            assert signature.parameters[parameter].kind is inspect.Parameter.KEYWORD_ONLY
        for parameter in ("state_from", "context_overrides"):
            assert signature.parameters[parameter].kind is inspect.Parameter.KEYWORD_ONLY
    for parameter in ("include_paths", "ksm_creds_record_uid"):
        assert (
            inspect.signature(api.plan).parameters[parameter].kind is inspect.Parameter.KEYWORD_ONLY
        )


def test_p3a_api8_alias_identity_unchanged():
    from keeper_manifest import api, shim

    expected = {
        "adopt",
        "apply",
        "audit_explain",
        "bundle",
        "diff",
        "drift_watch",
        "plan",
        "rehearse_report",
    }
    assert set(api.__all__) == expected and len(api.__all__) == 8
    assert all(getattr(api, name) is getattr(shim, name) for name in expected)


def test_p3a_api_apply_consumes_shared_lock_and_journal(tmp_path, monkeypatch):
    import pytest

    from keeper_manifest import api
    from keeper_manifest.core.lock import ApplyLockError, FileLock
    from tests.test_checkpoint import _p3a_assert_intent
    from tests.test_shim_library import _p3a_public_service_target

    source, supplied, provider, client = _p3a_public_service_target(tmp_path, monkeypatch)
    reached = []
    original = client._post_async

    def post(command, filedata=None):
        if command.startswith("record-add"):
            _p3a_assert_intent(source, "res.new")
            with pytest.raises(ApplyLockError):
                FileLock(str(source)).acquire()
            reached.append(True)
        return original(command, filedata)

    monkeypatch.setattr(client, "_post_async", post)
    from keeper_manifest.core.planner import ContextIdentity, PreparedPlan

    result = api.apply(
        PreparedPlan.from_plan(
            supplied, context=ContextIdentity(provider="service", folder_uid="FOLDER")
        ),
        manifest_path=source,
        provider="service",
        folder_uid="FOLDER",
        auto_approve=True,
    )
    assert result.exit_code == 0, result.stderr
    assert reached == [True] and len(client.records) == 1
    with FileLock(str(source)):
        pass


def _p3a_r3_spec_delete_case(tmp_path, journalled):
    from keeper_manifest.core import Change, ChangeKind, Plan
    from keeper_manifest.providers.keeper_manifest_spec_provider import KeeperManifestSpecProvider
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind

    provider = KeeperManifestSpecProvider(manifest_name="probe")
    uid = provider.backend.create_record(
        {
            "uid_ref": "row",
            "title": "Record",
            "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n",
            "__manifest_name__": "probe",
        }
    )
    before = provider.backend.list_records()[0].as_live_row()
    change = Change(
        ChangeKind.DELETE, "row", "keeper_manifest_spec", "Record", keeper_uid=uid, before=before
    )
    session = (
        _p3a_r3_bind(provider, tmp_path, "keeper-manifest-spec:records") if journalled else None
    )
    result = _p3a_r3_attempt(lambda: provider.apply_plan(Plan("probe", [change], ["row"])))
    return result, provider, session


def test_p3a_r3_spec_journalled_delete_enters_effect_once(tmp_path):
    from tests.test_checkpoint import _p3a_r3_phases

    result, provider, session = _p3a_r3_spec_delete_case(tmp_path, True)
    assert len(provider.backend.delete_calls) == 1, result
    assert result["returned"] and provider.backend.list_records() == [], result
    assert result["value"][0].verification_state == "verified"
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    assert len({e["operation_id"] for e in session.journal._data["events"]}) == 1


def test_p3a_r3_legacy_spec_delete_once_control(tmp_path):
    result, provider, _ = _p3a_r3_spec_delete_case(tmp_path, False)
    assert result["returned"] and len(provider.backend.delete_calls) == 1, result
    assert provider.backend.list_records() == [] and result["value"][0].action == "delete"


def _p3a_r3_native_vault_target(tmp_path, monkeypatch):
    """Actual public/native consumer; only native storage and transport are controlled."""
    import copy
    import importlib
    from dataclasses import replace
    from types import SimpleNamespace

    from keeper_manifest import api
    from keeper_manifest.core import Plan
    from keeper_manifest.core.interfaces import ContextIdentity, LiveRecord
    from keeper_manifest.core.metadata import decode_marker, encode_marker
    from keeper_manifest.providers._commander_handlers import _vault_apply, _vault_records
    from keeper_manifest.providers._commander_mixins import vault as vault_mixin
    from tests.test_gateway_ha_apply import _commander_provider

    provider, _ = _commander_provider(monkeypatch)
    params = SimpleNamespace(
        user="offline",
        session_token="synthetic-vault-token",
        enterprise_id="T1",
        account_uid="synthetic-account",
        rest_context=SimpleNamespace(server_base="https://synthetic-keeper.example"),
        record_cache={},
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in ("EXISTING1", "CREATED2")},
    )
    native_api = SimpleNamespace(sync_down=lambda p: None)
    monkeypatch.setattr(_vault_apply, "keeper_api_module", lambda: native_api)
    monkeypatch.setattr(_vault_records, "keeper_api_module", lambda: native_api)
    context = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )
    provider._folder_uid = "F1"
    provider._manifest_name = "vault"
    provider._manifest_source = {}
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_context_identity_for_params", lambda *_: context)
    monkeypatch.setattr(vault_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    cli = importlib.import_module("keeper_manifest.cli.main")
    monkeypatch.setattr(cli, "_make_provider", lambda *a, **kw: provider)
    before = {"title": "Old One", "type": "login", "fields": {"login": "before"}}
    rows = [
        LiveRecord(
            "EXISTING1",
            "Old One",
            "login",
            "F1",
            copy.deepcopy(before),
            encode_marker(uid_ref="login.one", manifest="vault", resource_type="login"),
        )
    ]
    writes = []
    monkeypatch.setattr(provider, "discover", lambda: list(rows))
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: list(rows))
    monkeypatch.setattr(provider, "discover_trashed_records", lambda: [])

    def add(after):
        uid = "CREATED2"
        writes.append(("create", uid, copy.deepcopy(after)))
        rows.append(LiveRecord(uid, after["title"], "login", "F1", copy.deepcopy(after)))
        return uid

    def update(uid, after):
        writes.append(("update", uid, copy.deepcopy(after)))
        index = next(i for i, row in enumerate(rows) if row.keeper_uid == uid)
        rows[index] = replace(rows[index], title=after["title"], payload=copy.deepcopy(after))

    def marker(uid, value):
        index = next(i for i, row in enumerate(rows) if row.keeper_uid == uid)
        rows[index] = replace(
            rows[index], marker=decode_marker(value) if isinstance(value, str) else value
        )

    monkeypatch.setattr(provider, "_vault_add_login_record", add)
    monkeypatch.setattr(provider, "_vault_apply_login_body_update", update)
    monkeypatch.setattr(provider, "_write_marker", marker)
    source = tmp_path / "vault.yaml"
    source.write_text(
        "schema: keeper-vault.v1\nrecords:\n"
        "  - uid_ref: login.one\n    type: login\n    title: Caller One\n"
        "    fields:\n      - type: login\n        value: [caller-one]\n"
        "  - uid_ref: login.two\n    type: login\n    title: Caller Two\n"
        "    fields:\n      - type: login\n        value: [caller-two]\n"
    )
    import yaml

    provider._manifest_source = yaml.safe_load(source.read_text())
    full = api.plan(source, provider="commander", folder_uid="F1")
    assert {c.uid_ref for c in full.changes} == {"login.one", "login.two"}
    # Caller-selected execution order differs from the fresh source plan, while
    # change payloads match the manifest intent (C327 strict intent match).
    by_ref = {c.uid_ref: c for c in full.changes}
    create = copy.deepcopy(by_ref["login.two"])
    update = copy.deepcopy(by_ref["login.one"])
    update.keeper_uid = "EXISTING1"
    update.before = copy.deepcopy(before)
    supplied = Plan(full.manifest_name, [update, create], ["login.two", "login.one"])
    consumed = []
    original_apply = provider._apply_vault_plan
    capture_depth = 0

    def capture(plan, **kwargs):
        nonlocal capture_depth
        if capture_depth == 0 and not kwargs.get("dry_run", False):
            consumed.append(copy.deepcopy(plan) if isinstance(plan, Plan) else plan)
        capture_depth += 1
        try:
            return original_apply(plan, **kwargs)
        finally:
            capture_depth -= 1

    monkeypatch.setattr(provider, "_apply_vault_plan", capture)
    provider._p3a_r3_consumed = consumed
    return source, supplied, provider, context, writes, rows


def _p3a_r3_assert_native_intent(module, source, supplied, writes, rows, provider):
    from keeper_manifest.core.planner import Plan, PreparedPlan, _thaw
    from tests.test_checkpoint import _p3a_r3_attempt

    prepared = (
        supplied
        if isinstance(supplied, PreparedPlan)
        else PreparedPlan.from_plan(supplied, context=provider._context_identity_for_params())
    )
    result = _p3a_r3_attempt(
        lambda: module.apply(
            prepared, manifest_path=source, provider="commander", folder_uid="F1", auto_approve=True
        )
    )
    assert result["returned"], result
    assert result["value"].exit_code == 0, result["value"].stderr
    assert len(provider._p3a_r3_consumed) == 1
    consumed = provider._p3a_r3_consumed[0]
    assert isinstance(consumed, Plan)
    if isinstance(supplied, PreparedPlan):
        assert all(step.bound_target_uid is None for step in supplied.steps)
        expected_changes, expected_order = supplied.changes, supplied.steps
    else:
        expected_changes, expected_order = supplied.changes, supplied.ordered()
    assert [c.uid_ref for c in consumed.ordered()] == [c.uid_ref for c in expected_order]
    assert len(consumed.changes) == len(expected_changes)
    for actual, expected in zip(consumed.changes, expected_changes, strict=True):
        for name in (
            "kind",
            "uid_ref",
            "keeper_uid",
            "resource_type",
            "title",
            "before",
            "after",
            "reason",
        ):
            assert _thaw(getattr(actual, name)) == _thaw(getattr(expected, name)), name
    assert [
        (kind, uid, after["title"], after["fields"][0]["value"][0]) for kind, uid, after in writes
    ] == [
        ("create", "CREATED2", "Caller Two", "caller-two"),
        ("update", "EXISTING1", "Caller One", "caller-one"),
    ]
    assert {row.title for row in rows} == {"Caller One", "Caller Two"}


def test_p3a_r3_native_prepared_plan_keeps_caller_intent(tmp_path, monkeypatch):
    from keeper_manifest import api
    from keeper_manifest.core.planner import PreparedPlan

    source, plan, provider, context, writes, rows = _p3a_r3_native_vault_target(
        tmp_path, monkeypatch
    )
    prepared = PreparedPlan.from_plan(plan, context=context)
    assert all(step.bound_target_uid is None for step in prepared.steps)
    assert prepared.steps[1].before == plan.changes[0].before
    assert prepared.steps[1].keeper_uid == "EXISTING1"
    _p3a_r3_assert_native_intent(api, source, prepared, writes, rows, provider)


def test_p3a_r3_native_ordinary_plan_intent_control(tmp_path, monkeypatch):
    from keeper_manifest import api

    source, plan, provider, _, writes, rows = _p3a_r3_native_vault_target(tmp_path, monkeypatch)
    _p3a_r3_assert_native_intent(api, source, plan, writes, rows, provider)


def test_p3a_r3_spec_mixed_create_update_delete_order_control(tmp_path):
    from keeper_manifest.core import Change, ChangeKind, Plan
    from keeper_manifest.providers.keeper_manifest_spec_provider import KeeperManifestSpecProvider

    provider = KeeperManifestSpecProvider(manifest_name="probe")
    body = "schema: keeper-vault.v1\nrecords: []\n"
    uids = {
        ref: provider.backend.create_record(
            {"uid_ref": ref, "title": ref, "manifest_yaml": body, "__manifest_name__": "probe"}
        )
        for ref in ("update", "delete")
    }
    changes = [
        Change(
            ChangeKind.DELETE, "delete", "keeper_manifest_spec", "delete", keeper_uid=uids["delete"]
        ),
        Change(
            ChangeKind.UPDATE,
            "update",
            "keeper_manifest_spec",
            "Updated",
            keeper_uid=uids["update"],
            after={"uid_ref": "update", "title": "Updated", "manifest_yaml": body},
        ),
        Change(
            ChangeKind.CREATE,
            "create",
            "keeper_manifest_spec",
            "Created",
            after={"uid_ref": "create", "title": "Created", "manifest_yaml": body},
        ),
    ]
    plan = Plan("probe", changes, ["create", "update", "delete"])
    assert [c.kind for c in plan.ordered()] == [
        ChangeKind.CREATE,
        ChangeKind.UPDATE,
        ChangeKind.DELETE,
    ]
    outcomes = provider.apply_plan(plan)
    assert [(o.uid_ref, o.action) for o in outcomes] == [
        ("create", "create"),
        ("update", "update"),
        ("delete", "delete"),
    ]
    assert provider.backend.delete_calls == [uids["delete"]]
    assert {row.uid_ref for row in provider.backend.list_records()} == {"create", "update"}


def _p3a_sec_r4_spec(tmp_path, monkeypatch, case):
    import importlib

    import yaml

    from keeper_manifest import api
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.core.planner import PreparedPlan
    from keeper_manifest.providers import keeper_manifest_spec_provider as spec

    cli = importlib.import_module("keeper_manifest.cli.main")
    provider = spec.KeeperManifestSpecProvider(manifest_name="spec-probe")
    old = {
        "uid_ref": "row",
        "title": "Old",
        "manifest_yaml": "schema: ai-token.v1\nname: old\ntokens: []\n",
        "__manifest_name__": "spec-probe",
        "__marker__": encode_marker(
            uid_ref="row", manifest="spec-probe", resource_type="keeper_manifest_spec"
        ),
    }
    origin = provider.backend.create_record(old)
    bound = provider.backend.create_record(
        {
            **old,
            "uid_ref": "other",
            "title": "Other",
            "__marker__": encode_marker(
                uid_ref="other", manifest="spec-probe", resource_type="keeper_manifest_spec"
            ),
        }
    )
    source = tmp_path / "spec.yaml"
    source.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-manifest-spec.v1",
                "name": "spec-probe",
                "specs": [
                    {
                        "uid_ref": "row",
                        "title": "New",
                        "manifest_yaml": "schema: ai-token.v1\nname: new\ntokens: []\n",
                    }
                ],
            },
            sort_keys=False,
        )
    )
    plan = provider.plan(cli.load_declarative_manifest(source))
    index = next(
        i for i, c in enumerate(plan.changes) if c.uid_ref == "row" and c.kind.value == "update"
    )
    assert plan.changes[index].keeper_uid == origin
    prepared = PreparedPlan.from_plan(
        plan,
        context=ContextIdentity(
            provider="mock", folder_uid="OTHER" if case == "wrong-context" else ""
        ),
        target_uids={index: bound} if case == "bound" else None,
        unmet_preconditions=("synthetic unavailable authority",) if case == "not-ready" else (),
    )
    monkeypatch.setattr(spec, "spec_provider_for_cli", lambda **kwargs: provider)
    result = api.apply(prepared, manifest_path=source, provider="mock", auto_approve=True)
    return result, provider.backend.update_calls, origin, bound


def test_p3a_sec_r4_05_spec_prepared_bound_uid_is_preserved_or_refused(tmp_path, monkeypatch):
    result, updates, origin, bound = _p3a_sec_r4_spec(tmp_path, monkeypatch, "bound")
    written = [uid for uid, payload in updates]
    assert origin not in written, (
        "P3A-SEC-05: public spec apply discarded bound UID and wrote origin UID"
    )
    assert (result.exit_code == 0 and bound in written) or (result.exit_code != 0 and not written)


def test_p3a_sec_r4_05_spec_unbound_control(tmp_path, monkeypatch):
    result, updates, origin, bound = _p3a_sec_r4_spec(tmp_path, monkeypatch, "unbound")
    assert result.exit_code == 0, result.stderr
    assert [uid for uid, payload in updates] == [origin]


def test_p3a_sec_r4_05_spec_context_control(tmp_path, monkeypatch):
    result, updates, origin, bound = _p3a_sec_r4_spec(tmp_path, monkeypatch, "wrong-context")
    assert result.exit_code != 0 and updates == []


def test_p3a_sec_r4_05_spec_readiness_control(tmp_path, monkeypatch):
    result, updates, origin, bound = _p3a_sec_r4_spec(tmp_path, monkeypatch, "not-ready")
    assert result.exit_code != 0 and updates == []
