"""Offline integration mutation boundaries, including the pinned Commander SDK."""

from __future__ import annotations

import io
import logging
import sys
import traceback
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.providers._commander_handlers import _integrations_helpers as helpers
from keeper_manifest.providers._commander_handlers.integrations import IntegrationsHandler


def _handler(params: Any, refresh: Any = None) -> IntegrationsHandler:
    return IntegrationsHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=refresh or (lambda fn: fn()),
        ensure_keepercommander_version_for_apply=lambda: None,
        ensure_enterprise_loaded=lambda: None,
        apply_enterprise_api_key_create=lambda *a: None,
        apply_enterprise_api_key_delete=lambda *a: None,
    )


@pytest.fixture(autouse=True)
def _offline_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helpers, "_ensure_keepercommander_version_for_apply", lambda: None)


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("collision", [True, False])
def test_real_sdk_scim_id_is_not_foreign_node_alias(
    monkeypatch: pytest.MonkeyPatch, kind: ChangeKind, collision: bool
) -> None:
    from keepercommander.commands import scim

    target = {"scim_id": 42, "node_id": 100}
    foreign = {"scim_id": 99, "node_id": 42}
    params = types.SimpleNamespace(
        enterprise={"scims": [foreign, target] if collision else [target]}
    )
    native_rows = params.enterprise["scims"]
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        scim.api,
        "qe",
        lambda p, tree_key=None: setattr(p, "enterprise", {"scims": native_rows}),
    )
    monkeypatch.setattr(scim.api, "query_enterprise", lambda p: None)
    monkeypatch.setattr(scim.api, "communicate", lambda p, rq: calls.append(rq))
    monkeypatch.setattr(scim, "get_scim_url", lambda *a: "https://example.test/scim")
    monkeypatch.setattr(scim.ScimEditCommand, "get_node_path", lambda *a: "Node")
    change = Change(
        kind=kind,
        uid_ref="scim.one",
        resource_type="identity_scim",
        title="SCIM",
        keeper_uid="42",
        after={"prefix": "P"},
    )
    if collision:
        assert scim.find_scim(params, "42")["scim_id"] == 99
        with pytest.raises(CapabilityError):
            _handler(params)._apply_identity_scim(
                change, dry_run=False, allow_delete=(kind is ChangeKind.DELETE)
            )
        assert calls == []
    else:
        if kind is ChangeKind.DELETE:
            monkeypatch.setattr(
                scim.api,
                "communicate",
                lambda p, rq: (
                    calls.append(rq),
                    native_rows.__setitem__(
                        slice(None),
                        [row for row in native_rows if row.get("scim_id") != rq.get("scim_id")],
                    ),
                ),
            )
        _handler(params)._apply_identity_scim(
            change, dry_run=False, allow_delete=(kind is ChangeKind.DELETE)
        )
        assert len(calls) == 1 and calls[0]["scim_id"] == 42


def test_real_sdk_scim_create_does_not_leak_token_to_existing_logging_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands import scim

    params = types.SimpleNamespace(enterprise={})
    monkeypatch.setattr(
        scim.ScimCreateCommand, "resolve_nodes", lambda *a: iter([{"node_id": 2, "parent_id": 1}])
    )
    monkeypatch.setattr(scim.ScimCreateCommand, "get_enterprise_id", lambda *a: 42)
    monkeypatch.setattr(scim.ScimCreateCommand, "get_node_path", lambda *a: "Node")
    monkeypatch.setattr(scim.api, "communicate", lambda *a: None)
    monkeypatch.setattr(scim.api, "query_enterprise", lambda *a: None)
    monkeypatch.setattr(scim, "get_scim_url", lambda *a: "https://example.test/scim")
    output = io.StringIO()
    sink = logging.StreamHandler(output)
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(sink)
    root.setLevel(logging.INFO)
    handlers = root.handlers[:]
    try:
        change = Change(
            kind=ChangeKind.CREATE,
            uid_ref="scim.one",
            resource_type="identity_scim",
            title="SCIM",
            after={"node_id": "2"},
        )
        result = _handler(params)._apply_identity_scim(change, dry_run=False)
        assert result.keeper_uid == "42"
        assert output.getvalue() == ""
        assert root.handlers == handlers
    finally:
        root.removeHandler(sink)
        root.setLevel(previous_level)


@pytest.mark.parametrize("error_type", [CapabilityError, SystemExit, RuntimeError])
@pytest.mark.parametrize("discovery", [True, False])
def test_sdk_failures_never_expose_raw_exception_or_chain(
    monkeypatch: pytest.MonkeyPatch, error_type: type[BaseException], discovery: bool
) -> None:
    secret = "integration-secret-sentinel"  # pragma: allowlist secret

    class Command:
        def execute(self, params: Any, **kwargs: Any) -> None:
            try:
                raise ValueError(secret)
            except ValueError as exc:
                error = (
                    CapabilityError(reason=secret)
                    if error_type is CapabilityError
                    else error_type(secret)
                )
                raise error from exc

    module = types.ModuleType("integration_secret_sdk")
    module.Command = Command
    monkeypatch.setitem(sys.modules, module.__name__, module)
    handler = _handler(object())
    with pytest.raises(CapabilityError) as caught:
        if discovery:
            handler._discover_command_rows(
                module_name=module.__name__, command_name="Command", kwargs={}, headers=()
            )
        else:
            handler._run_command(
                module_name=module.__name__,
                command_name="Command",
                kwargs={},
                change=Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="one",
                    resource_type="identity_scim",
                    title="one",
                ),
                failure_label="integration",
                next_action="inspect",
            )
    assert secret not in str(caught.value)
    assert secret not in "".join(traceback.format_exception(caught.value))
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
def test_scim_retry_rechecks_native_identity(
    monkeypatch: pytest.MonkeyPatch, kind: ChangeKind
) -> None:
    from keepercommander.commands import scim

    params = types.SimpleNamespace(enterprise={"scims": [{"scim_id": 42, "node_id": 100}]})
    writes: list[int] = []
    queries: list[Any] = []
    native_rows = [{"scim_id": 42, "node_id": 100}]

    def native_refresh(p: Any, tree_key: Any = None) -> None:
        assert p.enterprise is None
        queries.append(p)
        p.enterprise = {"scims": list(native_rows)}

    def communicate(p: Any, rq: Any) -> None:
        writes.append(rq["scim_id"])
        raise RuntimeError("retry-session")

    def refresh(fn: Any) -> Any:
        try:
            return fn()
        except RuntimeError:
            native_rows[:] = [
                {"scim_id": 99, "node_id": 42},
                {"scim_id": 42, "node_id": 100},
            ]
            return fn()

    monkeypatch.setattr(scim.api, "qe", native_refresh)
    monkeypatch.setattr(scim.api, "communicate", communicate)
    change = Change(
        kind=kind,
        uid_ref="scim.one",
        resource_type="identity_scim",
        title="SCIM",
        keeper_uid="42",
        # Commander 18.2.1 (#2670) no-ops `scim edit` unless an option is specified.
        after={"prefix": "role_"} if kind is ChangeKind.UPDATE else None,
    )
    with pytest.raises(CapabilityError):
        _handler(params, refresh)._apply_identity_scim(
            change, dry_run=False, allow_delete=(kind is ChangeKind.DELETE)
        )
    assert writes == [42]
    assert len(queries) == 2


@pytest.mark.parametrize(
    ("resource_type", "boundary"),
    [
        ("events_audit_alert", "retry"),
        ("events_event_route", "retry"),
        ("events_audit_alert", "recipient"),
        ("events_event_route", "recipient"),
        ("events_audit_alert", "between_recipients"),
    ],
)
def test_alert_owner_checked_in_each_mutation_attempt(
    monkeypatch: pytest.MonkeyPatch, resource_type: str, boundary: str
) -> None:
    params = types.SimpleNamespace(owner="ours")
    writes: list[tuple[str, str]] = []
    reloads: list[str] = []

    def alert() -> dict[str, Any]:
        return {
            "id": 42,
            "name": "Alert",
            "recipients": [],
            "marker": encode_marker(
                uid_ref="alert.one", manifest=params.owner, resource_type=resource_type
            ),
        }

    class Settings:
        @staticmethod
        def load_settings(p: Any, reload: bool = False) -> dict[str, Any]:
            if reload:
                reloads.append(p.owner)
            return {"AuditAlertFilter": [alert()]}

        @staticmethod
        def get_alert_configuration(p: Any, target: str) -> Any:
            return alert()

    class Edit:
        def execute(self, p: Any, **kwargs: Any) -> None:
            writes.append(("edit", p.owner))
            if boundary == "retry":
                raise RuntimeError("retry-session")
            if boundary == "recipient":
                p.owner = "foreign"

    class Recipients:
        def execute(self, p: Any, **kwargs: Any) -> None:
            writes.append(("recipient", p.owner))
            if boundary == "between_recipients":
                p.owner = "foreign"

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = Settings
    module.AuditAlertEdit = Edit
    module.AuditAlertRecipients = Recipients
    monkeypatch.setitem(sys.modules, module.__name__, module)

    def refresh(fn: Any) -> Any:
        try:
            return fn()
        except RuntimeError:
            params.owner = "foreign"
            return fn()

    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type=resource_type,
        title="Alert",
        keeper_uid="42",
        manifest_name="ours",
        after={
            "frequency": "1:event",
            "notify_emails": ["a@example.test", "b@example.test"],
            "webhook_url": "https://example.test/hook",
        },
    )
    handler = _handler(params, refresh)
    with pytest.raises(CapabilityError):
        if resource_type == "events_audit_alert":
            handler._apply_events_audit_alert(change, dry_run=False)
        else:
            handler._apply_event_route(change, dry_run=False)
    expected = [("edit", "ours")]
    if boundary == "between_recipients":
        expected.append(("recipient", "ours"))
    assert writes == expected
    assert "foreign" in reloads


@pytest.mark.parametrize("boundary", ["refresh", "recipient_retry", "between_recipients"])
def test_new_alert_recipient_provenance_does_not_survive_refresh_or_foreign_marker(
    monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    params = types.SimpleNamespace(session_token="original")
    rows: list[dict[str, Any]] = []
    writes: list[str] = []

    class Settings:
        @staticmethod
        def load_settings(p: Any, reload: bool = False) -> dict[str, Any]:
            return {"AuditAlertFilter": rows}

    class Add:
        def execute(self, p: Any, **kwargs: Any) -> None:
            writes.append("add")
            rows.append({"id": 42, "name": "Alert"})
            if boundary == "refresh":
                p.session_token = "different"

    class Recipients:
        def execute(self, p: Any, **kwargs: Any) -> None:
            writes.append("recipient")
            if boundary == "recipient_retry":
                raise RuntimeError("retry-session")
            rows[0]["marker"] = encode_marker(
                uid_ref="alert.one", manifest="foreign", resource_type="events_audit_alert"
            )

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = Settings
    module.AuditAlertAdd = Add
    module.AuditAlertRecipients = Recipients
    monkeypatch.setitem(sys.modules, module.__name__, module)

    def refresh(fn: Any) -> Any:
        try:
            return fn()
        except RuntimeError:
            return fn()

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alert.one",
        resource_type="events_audit_alert",
        title="Alert",
        manifest_name="ours",
        after={"name": "Alert", "notify_emails": ["a@example.test", "b@example.test"]},
    )
    with pytest.raises(CapabilityError):
        _handler(params, refresh)._apply_events_audit_alert(change, dry_run=False)
    assert writes == (["add"] if boundary == "refresh" else ["add", "recipient"])


@pytest.mark.parametrize("error_type", [CapabilityError, SystemExit, RuntimeError])
@pytest.mark.parametrize("readback", ["owner", "recipients", "snapshot", "discovery_detail", "sso"])
def test_sdk_readbacks_suppress_secret_logs_and_exception_chains(
    monkeypatch: pytest.MonkeyPatch, error_type: type[BaseException], readback: str
) -> None:
    secret = "secret-readback-sentinel"  # pragma: allowlist secret
    output = io.StringIO()
    sink = logging.StreamHandler(output)
    root = logging.getLogger()
    root.addHandler(sink)
    original_handlers = root.handlers[:]

    def fail(*args: Any, **kwargs: Any) -> Any:
        logging.warning(secret)
        print(secret, file=sys.stderr)
        error = (
            CapabilityError(reason=secret) if error_type is CapabilityError else error_type(secret)
        )
        raise error from ValueError(secret)

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = types.SimpleNamespace(
        load_settings=fail, get_alert_configuration=fail
    )
    monkeypatch.setitem(sys.modules, module.__name__, module)
    handler = _handler(object())
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type="events_audit_alert",
        title="Alert",
        keeper_uid="42",
        manifest_name="ours",
    )
    if readback == "discovery_detail":
        monkeypatch.setattr(
            handler,
            "_discover_command_rows",
            lambda **kw: [{"id": 42}] if kw["command_name"] == "AuditAlertList" else [],
        )
    if readback == "sso":
        sso_module = types.ModuleType("keepercommander.commands.sso_cloud.mixin")
        sso_module.SsoCloudMixin = lambda: types.SimpleNamespace(find_sso_service=fail)
        monkeypatch.setitem(sys.modules, sso_module.__name__, sso_module)
    try:
        with pytest.raises(CapabilityError) as caught:
            if readback == "owner":
                handler._validate_alert_update(change, "42", dry_run=False)
            elif readback == "recipients":
                handler._recipient_configuration(change, "42")
            elif readback == "snapshot":
                handler._alert_snapshot(change)
            elif readback == "sso":
                handler._sso_refresh_and_resolve("name")
            else:
                handler.discover_events_configuration({})
        assert secret not in "".join(traceback.format_exception(caught.value))
        assert output.getvalue() == ""
        assert root.handlers == original_handlers
    finally:
        root.removeHandler(sink)


def test_missing_scim_resolver_or_native_refresh_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[Any] = []

    class Edit:
        def execute(self, p: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    module = types.ModuleType("keepercommander.commands.scim")
    module.ScimEditCommand = Edit
    monkeypatch.setitem(sys.modules, module.__name__, module)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="scim.one",
        resource_type="identity_scim",
        title="SCIM",
        keeper_uid="42",
    )
    params = types.SimpleNamespace(enterprise={"scims": [{"scim_id": 42, "node_id": 100}]})
    with pytest.raises(CapabilityError):
        _handler(params)._apply_identity_scim(change, dry_run=False)
    assert not calls


def test_real_sdk_suppressed_refresh_error_cannot_authorize_stale_scim_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands import scim

    params = types.SimpleNamespace(
        enterprise={"scims": [{"scim_id": 42, "node_id": 100}]},
        get_share_account_timestamp=lambda: None,
    )
    calls: list[Any] = []

    def fail_refresh(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("private-refresh-error")

    monkeypatch.setattr(scim.api, "qe", fail_refresh)
    monkeypatch.setattr(scim.api, "communicate", lambda p, rq: calls.append(rq))
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="scim.one",
        resource_type="identity_scim",
        title="SCIM",
        keeper_uid="42",
    )
    with pytest.raises(CapabilityError):
        _handler(params)._apply_identity_scim(change, dry_run=False, allow_delete=True)
    assert not calls


@pytest.mark.parametrize(
    ("method_name", "resource_type"),
    [
        ("_apply_identity_scim", "identity_scim"),
        ("_apply_identity_automator", "identity_automator"),
        ("_apply_identity_sso_provider", "identity_sso_provider"),
    ],
)
def test_identity_delete_handlers_enforce_allow_delete_directly(
    method_name: str, resource_type: str
) -> None:
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="target.one",
        resource_type=resource_type,
        title="Target",
        keeper_uid="42",
    )
    handler = _handler(object())
    with pytest.raises(CapabilityError, match="allow_delete=True"):
        getattr(handler, method_name)(change, dry_run=False, allow_delete=False)


@pytest.mark.parametrize("still_present", [False, True])
def test_scim_delete_post_delete_readback(
    monkeypatch: pytest.MonkeyPatch, still_present: bool
) -> None:
    native_rows = [{"scim_id": 42, "node_id": 100}]
    params = types.SimpleNamespace(enterprise={"scims": list(native_rows)})
    calls: list[dict[str, Any]] = []

    class FakeScimDelete:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(kwargs)
            if not still_present:
                native_rows[:] = []

    module = types.ModuleType("keepercommander.commands.scim")
    module.ScimDeleteCommand = FakeScimDelete
    module.api = types.SimpleNamespace(
        qe=lambda p, tree_key=None: setattr(p, "enterprise", {"scims": list(native_rows)})
    )
    module.find_scim = lambda p, target: next(
        (row for row in p.enterprise["scims"] if str(row["scim_id"]) == str(target)), None
    )
    monkeypatch.setitem(sys.modules, module.__name__, module)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="scim.one",
        resource_type="identity_scim",
        title="SCIM",
        keeper_uid="42",
    )
    handler = _handler(params)
    if still_present:
        with pytest.raises(CapabilityError, match="still found scim_id=42"):
            handler._apply_identity_scim(change, dry_run=False, allow_delete=True)
    else:
        result = handler._apply_identity_scim(change, dry_run=False, allow_delete=True)
        assert result.action == "delete"
        assert result.keeper_uid == "42"
    assert calls == [{"target": "42", "force": True}]


@pytest.mark.parametrize("still_present", [False, True])
def test_automator_delete_post_delete_readback(
    monkeypatch: pytest.MonkeyPatch, still_present: bool
) -> None:
    live_rows: list[Any] = [types.SimpleNamespace(automatorId=77, name="Auto")]
    params = types.SimpleNamespace(automators=live_rows)
    calls: list[dict[str, Any]] = []

    class FakeAutomatorDelete:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(kwargs)
            if not still_present:
                live_rows[:] = []

    module = types.ModuleType("keepercommander.commands.automator")
    module.AutomatorDeleteCommand = FakeAutomatorDelete
    module.AutomatorMixin = types.SimpleNamespace(ensure_loaded=lambda p, reload=False: None)
    monkeypatch.setitem(sys.modules, module.__name__, module)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="auto.one",
        resource_type="identity_automator",
        title="Auto",
        keeper_uid="77",
    )
    handler = _handler(params)
    if still_present:
        with pytest.raises(CapabilityError, match="still found automatorId=77"):
            handler._apply_identity_automator(change, dry_run=False, allow_delete=True)
    else:
        result = handler._apply_identity_automator(change, dry_run=False, allow_delete=True)
        assert result.action == "delete"
        assert result.keeper_uid == "77"
    assert calls == [{"target": "77", "force": True}]


@pytest.mark.parametrize("still_present", [False, True])
def test_sso_delete_post_delete_readback(
    monkeypatch: pytest.MonkeyPatch, still_present: bool
) -> None:
    live_services: list[dict[str, Any]] = [{"sso_service_provider_id": 55, "name": "Okta"}]
    params = types.SimpleNamespace(enterprise={"sso_services": live_services})
    calls: list[dict[str, Any]] = []

    class FakeSsoDelete:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(kwargs)
            if not still_present:
                live_services[:] = []

    class FakeSsoMixin:
        def find_sso_service(self, p: Any, target: str) -> dict[str, Any] | None:
            return next(
                (
                    row
                    for row in p.enterprise["sso_services"]
                    if str(row["sso_service_provider_id"]) == str(target)
                ),
                None,
            )

    sp_module = types.ModuleType("keepercommander.commands.sso_cloud.sp_commands")
    sp_module.SsoCloudDeleteCommand = FakeSsoDelete
    mixin_module = types.ModuleType("keepercommander.commands.sso_cloud.mixin")
    mixin_module.SsoCloudMixin = FakeSsoMixin
    monkeypatch.setitem(sys.modules, sp_module.__name__, sp_module)
    monkeypatch.setitem(sys.modules, mixin_module.__name__, mixin_module)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="sso.one",
        resource_type="identity_sso_provider",
        title="Okta",
        keeper_uid="55",
        before={"name": "Okta", "type": "saml"},
    )
    handler = _handler(params)
    if still_present:
        with pytest.raises(CapabilityError, match="still found sp_id=55"):
            handler._apply_identity_sso_provider(change, dry_run=False, allow_delete=True)
    else:
        result = handler._apply_identity_sso_provider(change, dry_run=False, allow_delete=True)
        assert result.action == "delete"
        assert result.keeper_uid == "55"
    assert calls == [{"target": "55", "force": True}]
