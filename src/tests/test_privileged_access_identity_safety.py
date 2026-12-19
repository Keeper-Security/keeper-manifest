"""Offline privileged-access identity resolution and mutation-boundary regressions."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.domains.pam.privileged_access_diff import compute_privileged_access_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_handlers import privileged_access as pa


def manifest() -> PrivilegedAccessManifestV1:
    return PrivilegedAccessManifestV1.model_validate(
        {
            "pam_configuration_uid_ref": "cfg-a",
            "users": [{"uid_ref": "alice", "principal": "alice@example.com"}],
            "groups": [{"uid_ref": "admins", "name": "Admins"}],
            "group_memberships": [
                {
                    "uid_ref": "binding",
                    "user_uid_ref": "keeper-privileged-access:users:alice",
                    "group_uid_ref": "keeper-privileged-access:groups:admins",
                }
            ],
        }
    )


def group(config: str = "cfg-a", identity: str = "native-group-a") -> dict[str, Any]:
    return {"name": "Admins", "group_id": identity, "pam_configuration_uid_ref": config}


@pytest.mark.parametrize(
    "key,row",
    [
        ("groups", group()),
        (
            "users",
            {
                "principal": "alice@example.com",
                "pam_configuration_uid_ref": "cfg-a",
                "idp_user_id": "user-a",
            },
        ),
        (
            "group_memberships",
            {
                "username": "alice@example.com",
                "group": "Admins",
                "pam_configuration_uid_ref": "cfg-a",
            },
        ),
    ],
)
def test_duplicate_live_identity_never_first_matches(key: str, row: dict[str, Any]) -> None:
    with pytest.raises(CapabilityError, match="ambiguous"):
        compute_privileged_access_diff(manifest(), {key: [row, dict(row)]})


def test_membership_resolves_group_id_only_in_user_configuration() -> None:
    changes = compute_privileged_access_diff(
        manifest(), {"groups": [group("cfg-b", "foreign"), group()]}
    )
    binding = changes[-1]
    assert binding.after["_resolved_group_id"] == "native-group-a"
    assert binding.after["_pam_config_uid"] == "cfg-a"


@pytest.mark.parametrize(
    "groups",
    [[], [group("cfg-b", "foreign")], [{"name": "Admins", "pam_configuration_uid_ref": "cfg-a"}]],
)
def test_unresolved_group_membership_conflicts(groups: list[dict[str, Any]]) -> None:
    assert (
        compute_privileged_access_diff(manifest(), {"groups": groups})[-1].kind
        is ChangeKind.CONFLICT
    )


def test_reference_does_not_override_configuration() -> None:
    foreign = group("cfg-b", "foreign")
    foreign["uid_ref"] = "admins"
    changes = compute_privileged_access_diff(manifest(), {"groups": [foreign, group()]})
    assert changes[-1].after["_resolved_group_id"] == "native-group-a"


@pytest.fixture
def native(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    state = SimpleNamespace(
        groups=[
            {
                "id": "native-group-a",
                "name": "Admins",
                "users": [{"id": "native-user-a", "username": "alice@example.com"}],
            }
        ],
        users=[],
        calls=[],
    )

    class Groups:
        def execute(self, params: Any, **kwargs: Any) -> Any:
            state.calls.append(("list", params, kwargs))
            return state.groups

    class Users:
        def execute(self, params: Any, **kwargs: Any) -> Any:
            return state.users

    class Write:
        def execute(self, params: Any, **kwargs: Any) -> None:
            state.calls.append(("write", params, kwargs))

    monkeypatch.setitem(
        sys.modules,
        pa._PRIVILEGED_ACCESS_COMMAND_MODULE,
        SimpleNamespace(
            PAMAccessGroupListCommand=Groups,
            PAMAccessUserListCommand=Users,
            PAMAccessGroupAddUserCommand=Write,
            PAMAccessGroupRemoveUserCommand=Write,
            PAMAccessUserProvisionCommand=Write,
            PAMAccessUserDeprovisionCommand=Write,
        ),
    )
    monkeypatch.setattr(pa, "_ensure_keepercommander_version_for_apply", lambda: None)
    state.handler = pa.PrivilegedAccessHandler(
        get_keeper_params=lambda: state,
        with_keeper_session_refresh=lambda fn: fn(),
        ensure_commander_version=lambda: None,
    )
    return state


def binding(kind: ChangeKind = ChangeKind.CREATE, **extra: Any) -> Change:
    return Change(
        kind=kind,
        uid_ref="binding",
        resource_type="privileged_group_membership",
        title="binding",
        after={
            "_pam_config_uid": "cfg-a",
            "_resolved_principal": "alice@example.com",
            "_resolved_group_name": "Admins",
            "_resolved_group_id": "native-group-a",
            **extra,
        },
    )


def apply(native: SimpleNamespace, change: Change) -> Any:
    return native.handler.apply_privileged_access_plan(build_plan("pa", [change], ["binding"]))


@pytest.mark.parametrize("kind", [ChangeKind.CREATE, ChangeKind.DELETE])
def test_membership_sends_native_ids_not_display_names(
    native: SimpleNamespace, kind: ChangeKind
) -> None:
    apply(native, binding(kind))
    writes = [call for call in native.calls if call[0] == "write"]
    assert writes == [
        (
            "write",
            native,
            {"config_uid": "cfg-a", "username": "native-user-a", "group_id": "native-group-a"},
        )
    ]


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "missing",
        "changed",
        "no-id",
        "duplicate-user",
        "unresolved-user",
        "missing-user-id",
    ],
)
def test_handbuilt_plan_revalidates_native_identity(native: SimpleNamespace, mutation: str) -> None:
    if mutation == "duplicate":
        native.groups.append({"id": "second", "name": "Admins"})
    elif mutation == "missing":
        native.groups = []
    elif mutation == "changed":
        native.groups[0]["id"] = "changed"
    elif mutation == "no-id":
        native.groups[0].pop("id")
    elif mutation == "duplicate-user":
        native.groups[0]["users"].append({"id": "second-user", "username": "ALICE@example.com"})
    elif mutation == "missing-user-id":
        native.groups[0]["users"][0].pop("id")
    else:
        native.groups[0]["users"] = []
    with pytest.raises(CapabilityError):
        apply(native, binding())
    assert not any(call[0] == "write" for call in native.calls)


def test_name_only_handbuilt_membership_never_writes(native: SimpleNamespace) -> None:
    with pytest.raises(CapabilityError):
        apply(native, binding(_resolved_group_id=None))
    assert not any(call[0] == "write" for call in native.calls)


@pytest.mark.parametrize("kind", [ChangeKind.CREATE, ChangeKind.DELETE])
def test_user_name_only_mutation_refuses_unsupported_identity_route(
    native: SimpleNamespace, kind: ChangeKind
) -> None:
    change = Change(
        kind=kind,
        uid_ref="alice",
        resource_type="privileged_user",
        title="alice@example.com",
        after={"principal": "alice@example.com", "_pam_config_uid": "cfg-a"},
    )
    with pytest.raises(CapabilityError):
        apply(native, change)
    assert not any(call[0] == "write" for call in native.calls)


def test_discovery_rejects_duplicate_group_names(native: SimpleNamespace) -> None:
    native.groups.append({"id": "second", "name": "admins"})
    with pytest.raises(CapabilityError, match="ambiguous"):
        native.handler.discover_privileged_access(manifest())


def test_discovery_rejects_duplicate_user_principals(native: SimpleNamespace) -> None:
    native.users = [
        {"id": "a", "username": "alice@example.com"},
        {"id": "b", "username": "ALICE@example.com"},
    ]
    with pytest.raises(CapabilityError, match="ambiguous"):
        native.handler.discover_privileged_access(manifest())


@pytest.mark.parametrize("kind", ["users", "groups", "group_memberships"])
def test_duplicate_desired_names_refuse_correlation(kind: str, native: SimpleNamespace) -> None:
    data = manifest().model_dump()
    duplicate = dict(data[kind][0], uid_ref="second")
    data[kind].append(duplicate)
    desired = PrivilegedAccessManifestV1.model_validate(data)
    with pytest.raises(CapabilityError, match="ambiguous"):
        compute_privileged_access_diff(desired, {"groups": [group()]})
    with pytest.raises(CapabilityError, match="ambiguous"):
        native.handler.discover_privileged_access(desired)


def test_two_configs_same_group_name_resolve_independently(native: SimpleNamespace) -> None:
    data = manifest().model_dump()
    data["users"].append(
        {"uid_ref": "bob", "principal": "bob@example.com", "pam_configuration_uid_ref": "cfg-b"}
    )
    data["group_memberships"].append(
        {
            "uid_ref": "binding-b",
            "user_uid_ref": "keeper-privileged-access:users:bob",
            "group_uid_ref": "keeper-privileged-access:groups:admins",
        }
    )
    changes = compute_privileged_access_diff(
        PrivilegedAccessManifestV1.model_validate(data),
        {"groups": [group("cfg-b", "native-group-b"), group()]},
    )
    bindings = [
        change for change in changes if change.resource_type == "privileged_group_membership"
    ]
    assert [
        (change.after["_pam_config_uid"], change.after["_resolved_group_id"]) for change in bindings
    ] == [("cfg-a", "native-group-a"), ("cfg-b", "native-group-b")]


def test_same_principal_distinct_configs_is_not_ambiguous() -> None:
    users = [
        {
            "principal": "alice@example.com",
            "pam_configuration_uid_ref": config,
            "idp_user_id": config,
        }
        for config in ("cfg-b", "cfg-a")
    ]
    assert (
        compute_privileged_access_diff(manifest(), {"users": users, "groups": [group()]})[0].kind
        is ChangeKind.NOOP
    )


def test_repeated_user_across_groups_is_safe_only_with_same_native_id(
    native: SimpleNamespace,
) -> None:
    native.groups.append(
        {"id": "other-group", "name": "Other", "users": [dict(native.groups[0]["users"][0])]}
    )
    apply(native, binding())
    assert len([call for call in native.calls if call[0] == "write"]) == 1
    native.groups[1]["users"][0]["id"] = "foreign-user"
    with pytest.raises(CapabilityError, match="ambiguous"):
        apply(native, binding())
    assert len([call for call in native.calls if call[0] == "write"]) == 1


def test_discovery_preserves_same_group_name_across_configurations(
    native: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = sys.modules[pa._PRIVILEGED_ACCESS_COMMAND_MODULE]

    class ScopedGroups:
        def execute(self, params: Any, **kwargs: Any) -> Any:
            return [{"id": kwargs["config_uid"] + "-id", "name": "Admins", "users": []}]

    monkeypatch.setattr(module, "PAMAccessGroupListCommand", ScopedGroups)
    desired = manifest().model_dump()
    desired["users"].append(
        {"uid_ref": "bob", "principal": "bob", "pam_configuration_uid_ref": "cfg-b"}
    )
    live = native.handler.discover_privileged_access(desired)
    assert [(row["pam_configuration_uid_ref"], row["group_id"]) for row in live["groups"]] == [
        ("cfg-a", "cfg-a-id"),
        ("cfg-b", "cfg-b-id"),
    ]


@pytest.mark.parametrize("kind", [ChangeKind.CREATE, ChangeKind.DELETE])
def test_post_dispatch_failure_never_replays(
    native: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, kind: ChangeKind
) -> None:
    module = sys.modules[pa._PRIVILEGED_ACCESS_COMMAND_MODULE]

    class FailingWrite:
        def execute(self, params: Any, **kwargs: Any) -> None:
            native.calls.append(("write", params, kwargs))
            raise RuntimeError("session expired after gateway accepted mutation")

    monkeypatch.setattr(module, "PAMAccessGroupAddUserCommand", FailingWrite)
    monkeypatch.setattr(module, "PAMAccessGroupRemoveUserCommand", FailingWrite)

    def retry(fn: Any) -> Any:
        try:
            return fn()
        except CapabilityError:
            return fn()  # Even an over-eager retrying wrapper cannot replay writes.

    native.handler._with_keeper_session_refresh = retry
    with pytest.raises(CapabilityError, match="replay refused"):
        apply(native, binding(kind))
    assert len([call for call in native.calls if call[0] == "write"]) == 1


def test_retry_rechecks_group_after_session_change(
    native: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = sys.modules[pa._PRIVILEGED_ACCESS_COMMAND_MODULE]

    class ExpiringGroups:
        def execute(self, params: Any, **kwargs: Any) -> Any:
            if params is native:
                raise RuntimeError("session expired")
            return [{"id": "foreign-after-refresh", "name": "Admins"}]

    monkeypatch.setattr(module, "PAMAccessGroupListCommand", ExpiringGroups)
    current = [native]

    def retry(fn: Any) -> Any:
        try:
            return fn()
        except CapabilityError:
            current[0] = SimpleNamespace()
            return fn()

    native.handler._get_keeper_params = lambda: current[0]
    native.handler._with_keeper_session_refresh = retry
    with pytest.raises(CapabilityError, match="changed"):
        apply(native, binding())
    assert not any(call[0] == "write" for call in native.calls)


def test_pinned_sdk_group_wire_uses_exact_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib

    sdk = importlib.import_module(pa._PRIVILEGED_ACCESS_COMMAND_MODULE)
    # Exercise the actual pinned SDK command, isolating only its offline transports.
    captured = []
    monkeypatch.setattr(sdk, "resolve_pam_idp_config", lambda params, uid: "idp-config")
    monkeypatch.setattr(sdk, "_get_record_key", lambda params, uid: b"unused")
    monkeypatch.setattr(sdk, "_encrypt_field", lambda value, key: "encoded:" + value)
    monkeypatch.setattr(
        sdk, "_dispatch_idp_action", lambda params, action, gateway: captured.append(action)
    )
    for cls in (sdk.PAMAccessGroupAddUserCommand, sdk.PAMAccessGroupRemoveUserCommand):
        cls().execute(
            object(), config_uid="cfg-a", username="native-user-a", group_id="native-group-a"
        )
    assert len(captured) == 2
    for action in captured:
        assert action.inputs.groupId == "native-group-a"
        assert action.inputs.user == "encoded:native-user-a"
        assert action.inputs.configurationUid == "cfg-a"


def test_enrichment_cannot_assign_one_id_to_two_principals(native: SimpleNamespace) -> None:
    native.users = [
        {"username": "alice@example.com"},
        {"id": "native-user-a", "username": "other@example.com"},
    ]
    with pytest.raises(CapabilityError, match="ambiguous"):
        apply(native, binding())
    assert not any(call[0] == "write" for call in native.calls)


def test_core_rejects_reused_native_user_id() -> None:
    rows = [
        {"principal": principal, "idp_user_id": "same-id", "pam_configuration_uid_ref": "cfg-a"}
        for principal in ("alice@example.com", "other@example.com")
    ]
    with pytest.raises(CapabilityError, match="ambiguous"):
        compute_privileged_access_diff(manifest(), {"users": rows, "groups": [group()]})


def test_malformed_native_group_rows_never_disappear(native: SimpleNamespace) -> None:
    native.groups.append("unparsed-row")
    with pytest.raises(CapabilityError):
        apply(native, binding())
    assert not any(call[0] == "write" for call in native.calls)


@pytest.mark.parametrize("field,value", [("id", True), ("id", 42), ("id", " trailing ")])
def test_noncanonical_native_group_id_refuses(
    native: SimpleNamespace, field: str, value: Any
) -> None:
    native.groups[0][field] = value
    with pytest.raises(CapabilityError):
        apply(native, binding())
    assert not any(call[0] == "write" for call in native.calls)


def test_group_id_cannot_name_two_distinct_groups(native: SimpleNamespace) -> None:
    native.groups.append({"id": "native-group-a", "name": "Other"})
    with pytest.raises(CapabilityError, match="ambiguous"):
        apply(native, binding())
    assert not any(call[0] == "write" for call in native.calls)


def test_planned_user_id_must_match_fresh_inventory(native: SimpleNamespace) -> None:
    with pytest.raises(CapabilityError, match="changed"):
        apply(native, binding(_resolved_user_id="old-id"))
    assert not any(call[0] == "write" for call in native.calls)


def test_native_user_ids_are_preserved_in_planned_membership() -> None:
    users = [
        {
            "principal": "alice@example.com",
            "idp_user_id": "native-user-a",
            "pam_configuration_uid_ref": "cfg-a",
        }
    ]
    binding_change = compute_privileged_access_diff(
        manifest(), {"users": users, "groups": [group()]}
    )[-1]
    assert binding_change.after["_resolved_user_id"] == "native-user-a"


def test_membership_reference_cannot_adopt_foreign_configuration() -> None:
    foreign = {
        "uid_ref": "binding",
        "username": "alice@example.com",
        "group": "Admins",
        "pam_configuration_uid_ref": "cfg-b",
        "group_id": "foreign",
    }
    change = compute_privileged_access_diff(
        manifest(), {"groups": [group()], "group_memberships": [foreign]}
    )[-1]
    assert change.kind is ChangeKind.CREATE
    assert change.after["_resolved_group_id"] == "native-group-a"
