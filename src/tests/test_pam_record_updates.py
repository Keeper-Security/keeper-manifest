"""Changing existing PAM records in place, and generated PAM passwords.

The live failures these cover: a changed host was never written, a renamed
machine was created a second time, and ``generate: true`` left an empty password.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander import vault

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_cli_helpers import (
    _canonical_payload_from_field,
    _field_drift,
)
from keeper_manifest.providers._commander_handlers import _pam_core_apply, _pam_record_updates
from keeper_manifest.providers._commander_handlers._pam_record_updates import (
    assert_update_targets_owned,
    pam_record_update_rows,
    run_pam_project_update,
    with_generated_passwords,
)

UID = "AAAAAAAAAAAAAAAAAAAAAA"
CONFIG = "BBBBBBBBBBBBBBBBBBBBBA"


def _change(kind: ChangeKind = ChangeKind.UPDATE, **kw: Any) -> Change:
    row: dict[str, Any] = {
        "uid_ref": "m1",
        "resource_type": "pamMachine",
        "title": "m1",
        "keeper_uid": UID,
    }
    return Change(kind=kind, **{**row, **kw})


# --- generate: true ---------------------------------------------------------


def _source() -> dict[str, Any]:
    return {
        "users": [{"uid_ref": "top", "title": "top", "generate": True}],
        "resources": [
            {
                "uid_ref": "m1",
                "users": [
                    {"uid_ref": "nested", "title": "nested", "generate": True},
                    {"uid_ref": "existing", "title": "existing", "generate": True},
                    {"uid_ref": "ref", "title": "ref", "generate": True, "password_env_ref": "X"},
                    {
                        "uid_ref": "own",
                        "title": "own",
                        "generate": True,
                        "password": "given",  # pragma: allowlist secret
                    },
                    {"uid_ref": "off", "title": "off"},
                ],
            }
        ],
    }


def test_generate_true_sets_a_password_only_for_created_users() -> None:
    source = _source()
    changes = [
        _change(ChangeKind.CREATE, uid_ref=ref, resource_type="pamUser", keeper_uid=None)
        for ref in ("top", "nested", "ref", "own", "off")
    ]
    changes.append(_change(uid_ref="existing", resource_type="pamUser"))

    out = with_generated_passwords(source, changes)

    top = out["users"][0]["password"].get_secret_value()
    nested, existing, ref, own, off = out["resources"][0]["users"]
    assert len(top) >= 42 and len(nested["password"].get_secret_value()) >= 42
    assert top != nested["password"].get_secret_value()
    assert "password" not in existing and "password" not in ref and "password" not in off
    assert own["password"] == "given"  # pragma: allowlist secret
    assert source == _source(), "the manifest itself must never hold the value"
    assert top not in repr(out) and top not in str(out)


def test_generated_password_reaches_commander(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.core.normalize import to_pam_import_json
    from keeper_manifest.providers._commander_cli_helpers import _payload_for_extend

    monkeypatch.setattr(_pam_record_updates.secrets, "token_urlsafe", lambda n: f"generated-{n}")
    source = {
        "name": "p",
        "users": [{"uid_ref": "u", "type": "pamUser", "title": "u", "generate": True}],
    }
    created = _change(ChangeKind.CREATE, uid_ref="u", resource_type="pamUser", keeper_uid=None)
    payload = _payload_for_extend(
        to_pam_import_json(with_generated_passwords(source, [created])),
        resources_folder_name="r",
        users_folder_name="u",
    )
    [user] = payload["pam_data"]["users"]
    assert user["password"] == "generated-32"  # pragma: allowlist secret


# --- which fields are sent --------------------------------------------------


def test_update_row_is_pinned_to_uid_and_carries_only_changed_plain_fields() -> None:
    change = _change(
        title="renamed",
        after={"title": "renamed", "host": "b", "pam_settings": {"x": 1}, "notes": None},
    )
    [(_, row)] = pam_record_update_rows([change])
    assert row == {"uid": UID, "type": "pamMachine", "title": "renamed", "host": "b"}


@pytest.mark.parametrize("key", ["password", "otp", "private_pem_key", "rotation_settings"])
def test_credentials_and_rotation_are_never_sent(key: str) -> None:
    change = _change(resource_type="pamUser", after={key: "secret-value", "login": "b"})
    [(_, row)] = pam_record_update_rows([change])
    assert key not in row and "secret-value" not in json.dumps(row)


@pytest.mark.parametrize(
    "change",
    [
        _change(ChangeKind.CREATE, after={"host": "b"}, keeper_uid=None),
        _change(ChangeKind.NOOP, after={"host": "b"}),
        _change(after={"pam_settings": {}}),
        _change(after={"host": "b"}, reason="adoption: write ownership marker"),
        _change(resource_type="pamRemoteBrowser", after={"url": "b"}),
    ],
)
def test_rows_that_need_no_record_update(change: Change) -> None:
    assert pam_record_update_rows([change]) == []


def test_update_without_a_verified_uid_is_refused() -> None:
    with pytest.raises(CapabilityError, match="no verified UID"):
        pam_record_update_rows([_change(after={"host": "b"}, keeper_uid=None)])


# --- ownership --------------------------------------------------------------


def _owned(*, manifest: str = "p", ref: str = "m1", owner: Any = True) -> None:
    record = vault.TypedRecord()
    marker = encode_marker(uid_ref=ref, manifest=manifest, resource_type="pamMachine")
    record.custom = [
        vault.TypedField.new_field("text", serialize_marker(marker), MARKER_FIELD_LABEL)
    ]
    loader = SimpleNamespace(KeeperRecord=SimpleNamespace(load=lambda params, uid: record))
    params = SimpleNamespace(record_owner_cache={UID: SimpleNamespace(owner=owner)})
    synced: list[Any] = []
    api = SimpleNamespace(sync_down=synced.append)
    rows = pam_record_update_rows([_change(after={"host": "b"})])
    assert_update_targets_owned(params, rows, manifest_name="p", api=api, vault=loader)
    assert synced == [params]


def test_owned_record_is_accepted() -> None:
    _owned()


@pytest.mark.parametrize("case", [{"manifest": "other"}, {"ref": "other"}, {"owner": False}])
def test_record_that_is_not_ours_any_more_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(OwnershipError, match="not owned by this manifest"):
        _owned(**case)


# --- hand-off ---------------------------------------------------------------


def test_update_file_is_owner_only_and_removed_even_on_failure() -> None:
    seen: dict[str, Any] = {}

    def run_cmd(args: list[str]) -> str:
        path = Path(args[-1])
        seen.update(args=args, path=path, mode=stat.S_IMODE(path.stat().st_mode))
        seen["data"] = json.loads(path.read_text())
        raise CapabilityError(reason="synthetic")

    rows = pam_record_update_rows(
        [
            _change(after={"host": "b"}),
            _change(resource_type="pamUser", uid_ref="u1", title="u1", after={"login": "b"}),
        ]
    )
    with pytest.raises(CapabilityError, match="synthetic"):
        run_pam_project_update(run_cmd, rows, config_uid=CONFIG)

    assert seen["args"][:5] == ["pam", "project", "update", "--config", CONFIG]
    if stat.S_IMODE(Path(__file__).stat().st_mode) != 0o666:  # POSIX modes only
        assert seen["mode"] == 0o600
    assert [r["title"] for r in seen["data"]["pam_data"]["resources"]] == ["m1"]
    assert [r["title"] for r in seen["data"]["pam_data"]["users"]] == ["u1"]
    assert not seen["path"].parent.exists()


class _Handler(_pam_core_apply._PamCoreApplyMixin):
    def __init__(self, *, service_mode: bool = False) -> None:
        self.calls: list[list[str]] = []
        self._get_provider_attr = lambda name: service_mode if name == "_service_mode" else None
        self._get_keeper_params = lambda: SimpleNamespace()
        self._run_cmd = self.calls.append


def _plan(*changes: Change) -> Plan:
    return Plan(manifest_name="p", changes=list(changes), order=[])


def test_config_uid_falls_back_to_the_planned_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_pam_core_apply, "assert_update_targets_owned", lambda *a, **kw: None)
    handler, change = _Handler(), _change(after={"host": "b"})
    config = _change(ChangeKind.NOOP, resource_type="pam_configuration", keeper_uid=CONFIG)
    handler._update_existing_pam_records(_plan(config, change), [change], None)
    assert handler.calls[0][4] == CONFIG

    with pytest.raises(CapabilityError, match="verified configuration UID"):
        handler._update_existing_pam_records(_plan(change), [change], None)


def test_service_mode_refuses_before_any_command() -> None:
    handler, change = _Handler(service_mode=True), _change(after={"host": "b"})
    with pytest.raises(CapabilityError, match="Service Mode"):
        handler._update_existing_pam_records(_plan(change), [change], {"config_uid": CONFIG})
    assert handler.calls == []


# --- readback ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "key", "stored", "declared"),
    [
        ("distinguishedName", "distinguished_name", "cn=a", "cn=a"),
        ("connectDatabase", "connect_database", "db", "db"),
        ("domainName", "domain_name", "example.com", "example.com"),
        ("userMatch", "user_match", "ou=a", "ou=a"),
        ("useSSL", "use_ssl", True, True),
        ("alternativeIPs", "alternative_ips", "192.0.2.1\n192.0.2.2", ["192.0.2.1", "192.0.2.2"]),
    ],
)
def test_commander_labels_read_back_as_manifest_fields(
    label: str, key: str, stored: Any, declared: Any
) -> None:
    observed = _canonical_payload_from_field({"type": "text", "label": label, "value": [stored]})
    assert _field_drift({key: declared}, observed) == {}
