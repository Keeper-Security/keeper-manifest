from __future__ import annotations

import importlib
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.secrets import bootstrap_ksm_application
from tests._fakes.commander import (
    FakeCommanderApi,
    FakeKeeperParams,
    FakeKsmCommand,
    FakeRecordAddCommand,
)
from tests._fakes.ksm import FakeRecord, install_fake_ksm_core

bootstrap_module = importlib.import_module("keeper_manifest.secrets.bootstrap")

ADMIN_UID = "ADM123456789"
TOKEN = "US:unit-bootstrap-token-redaction-check"


def _admin_fields() -> list[dict[str, object]]:
    return [
        {"type": "login", "label": "", "value": ["operator@example.invalid"]},
        {"type": "password", "label": "", "value": ["password-value"]},
        {
            "type": "oneTimeCode",
            "label": "",
            "value": ["otpauth://totp/SDK?secret=JBSWY3DPEHPK3PXP"],
        },
    ]


def _params_with_admin() -> FakeKeeperParams:
    params = FakeKeeperParams()
    params.add_record(uid=ADMIN_UID, title="Commander Admin", fields=_admin_fields())
    return params


@pytest.fixture(autouse=True)
def fake_commander(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeKsmCommand.reset()
    FakeRecordAddCommand.reset()
    monkeypatch.setattr(bootstrap_module, "KSMCommand", FakeKsmCommand)
    monkeypatch.setattr(bootstrap_module, "RecordAddCommand", FakeRecordAddCommand)
    monkeypatch.setattr(bootstrap_module, "commander_api", FakeCommanderApi)


def _install_admin_ksm(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ksm_core(
        monkeypatch,
        {ADMIN_UID: FakeRecord(uid=ADMIN_UID, title="Commander Admin", fields=_admin_fields())},
    )


class SequencedKsmCommand(FakeKsmCommand):
    order: list[str] = []

    @classmethod
    def reset(cls) -> None:
        super().reset()
        cls.order = []

    @classmethod
    def add_new_v5_app(
        cls,
        params: FakeKeeperParams,
        app_name: str,
        force_to_add: bool = False,
        format_type: str = "table",
    ) -> str | None:
        cls.order.append("create_app")
        return super().add_new_v5_app(params, app_name, force_to_add, format_type)

    @classmethod
    def add_app_share(
        cls,
        params: FakeKeeperParams,
        secret_uids: list[str],
        app_name_or_uid: str,
        is_editable: bool,
    ) -> bool:
        cls.order.append("share_folder")
        return super().add_app_share(params, secret_uids, app_name_or_uid, is_editable)

    @classmethod
    def add_client(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        count: int,
        unlock_ip: bool,
        first_access_expire_on: int,
        access_expire_in_min: int | None,
        client_name: str | None = None,
        config_init: str | None = None,
        silent: bool = False,
        client_type: int = 1,
    ) -> list[dict[str, str]]:
        cls.order.append("one_time_token")
        return super().add_client(
            params,
            app_name_or_uid,
            count,
            unlock_ip,
            first_access_expire_on,
            access_expire_in_min,
            client_name,
            config_init,
            silent,
            client_type,
        )


class TokenKsmCommand(FakeKsmCommand):
    @classmethod
    def add_client(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        count: int,
        unlock_ip: bool,
        first_access_expire_on: int,
        access_expire_in_min: int | None,
        client_name: str | None = None,
        config_init: str | None = None,
        silent: bool = False,
        client_type: int = 1,
    ) -> list[dict[str, str]]:
        if not cls.get_app_record(params, app_name_or_uid):
            raise ValueError("fake app not found")
        cls.add_client_calls.append(
            {
                "app_name_or_uid": app_name_or_uid,
                "count": count,
                "unlock_ip": unlock_ip,
                "first_access_expire_on": first_access_expire_on,
                "access_expire_in_min": access_expire_in_min,
                "client_name": client_name,
                "config_init": config_init,
                "silent": silent,
                "client_type": client_type,
            }
        )
        return [{"oneTimeToken": TOKEN, "deviceToken": "fake-device"}]


def test_bootstrap_ksm_app_create_sequence(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    params = _params_with_admin()
    _install_admin_ksm(monkeypatch)
    SequencedKsmCommand.reset()
    monkeypatch.setattr(bootstrap_module, "KSMCommand", SequencedKsmCommand)
    real_redeem = bootstrap_module._redeem_one_time_token

    def redeem_and_record(
        *,
        token: str,
        config_path: Path,
        overwrite: bool,
        partial: dict[str, Any],
    ) -> None:
        SequencedKsmCommand.order.append("redeem")
        real_redeem(token=token, config_path=config_path, overwrite=overwrite, partial=partial)

    monkeypatch.setattr(bootstrap_module, "_redeem_one_time_token", redeem_and_record)

    result = bootstrap_ksm_application(
        params=params,
        app_name="keeper-manifest-service-admin",
        admin_record_uid=ADMIN_UID,
        config_out=tmp_path / "ksm-config.json",
    )

    assert result.app_uid == "APP000000001"
    assert result.client_token_redeemed is True
    assert SequencedKsmCommand.order == [
        "create_app",
        "share_folder",
        "one_time_token",
        "redeem",
    ]


def test_bootstrap_idempotent_returns_existing_app_uid(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    params = _params_with_admin()
    params.add_app(uid="APPEXISTING1", title="keeper-manifest-service-admin")
    params.record_owner_cache = {
        ADMIN_UID: SimpleNamespace(owner=True),
        "APPEXISTING1": SimpleNamespace(owner=True),
    }
    _install_admin_ksm(monkeypatch)

    with caplog.at_level(logging.INFO, logger="keeper_manifest.secrets.bootstrap"):
        result = bootstrap_ksm_application(
            params=params,
            app_name="keeper-manifest-service-admin",
            admin_record_uid=ADMIN_UID,
            config_out=tmp_path / "existing-config.json",
        )

    assert result.app_uid == "APPEXISTING1"
    assert FakeKsmCommand.add_app_calls == []
    assert FakeKsmCommand.share_calls[0]["app_name_or_uid"] == "APPEXISTING1"
    assert "uid=APPEXISTING1 type=app owner=current-account" in caplog.text


def test_bootstrap_refuses_foreign_name_matched_app_before_sharing(
    tmp_path: Path,
) -> None:
    params = _params_with_admin()
    params.add_app(uid="FOREIGNAPP", title="keeper-manifest-service-admin")
    params.record_owner_cache = {
        ADMIN_UID: SimpleNamespace(owner=True),
        "FOREIGNAPP": SimpleNamespace(owner=False),
    }
    with pytest.raises(CapabilityError, match="owned"):
        bootstrap_ksm_application(
            params=params,
            app_name="keeper-manifest-service-admin",
            admin_record_uid=ADMIN_UID,
            config_out=tmp_path / "foreign-config.json",
        )
    assert FakeKsmCommand.share_calls == []
    assert FakeKsmCommand.add_client_calls == []


def test_bootstrap_refuses_duplicate_name_matched_apps_before_sharing(
    tmp_path: Path,
) -> None:
    params = _params_with_admin()
    params.add_app(uid="FIRSTAPP", title="keeper-manifest-service-admin")
    params.add_app(uid="SECONDAPP", title="keeper-manifest-service-admin")
    params.record_owner_cache = {
        ADMIN_UID: SimpleNamespace(owner=True),
        "FIRSTAPP": SimpleNamespace(owner=True),
        "SECONDAPP": SimpleNamespace(owner=False),
    }
    with pytest.raises(CapabilityError, match="multiple"):
        bootstrap_ksm_application(
            params=params,
            app_name="keeper-manifest-service-admin",
            admin_record_uid=ADMIN_UID,
            config_out=tmp_path / "ambiguous-config.json",
        )
    assert FakeKsmCommand.share_calls == []


def test_bootstrap_refuses_foreign_bus_directory_before_editable_share(
    tmp_path: Path,
) -> None:
    params = _params_with_admin()
    params.add_record(uid="FOREIGNBUS", title="keeper-manifest-agent-bus-directory")
    params.record_owner_cache = {
        ADMIN_UID: SimpleNamespace(owner=True),
        "FOREIGNBUS": SimpleNamespace(owner=False),
    }
    with pytest.raises(CapabilityError, match="owned"):
        bootstrap_ksm_application(
            params=params,
            app_name="keeper-manifest-service-admin",
            admin_record_uid=ADMIN_UID,
            create_bus_directory=True,
            config_out=tmp_path / "foreign-bus-config.json",
        )
    assert not any(call["is_editable"] for call in FakeKsmCommand.share_calls)


def test_bootstrap_refuses_duplicate_bus_directory_titles_before_editable_share(
    tmp_path: Path,
) -> None:
    params = _params_with_admin()
    params.add_record(uid="BUS1", title="keeper-manifest-agent-bus-directory")
    params.add_record(uid="BUS2", title="keeper-manifest-agent-bus-directory")
    params.record_owner_cache = {
        ADMIN_UID: SimpleNamespace(owner=True),
        "BUS1": SimpleNamespace(owner=True),
        "BUS2": SimpleNamespace(owner=False),
    }
    with pytest.raises(CapabilityError, match="multiple"):
        bootstrap_ksm_application(
            params=params,
            app_name="keeper-manifest-service-admin",
            admin_record_uid=ADMIN_UID,
            create_bus_directory=True,
            config_out=tmp_path / "ambiguous-bus-config.json",
        )
    assert not any(call["is_editable"] for call in FakeKsmCommand.share_calls)


def test_bootstrap_returns_app_uid_and_token_redeemed_flags(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """bootstrap_ksm_application result must have app_uid and client_token_redeemed set."""
    params = _params_with_admin()
    _install_admin_ksm(monkeypatch)

    result = bootstrap_ksm_application(
        params=params,
        app_name="keeper-manifest-flag-check",
        admin_record_uid=ADMIN_UID,
        config_out=tmp_path / "flags-config.json",
    )

    assert result.app_uid
    assert result.client_token_redeemed is True


def test_bootstrap_redacts_token(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    params = _params_with_admin()
    _install_admin_ksm(monkeypatch)
    TokenKsmCommand.reset()
    monkeypatch.setattr(bootstrap_module, "KSMCommand", TokenKsmCommand)
    caplog.set_level(logging.DEBUG)

    result = bootstrap_ksm_application(
        params=params,
        app_name="keeper-manifest-service-admin",
        admin_record_uid=ADMIN_UID,
        config_out=tmp_path / "redacted-config.json",
    )
    captured = capsys.readouterr()

    assert result.client_token_redeemed is True
    assert TOKEN not in caplog.text
    assert TOKEN not in captured.out
    assert TOKEN not in captured.err


def test_bootstrap_rejects_whitespace_only_app_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`_validate_inputs` requires a non-empty trimmed application name."""
    params = _params_with_admin()
    _install_admin_ksm(monkeypatch)

    with pytest.raises(CapabilityError) as exc_info:
        bootstrap_ksm_application(
            params=params,
            app_name="   ",
            admin_record_uid=ADMIN_UID,
            config_out=tmp_path / "ws-app.json",
        )
    assert "non-empty" in str(exc_info.value).lower()


def test_bootstrap_rejects_existing_config_when_overwrite_false(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Bootstrap must not overwrite an on-disk KSM config unless asked."""
    params = _params_with_admin()
    _install_admin_ksm(monkeypatch)
    existing = tmp_path / "blocked-config.json"
    existing.write_text('{"pre":"existing"}', encoding="utf-8")

    with pytest.raises(CapabilityError) as exc_info:
        bootstrap_ksm_application(
            params=params,
            app_name="keeper-manifest-service-admin",
            admin_record_uid=ADMIN_UID,
            config_out=existing,
        )
    assert "already exists" in str(exc_info.value).lower()


def test_411_bootstrap_rejects_empty_sdk_response_without_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """411 holdout: empty RecordsModifyResponse + missing record_cache fails closed without retry."""
    import json
    import os

    from keepercommander import api as kc_api
    from keepercommander import utils as kc_utils
    from keepercommander.proto import record_pb2

    params = FakeKeeperParams()
    params.data_key = os.urandom(32)
    params.enterprise_ec_key = None
    params.record_type_cache = {}
    params.forbid_rsa = True
    params.user = "synthetic@example.invalid"
    params.shared_folder_cache = {}
    params.subfolder_record_cache = {}

    monkeypatch.setattr(
        kc_api,
        "communicate_rest",
        lambda _p, _rq, _ep: record_pb2.RecordsModifyResponse().SerializeToString(),
    )
    monkeypatch.setattr(kc_api, "attach_security_data", lambda _p, _rec, ra: ra)

    add_calls: list[str] = []

    class EmptyResponseRecordAdd:
        def execute(self, call_params: Any, **_kwargs: Any) -> str:
            uid = kc_utils.generate_uid()
            add_calls.append(uid)
            ok = kc_api.add_record_v3(
                call_params,
                {
                    "record_uid": uid,
                    "record_key_unencrypted": os.urandom(32),
                    "data_unencrypted": json.dumps(
                        {"type": "login", "title": "app admin login", "fields": [], "custom": []}
                    ),
                    "client_modified_time": 1_700_000_000_000,
                },
            )
            assert ok is True
            return uid

    monkeypatch.setattr(bootstrap_module, "RecordAddCommand", EmptyResponseRecordAdd)

    with pytest.raises(CapabilityError, match="record_cache|readback|uncertain|missing"):
        bootstrap_module._resolve_admin_record(
            params=params,
            app_name="app",
            admin_record_uid=None,
            create_admin_record=True,
            partial={"step": "admin_record"},
        )
    assert len(add_calls) == 1
    assert params.sync_calls == 1


@pytest.mark.parametrize(
    "tamper",
    [
        "missing_record_cache",
        "unowned",
        "missing_owner_entry",
        "in_shared_folder",
        "in_unexpected_subfolder_when_root",
        "missing_from_target_folder",
        "wrong_folder_when_targeted",
        "mismatched_embedded_uid",
        "wrong_type",
        "wrong_title",
    ],
)
def test_411_bootstrap_create_record_readback_rejects_bad_state(
    monkeypatch: pytest.MonkeyPatch,
    tamper: str,
) -> None:
    """411 holdout: _create_record requires exact cache entry, ownership, folder, type, title."""
    import json

    target_folder = "USERFOLDERUID000000001"
    other_folder = "OTHERFOLDERUID00000002"
    shared_folder = "SHAREDFOLDERUID0000003"
    created_uid = "CREATEDRECUID000000001"

    use_target_folder = tamper in {"missing_from_target_folder", "wrong_folder_when_targeted"}
    params = SimpleNamespace(
        record_cache={},
        record_owner_cache={},
        folder_cache={
            target_folder: SimpleNamespace(type="user_folder", parent_uid=None),
            other_folder: SimpleNamespace(type="user_folder", parent_uid=None),
            shared_folder: SimpleNamespace(type="shared_folder", parent_uid=None),
        },
        shared_folder_cache={shared_folder: {"records": []}},
        subfolder_record_cache={},
    )
    sync_calls: list[int] = []
    monkeypatch.setattr(
        bootstrap_module,
        "commander_api",
        SimpleNamespace(sync_down=lambda _p: sync_calls.append(1)),
    )
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    class FakeAdd:
        def execute(self, p: Any, **kwargs: Any) -> str:
            data = json.loads(kwargs["data"])
            if tamper == "wrong_type":
                data["type"] = "encryptedNotes"
            elif tamper == "wrong_title":
                data["title"] = "wrong-title"
            if tamper != "missing_record_cache":
                embedded_uid = (
                    "DIFFERENTRECUID0000009" if tamper == "mismatched_embedded_uid" else created_uid
                )
                p.record_cache[created_uid] = {
                    "record_uid": embedded_uid,
                    "version": 3,
                    "data_unencrypted": json.dumps(data),
                }
            if tamper == "unowned":
                p.record_owner_cache[created_uid] = SimpleNamespace(owner=False)
            elif tamper != "missing_owner_entry":
                p.record_owner_cache[created_uid] = SimpleNamespace(owner=True)

            if tamper == "in_shared_folder":
                p.shared_folder_cache[shared_folder] = {"records": [{"record_uid": created_uid}]}
            elif tamper == "in_unexpected_subfolder_when_root":
                p.subfolder_record_cache[other_folder] = {created_uid}
            elif tamper == "missing_from_target_folder":
                p.subfolder_record_cache[target_folder] = set()
            elif tamper == "wrong_folder_when_targeted":
                p.subfolder_record_cache[other_folder] = {created_uid}
            elif use_target_folder:
                p.subfolder_record_cache[target_folder] = {created_uid}
            return created_uid

    monkeypatch.setattr(bootstrap_module, "RecordAddCommand", FakeAdd)

    with pytest.raises(CapabilityError):
        bootstrap_module._create_record(
            params=params,
            record_data={"type": "login", "title": "expected-boot", "fields": [], "custom": []},
            partial={"step": "admin_record"},
            folder_uid=target_folder if use_target_folder else None,
        )
    assert len(sync_calls) == 1


def test_411_bootstrap_create_record_accepts_verified_root_and_personal_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """411 positive control: verified exact readback succeeds for root and owned user folder."""
    target_folder = "USERFOLDERUID000000001"
    created_uid = "CREATEDRECUID000000002"
    for folder_arg in (None, target_folder):
        params = SimpleNamespace(
            record_cache={},
            record_owner_cache={},
            folder_cache={target_folder: SimpleNamespace(type="user_folder", parent_uid=None)},
            shared_folder_cache={},
            subfolder_record_cache={},
        )
        monkeypatch.setattr(
            bootstrap_module,
            "commander_api",
            SimpleNamespace(sync_down=lambda _p: None),
        )
        from keeper_manifest.providers import _commander_facade

        monkeypatch.setattr(
            _commander_facade,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )

        class FakeAdd:
            def execute(self, p: Any, **kwargs: Any) -> str:
                p.record_cache[created_uid] = {
                    "record_uid": created_uid,
                    "version": 3,
                    "data_unencrypted": kwargs["data"],
                }
                p.record_owner_cache[created_uid] = SimpleNamespace(owner=True)
                p.subfolder_record_cache[folder_arg or ""] = {created_uid}
                return created_uid

        monkeypatch.setattr(bootstrap_module, "RecordAddCommand", FakeAdd)
        assert (
            bootstrap_module._create_record(
                params=params,
                record_data={"type": "login", "title": "verified-boot", "fields": [], "custom": []},
                partial={},
                folder_uid=folder_arg,
            )
            == created_uid
        )
