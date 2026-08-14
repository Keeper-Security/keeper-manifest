"""Coverage for the tenant-wide rotation schedule listing quick win.

All tests are offline: the PAM router primitive
(``router_get_rotation_schedules``) and proto/utils modules are replaced by
fakes that record/return canned data. No network, no live Commander session.
"""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins import rotation as rotation_mixin
from keeper_manifest.providers.mock import MockProvider


class _Provider(rotation_mixin._RotationMixin):
    def __init__(self, params: object) -> None:
        self._params = params

    def _get_keeper_params(self) -> object:
        return self._params


class _Schedule:
    def __init__(
        self,
        *,
        record_uid: bytes,
        configuration_uid: bytes | None = None,
        controller_uid: bytes | None = None,
        schedule_data: list[str] | None = None,
        no_schedule: bool = False,
    ) -> None:
        self.recordUid = record_uid
        self.configurationUid = configuration_uid
        self.controllerUid = controller_uid
        self.scheduleData = schedule_data or []
        self.noSchedule = no_schedule


def _install_router(
    monkeypatch: pytest.MonkeyPatch,
    *,
    schedules: list[_Schedule] | None = None,
    raises: Exception | None = None,
) -> dict[str, Any]:
    calls: dict[str, Any] = {}

    class _FakeRequest:
        pass

    def _router_get_rotation_schedules(params: object, request: object) -> object:
        calls["params"] = params
        calls["request"] = request
        if raises is not None:
            raise raises
        return type("_Resp", (), {"schedules": list(schedules or [])})()

    fake_router = type(
        "_RouterHelper",
        (),
        {"router_get_rotation_schedules": staticmethod(_router_get_rotation_schedules)},
    )
    fake_pam_pb2 = type("_PamPb2", (), {"PAMGenericUidsRequest": _FakeRequest})
    fake_utils = type(
        "_Utils",
        (),
        {
            "base64_url_encode": staticmethod(
                lambda raw: raw.decode() if isinstance(raw, bytes) else str(raw)
            )
        },
    )

    modules = {
        "keepercommander.commands.pam.router_helper": fake_router,
        "keepercommander.proto.pam_pb2": fake_pam_pb2,
        "keepercommander.utils": fake_utils,
    }

    def _fake_import(name: str) -> Any:
        if name in modules:
            return modules[name]
        raise ImportError(name)

    monkeypatch.setattr(rotation_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(rotation_mixin.importlib, "import_module", _fake_import)
    return calls


def test_discover_rotation_schedules_lists_all_records(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install_router(
        monkeypatch,
        schedules=[
            _Schedule(
                record_uid=b"REC1",
                configuration_uid=b"CFG1",
                controller_uid=b"GW1",
                schedule_data=["cron.0 2 * * *"],
            ),
            _Schedule(record_uid=b"REC2", no_schedule=True),
            _Schedule(record_uid=b""),  # dropped: empty record uid
        ],
    )

    result = _Provider("PARAMS").discover_rotation_schedules(manifest_source=None)

    assert calls["params"] == "PARAMS"
    assert set(result) == {"REC1", "REC2"}
    assert result["REC1"] == {
        "record_uid_ref": "REC1",
        "configuration_uid": "CFG1",
        "controller_uid": "GW1",
        "schedule_data": ["cron.0 2 * * *"],
        "no_schedule": False,
    }
    assert result["REC2"]["no_schedule"] is True
    assert result["REC2"]["configuration_uid"] is None


def test_discover_rotation_schedules_empty_response(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_router(monkeypatch, schedules=[])
    assert _Provider("PARAMS").discover_rotation_schedules(manifest_source=None) == {}


def test_discover_rotation_schedules_router_failure_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_router(monkeypatch, raises=RuntimeError("router offline"))
    with pytest.raises(CapabilityError, match="rotation schedule listing failed"):
        _Provider("PARAMS").discover_rotation_schedules(manifest_source=None)


def test_discover_rotation_schedules_import_error_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rotation_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)

    def _fail(name: str) -> Any:
        raise ImportError(name)

    monkeypatch.setattr(rotation_mixin.importlib, "import_module", _fail)
    with pytest.raises(CapabilityError, match="rotation schedule listing is unavailable"):
        _Provider("PARAMS").discover_rotation_schedules(manifest_source=None)


def test_mock_discover_rotation_schedules_is_empty() -> None:
    assert MockProvider().discover_rotation_schedules(manifest_source=None) == {}
