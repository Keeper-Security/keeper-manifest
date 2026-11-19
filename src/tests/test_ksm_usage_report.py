"""Offline coverage for ``keeper-manifest report ksm-usage``."""

from __future__ import annotations

import importlib
import json
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli._report.ksm_usage import render_ksm_usage_table, run_ksm_usage_report
from keeper_manifest.cli.main import EXIT_GENERIC
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import KsmMockProvider

cli_main_module = importlib.import_module("keeper_manifest.cli.main")

MANIFEST_NAME = "ksm-usage"
API_APP_UID = "AaBbCcDdEeFfGgHhIiJjKk"
WORKER_APP_UID = "ZzYyXxWwVvUuTtSsRrQqPp"


def _run(args: list[str]):
    return CliRunner().invoke(main, args, catch_exceptions=False)


def _seeded_provider() -> KsmMockProvider:
    provider = KsmMockProvider(MANIFEST_NAME)
    provider.seed_ksm_state(
        {
            "apps": [
                {
                    "uid_ref": "app.api",
                    "name": "API Service",
                    "keeper_uid": API_APP_UID,
                },
                {
                    "uid_ref": "app.worker",
                    "name": "Worker Service",
                    "keeper_uid": WORKER_APP_UID,
                },
            ],
            "tokens": [],
            "record_shares": [
                {
                    "app_uid_ref": "keeper-ksm:apps:app.api",
                    "record_uid_ref": "keeper-vault:records:record.db",
                    "editable": True,
                },
                {
                    "app_uid_ref": "keeper-ksm:apps:app.api",
                    "record_uid_ref": "keeper-vault:records:record.cache",
                    "editable": False,
                },
                {
                    "app_uid_ref": "keeper-ksm:apps:app.worker",
                    "record_uid_ref": "keeper-vault:records:record.queue",
                    "editable": False,
                },
            ],
            "config_outputs": [],
        }
    )
    return provider


def _install_provider(monkeypatch: pytest.MonkeyPatch, provider: KsmMockProvider) -> None:
    monkeypatch.setattr(cli_main_module, "KsmMockProvider", lambda _manifest_name: provider)


def test_ksm_usage_empty_mock_state_renders_empty_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Force mock even when operator shell exports KEEPER_MANIFEST_PROVIDER.
    monkeypatch.setenv("KEEPER_MANIFEST_PROVIDER", "mock")
    result = _run(["--provider", "mock", "report", "ksm-usage"])

    assert result.exit_code == 0, result.output
    assert "KSM Usage" in result.output
    assert "Application" in result.output
    assert "0 apps, 0 keys" in result.output


def test_ksm_usage_table_shows_apps_and_key_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_provider(monkeypatch, _seeded_provider())

    result = _run(["--provider", "mock", "report", "ksm-usage"])

    assert result.exit_code == 0, result.output
    assert "2 apps, 3 keys" in result.output
    api_line = next(line for line in result.output.splitlines() if "API Service" in line)
    worker_line = next(line for line in result.output.splitlines() if "Worker Service" in line)
    assert "2" in api_line
    assert "1" in worker_line


def test_ksm_usage_json_flag_emits_apps_and_total_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_provider(monkeypatch, _seeded_provider())

    result = _run(["--provider", "mock", "report", "ksm-usage", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert set(payload) >= {"apps", "total_keys"}
    assert payload["total_keys"] == 3
    assert [app["name"] for app in payload["apps"]] == ["API Service", "Worker Service"]


def test_ksm_usage_sanitize_uids_fingerprints_app_uids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_provider(monkeypatch, _seeded_provider())
    monkeypatch.setenv("KEEPER_MANIFEST_PROVIDER", "mock")

    result = _run(["--provider", "mock", "report", "ksm-usage", "--json", "--sanitize-uids"])

    assert result.exit_code == 0, result.output
    assert API_APP_UID not in result.output
    assert WORKER_APP_UID not in result.output
    payload = json.loads(result.output)
    assert all(app["app_uid"].startswith("<uid:") for app in payload["apps"])


def test_ksm_usage_commander_ksm_unavailable_returns_empty_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run_keeper_batch(_argv: list[str], **_kwargs: Any) -> str:
        raise CapabilityError(
            reason="Commander KSM discovery unavailable",
            next_action="configure Commander before live KSM usage discovery",
        )

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )

    result = _run(["--provider", "commander", "report", "ksm-usage", "--json"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == {
        "apps": [],
        "total_keys": 0,
        "warning": "ksm_unavailable",
    }


def test_ksm_usage_unexpected_commander_error_exits_generic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run_keeper_batch(_argv: list[str], **_kwargs: Any) -> str:
        raise RuntimeError("Commander transport broke")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )

    result = _run(["--provider", "commander", "report", "ksm-usage"])

    assert result.exit_code == EXIT_GENERIC, result.output
    assert "unexpected Commander error" in result.output
    assert "Commander transport broke" in result.output


def test_ksm_usage_quiet_json_fingerprints_app_uids_and_exits_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """keeper-manifest report ksm-usage --quiet --json → exit 0, fingerprinted app_uid values."""
    _install_provider(monkeypatch, _seeded_provider())

    result = _run(["report", "ksm-usage", "--quiet", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert set(payload) >= {"apps", "total_keys"}
    # All app_uid values must be fingerprinted, not raw UIDs
    for app in payload["apps"]:
        uid = app.get("app_uid")
        assert uid is None or uid.startswith("<uid:"), f"app_uid not fingerprinted: {uid}"
    # Raw UIDs must not appear in output
    assert API_APP_UID not in result.output
    assert WORKER_APP_UID not in result.output
    # Table must be suppressed when --quiet is set with --json
    assert "KSM Usage" not in result.output


def test_run_ksm_usage_report_empty_state_full_envelope() -> None:
    class EmptyKsmProvider:
        def discover_ksm_state(self) -> dict[str, Any]:
            return {"apps": [], "record_shares": [], "tokens": []}

    payload = run_ksm_usage_report(provider=EmptyKsmProvider())
    assert payload["keeper_manifest_report_version"] == 1
    assert payload["command"] == "ksm-usage"
    assert payload["apps"] == []
    assert payload["total_keys"] == 0
    assert set(payload["meta"].keys()) >= {"source", "sanitize_uids"}
    assert payload["meta"]["source"] == "mock"


def test_run_ksm_usage_report_discover_ksm_apps_counts_keys() -> None:
    class AppsProvider:
        def discover_ksm_apps(self) -> list[dict[str, Any]]:
            return [
                {"name": "Alpha", "app_uid": "uid-a", "keys": ["k1", "k2"]},
                {"title": "Beta", "uid": "uid-b", "record_count": 4},
            ]

    payload = run_ksm_usage_report(provider=AppsProvider())
    assert len(payload["apps"]) == 2
    assert payload["total_keys"] == 6
    names = sorted(app["name"] for app in payload["apps"])
    assert names == ["Alpha", "Beta"]


def test_run_ksm_usage_report_provider_without_discovery_raises() -> None:
    with pytest.raises(CapabilityError, match="does not expose KSM app discovery"):
        run_ksm_usage_report(provider=object())


def test_run_ksm_usage_report_discover_ksm_apps_non_list_raises() -> None:
    class BadAppsProvider:
        def discover_ksm_apps(self) -> str:
            return "not-a-list"

    with pytest.raises(CapabilityError, match="non-list app rows"):
        run_ksm_usage_report(provider=BadAppsProvider())


def test_run_ksm_usage_report_discover_ksm_state_non_mapping_raises() -> None:
    class BadStateProvider:
        def discover_ksm_state(self) -> list[Any]:
            return []

    with pytest.raises(CapabilityError, match="non-object state"):
        run_ksm_usage_report(provider=BadStateProvider())


def test_run_ksm_usage_commander_non_json_returns_unavailable_envelope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commander path maps discovery CapabilityError (incl. bad JSON) to empty warning."""

    def fake_run_keeper_batch(_argv: list[str], **_kwargs: Any) -> str:
        return "%%% no json anywhere"

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )
    payload = run_ksm_usage_report(provider=None)
    assert payload == {
        "apps": [],
        "total_keys": 0,
        "warning": "ksm_unavailable",
    }


def test_run_ksm_usage_report_uses_app_inventory_not_usage_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run_keeper_batch(argv: list[str], **_kwargs: Any) -> str:
        calls.append(argv)
        return json.dumps([{"app_uid": "APP", "title": "Inventory app", "records": 7}])

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )
    payload = run_ksm_usage_report(provider=None)
    assert calls == [["secrets-manager", "app", "list", "--format", "json"]]
    assert payload["meta"]["source"] == "commander:app-list"
    assert payload["total_keys"] == 7
    assert len(payload["apps"]) == 1
    assert payload["apps"][0]["app_uid"] == "APP"
    assert payload["apps"][0]["owner"] is None
    assert "owner" in payload["apps"][0]["unknown_fields"]


def test_render_ksm_usage_table_shows_apps_and_footer_totals() -> None:
    text = render_ksm_usage_table(
        {
            "apps": [
                {
                    "name": "Svc One",
                    "app_uid": "u1",
                    "key_count": 2,
                    "last_access_at": "2026-01-01T00:00:00Z",
                }
            ],
            "total_keys": 2,
        }
    )
    assert "KSM Usage" in text
    assert "Svc One" in text
    assert "1 apps, 2 keys" in text


def test_apps_from_commander_list_input() -> None:
    """_apps_from_commander handles list JSON from Commander."""
    import json

    from keeper_manifest.cli._report.ksm_usage import _apps_from_commander

    raw = json.dumps([{"uid": "app1", "name": "TestApp", "client_count": 2}])
    apps = _apps_from_commander(raw)
    assert len(apps) == 1
    assert apps[0]["name"] == "TestApp"


def test_apps_from_commander_dict_input() -> None:
    """_apps_from_commander handles dict JSON with 'applications' key."""
    import json

    from keeper_manifest.cli._report.ksm_usage import _apps_from_commander

    raw = json.dumps({"applications": [{"uid": "app2", "name": "App2"}]})
    apps = _apps_from_commander(raw)
    assert len(apps) == 1


def test_apps_from_commander_raises_on_non_json() -> None:
    """_apps_from_commander raises CapabilityError on non-JSON input."""
    import pytest

    from keeper_manifest.cli._report.ksm_usage import _apps_from_commander
    from keeper_manifest.core.errors import CapabilityError

    with pytest.raises(CapabilityError):
        _apps_from_commander("not json at all")


def test_first_list_value_returns_first_match() -> None:
    """_first_list_value returns first matching key's list value."""
    from keeper_manifest.cli._report.ksm_usage import _first_list_value

    data = {"items": ["a", "b"], "rows": ["c"]}
    result = _first_list_value(data, ("applications", "items", "rows"))
    assert result == ["a", "b"]


def test_first_list_value_returns_none_when_no_match() -> None:
    """_first_list_value returns None when no key matches."""
    from keeper_manifest.cli._report.ksm_usage import _first_list_value

    data = {"other": "not a list"}
    result = _first_list_value(data, ("applications", "apps"))
    assert result is None


def test_km09_commander_app_list_without_record_counts_reports_unknown_not_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-09: secrets-manager app list rows with client_count only must not invent 0 keys."""
    raw_rows = [
        {"app_uid": "APP_ONE", "title": "Prod App", "client_count": 3},
        {"app_uid": "APP_TWO", "title": "Stage App", "count": 1},
    ]
    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        lambda _argv, **_kw: json.dumps(raw_rows),
    )

    payload = run_ksm_usage_report(provider=None)
    assert payload["total_keys"] is None
    assert payload["meta"]["total_keys_known"] is False
    for app in payload["apps"]:
        assert app["key_count"] is None
        assert app["key_count_known"] is False
        assert "key_count" in app["unknown_fields"]

    rendered = render_ksm_usage_table(payload)
    assert "unknown" in rendered.lower()
    assert "2 apps, unknown keys" in rendered
    assert "2 apps, 0 keys" not in rendered


def test_km09_inprocess_summary_partial_detail_keeps_app_and_summary_share_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-09: GetApplicationsSummaryResponse app missing from GetAppInfoResponse stays visible with summary share count."""
    import types

    from keeper_manifest.cli._report import ksm_usage as ku_mod

    class FakeAppSummary:
        def __init__(self, app_record_uid: bytes, record_shares: int, client_count: int) -> None:
            self.appRecordUid = app_record_uid
            self.folderRecords = 0
            self.recordShares = record_shares
            self.clientCount = client_count
            self.lastAccess = 0

    class FakeSummaryResp:
        applicationSummary = [FakeAppSummary(b"\x01" * 16, record_shares=3, client_count=1)]

    class FakeAppInfoResp:
        appInfo = []  # Partial detail failure: app missing from GetAppInfoResponse

    class FakeApi:
        @staticmethod
        def communicate_rest(_params: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
            if "get_applications_summary" in endpoint:
                return FakeSummaryResp()
            return FakeAppInfoResp()

    class FakeUtils:
        @staticmethod
        def base64_url_encode(_b: bytes) -> str:
            return "AppUidSummaryOnly00001"

        @staticmethod
        def base64_url_decode(_s: str) -> bytes:
            return b"\x01" * 16

    fake_params = types.SimpleNamespace(record_cache={})
    fake_provider = types.SimpleNamespace(_get_keeper_params=lambda: fake_params)
    fake_kc = types.ModuleType("keepercommander")
    fake_kc.api = FakeApi  # type: ignore[attr-defined]
    fake_kc.utils = FakeUtils  # type: ignore[attr-defined]
    fake_vault = types.ModuleType("keepercommander.vault")
    fake_proto = types.ModuleType("keepercommander.proto.APIRequest_pb2")
    fake_proto.GetApplicationsSummaryResponse = FakeSummaryResp  # type: ignore[attr-defined]
    fake_proto.GetAppInfoRequest = lambda: types.SimpleNamespace(appRecordUid=[])  # type: ignore[attr-defined]
    fake_proto.GetAppInfoResponse = FakeAppInfoResp  # type: ignore[attr-defined]

    monkeypatch.setitem(__import__("sys").modules, "keepercommander", fake_kc)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.api", FakeApi)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.utils", FakeUtils)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.vault", fake_vault)
    monkeypatch.setitem(
        __import__("sys").modules, "keepercommander.proto.APIRequest_pb2", fake_proto
    )

    apps = ku_mod._collect_ksm_apps_in_process(fake_provider)
    assert len(apps) == 1
    assert apps[0]["app_uid"] == "AppUidSummaryOnly00001"
    assert apps[0]["key_count"] == 3
    assert apps[0]["key_count_known"] is False


def test_km13_ksm_usage_report_observation_distinguishes_verified_empty_vs_partial_detail_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-13: KSM usage report attaches meta.observation with verified_empty=True on genuine empty and partial on RPC degradation."""
    import types

    # 1. Genuine empty state -> status="complete", verified_empty=True.
    class EmptyKsmProvider:
        def discover_ksm_state(self) -> dict[str, Any]:
            return {"apps": [], "record_shares": [], "tokens": []}

    empty_payload = run_ksm_usage_report(provider=EmptyKsmProvider())
    obs_empty = empty_payload["meta"].get("observation")
    assert isinstance(obs_empty, dict), "meta.observation missing from ksm-usage report"
    assert obs_empty["status"] == "complete"
    assert obs_empty["verified_empty"] is True
    assert empty_payload["meta"]["source"] == "mock"

    # 2. In-process summary succeeds with 1 app, but vault/get_app_info RPC raises -> keeps summary row with status="partial", verified_empty=False!
    class FakeAppSummary:
        appRecordUid = b"\x02" * 16
        folderRecords = 0
        folderShares = 0
        recordShares = 2
        clientCount = 1
        lastAccess = 0

    class FakeSummaryResp:
        applicationSummary = [FakeAppSummary()]

    class FakeApi:
        @staticmethod
        def communicate_rest(_params: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
            if "get_applications_summary" in endpoint:
                return FakeSummaryResp()
            raise RuntimeError("get_app_info RPC timed out")

    class FakeUtils:
        @staticmethod
        def base64_url_encode(_b: bytes) -> str:
            return "AppUidPartialRpc000001"

        @staticmethod
        def base64_url_decode(_s: str) -> bytes:
            return b"\x02" * 16

    fake_params = types.SimpleNamespace(record_cache={})

    class FakeLiveProvider:
        __module__ = "keeper_manifest.providers.commander_cli"

        def _get_keeper_params(self) -> Any:
            return fake_params

    fake_kc = types.ModuleType("keepercommander")
    fake_kc.api = FakeApi  # type: ignore[attr-defined]
    fake_kc.utils = FakeUtils  # type: ignore[attr-defined]
    fake_vault = types.ModuleType("keepercommander.vault")
    fake_proto = types.ModuleType("keepercommander.proto.APIRequest_pb2")
    fake_proto.GetApplicationsSummaryResponse = FakeSummaryResp  # type: ignore[attr-defined]
    fake_proto.GetAppInfoRequest = lambda: types.SimpleNamespace(appRecordUid=[])  # type: ignore[attr-defined]
    fake_proto.GetAppInfoResponse = object  # type: ignore[attr-defined]

    monkeypatch.setitem(__import__("sys").modules, "keepercommander", fake_kc)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.api", FakeApi)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.utils", FakeUtils)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.vault", fake_vault)
    monkeypatch.setitem(
        __import__("sys").modules, "keepercommander.proto.APIRequest_pb2", fake_proto
    )

    partial_payload = run_ksm_usage_report(provider=FakeLiveProvider())
    assert len(partial_payload["apps"]) == 1
    assert partial_payload["apps"][0]["app_uid"] == "AppUidPartialRpc000001"
    assert partial_payload["apps"][0]["key_count_known"] is False
    assert partial_payload["total_keys"] is None
    obs_partial = partial_payload["meta"].get("observation")
    assert isinstance(obs_partial, dict)
    assert obs_partial["status"] == "partial"
    assert obs_partial["verified_empty"] is False
    assert "vault/get_app_info" in obs_partial["degraded_sources"]


def test_km13_r2_ksm_usage_error_envelopes_malformed_rows_and_inprocess_omitted_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2A-OBS-04: KSM usage refuses complete/verified_empty on error envelopes, malformed rows, None summary RPC, and omitted get_app_info details."""
    import types

    # 1. CLI error envelope {"apps": [], "error": "denied"} -> failed, verified_empty=False.
    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        lambda _argv, **_kw: '{"apps":[],"error":"denied"}',
    )
    cli_err = run_ksm_usage_report(provider=None)
    assert cli_err["meta"]["observation"]["status"] == "failed"
    assert cli_err["meta"]["observation"]["verified_empty"] is False

    # 2. Provider error envelope {"error": "denied"} -> failed, verified_empty=False.
    prov_err = run_ksm_usage_report(
        provider=types.SimpleNamespace(discover_ksm_state=lambda: {"error": "denied"})
    )
    assert prov_err["meta"]["observation"]["status"] == "failed"
    assert prov_err["meta"]["observation"]["verified_empty"] is False

    # 3. Provider partial error envelope {"apps": [{"uid": "app-a", "name": "A"}], "error": "second page denied"} -> keeps row, partial, verified_empty=False.
    prov_part = run_ksm_usage_report(
        provider=types.SimpleNamespace(
            discover_ksm_state=lambda: {
                "apps": [{"uid": "app-a", "name": "A"}],
                "error": "second page denied",
            }
        )
    )
    assert len(prov_part["apps"]) == 1
    assert prov_part["meta"]["observation"]["status"] == "partial"
    assert prov_part["meta"]["observation"]["verified_empty"] is False

    # 4. Provider malformed rows ["bad-row"] -> failed, verified_empty=False.
    prov_mal = run_ksm_usage_report(
        provider=types.SimpleNamespace(discover_ksm_apps=lambda: ["bad-row"])
    )
    assert prov_mal["apps"] == []
    assert prov_mal["meta"]["observation"]["status"] == "failed"
    assert prov_mal["meta"]["observation"]["verified_empty"] is False

    # 5. In-process None summary response & omitted appInfo details -> degraded, never complete!
    class FakeSummaryItem:
        appRecordUid = b"\x05" * 16
        folderRecords = 0
        folderShares = 0
        recordShares = 1
        clientCount = 1
        lastAccess = 0

    mode = ["missing_summary"]

    class FakeApi:
        @staticmethod
        def communicate_rest(_params: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
            if "get_applications_summary" in endpoint:
                if mode[0] == "missing_summary":
                    return None
                return types.SimpleNamespace(applicationSummary=[FakeSummaryItem()])
            return types.SimpleNamespace(appInfo=[])

    class FakeUtils:
        @staticmethod
        def base64_url_encode(_b: bytes) -> str:
            return "AppOmittedDetail000001"

        @staticmethod
        def base64_url_decode(_s: str) -> bytes:
            return b"\x05" * 16

    fake_params = types.SimpleNamespace(record_cache={})

    class FakeLiveProvider:
        __module__ = "keeper_manifest.providers.commander_cli"

        def _get_keeper_params(self) -> Any:
            return fake_params

    fake_kc = types.ModuleType("keepercommander")
    fake_kc.api = FakeApi  # type: ignore[attr-defined]
    fake_kc.utils = FakeUtils  # type: ignore[attr-defined]
    fake_vault = types.ModuleType("keepercommander.vault")
    fake_proto = types.ModuleType("keepercommander.proto.APIRequest_pb2")
    fake_proto.GetApplicationsSummaryResponse = object  # type: ignore[attr-defined]
    fake_proto.GetAppInfoRequest = lambda: types.SimpleNamespace(appRecordUid=[])  # type: ignore[attr-defined]
    fake_proto.GetAppInfoResponse = object  # type: ignore[attr-defined]

    monkeypatch.setitem(__import__("sys").modules, "keepercommander", fake_kc)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.api", FakeApi)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.utils", FakeUtils)
    monkeypatch.setitem(__import__("sys").modules, "keepercommander.vault", fake_vault)
    monkeypatch.setitem(
        __import__("sys").modules, "keepercommander.proto.APIRequest_pb2", fake_proto
    )

    miss_sum = run_ksm_usage_report(provider=FakeLiveProvider())
    assert miss_sum["meta"]["observation"]["status"] == "failed"
    assert miss_sum["meta"]["observation"]["verified_empty"] is False

    mode[0] = "omitted_details"
    omitted_det = run_ksm_usage_report(provider=FakeLiveProvider())
    assert len(omitted_det["apps"]) == 1
    assert omitted_det["apps"][0]["key_count_known"] is False
    assert omitted_det["meta"]["observation"]["status"] == "partial"
    assert omitted_det["meta"]["observation"]["verified_empty"] is False
    assert "vault/get_app_info" in omitted_det["meta"]["observation"]["degraded_sources"]


@pytest.mark.parametrize("apps", [None, []])
def test_r3_retained_provider_null_apps_and_true_empty(apps: Any) -> None:
    from types import SimpleNamespace

    payload = run_ksm_usage_report(
        provider=SimpleNamespace(discover_ksm_state=lambda: {"apps": apps})
    )
    observation = payload["meta"]["observation"]
    assert payload["apps"] == []
    assert observation["status"] == ("failed" if apps is None else "complete")
    assert observation["verified_empty"] is (apps is not None)


@pytest.mark.parametrize("summary_kind", ["null", "empty", "protobuf", "cached_partial"])
def test_r3_retained_inprocess_null_summary_and_protobuf_controls(
    monkeypatch: pytest.MonkeyPatch, summary_kind: str
) -> None:
    from types import SimpleNamespace

    from keepercommander import api
    from keepercommander.proto import APIRequest_pb2

    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    cache = {"sentinel": {}}
    if summary_kind == "cached_partial":
        cache[API_APP_UID] = {
            "version": 5,
            "data_unencrypted": json.dumps({"type": "app", "title": "Cached app"}),
            "shares": {"user_permissions": []},
        }
    params = SimpleNamespace(record_cache=cache)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())

    def rest(_params: Any, _request: Any, endpoint: str, **_kw: Any) -> Any:
        if endpoint == "vault/get_applications_summary":
            if summary_kind in ("null", "cached_partial"):
                return SimpleNamespace(applicationSummary=None)
            return (
                SimpleNamespace(applicationSummary=[])
                if summary_kind == "empty"
                else APIRequest_pb2.GetApplicationsSummaryResponse()
            )
        if endpoint == "vault/get_app_info" and summary_kind == "cached_partial":
            return APIRequest_pb2.GetAppInfoResponse()
        raise AssertionError(f"Unexpected offline REST endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", rest)
    payload = run_ksm_usage_report(provider=provider)
    observation = payload["meta"]["observation"]
    expected = {
        "null": "failed",
        "cached_partial": "partial",
        "empty": "complete",
        "protobuf": "complete",
    }[summary_kind]
    assert observation["status"] == expected
    assert observation["verified_empty"] is (expected == "complete")
    if summary_kind == "cached_partial":
        assert len(payload["apps"]) == 1
        assert payload["apps"][0]["key_count_known"] is False
        assert "vault/get_applications_summary" in observation["degraded_sources"]


@pytest.mark.parametrize("cached", [False, True])
@pytest.mark.parametrize(
    "case",
    [
        "none",
        "missing",
        "null_uid",
        "empty_bytes",
        "blank_text",
        "numeric_uid",
        "boolean_uid",
        "list_uid",
        "mapping_uid",
        "bad_count",
        "nan_count",
        "boolean_count",
        "negative_count",
        "huge_count",
        "huge_timestamp",
        "mixed",
        "protobuf",
        "protobuf_complete",
        "empty",
        "binary_whitespace",
    ],
)
def test_r4_retained_ksm_summary_rows_degrade_without_losing_cached_apps(
    monkeypatch: pytest.MonkeyPatch, cached: bool, case: str
) -> None:
    from types import SimpleNamespace

    from keepercommander import api, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import APIRequest_pb2

    from keeper_manifest.cli._report import ksm_usage
    from keeper_manifest.core.redact import redact
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    raw_apps: list[dict[str, Any]] = []
    prepare_rows = ksm_usage.prepare_report_rows

    def capture_rows(rows: list[dict[str, Any]], **kwargs: Any) -> list[dict[str, Any]]:
        raw_apps.extend(dict(row) for row in rows)
        return prepare_rows(rows, **kwargs)

    monkeypatch.setattr(ksm_usage, "prepare_report_rows", capture_rows)
    cached_uid = b"\x33" * 16
    app_uid = b"\x44" * 16
    text_uid = utils.base64_url_encode(cached_uid)
    params = KeeperParams()
    params.record_cache = {"sentinel": {}}
    if cached:
        params.record_cache[text_uid] = {
            "version": 5,
            "data_unencrypted": json.dumps({"type": "app", "title": "Cached app"}),
            "shares": {"user_permissions": [{"owner": True, "username": "offline"}]},
        }
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    bad = {
        "none": None,
        "missing": SimpleNamespace(),
        "null_uid": SimpleNamespace(appRecordUid=None),
        "empty_bytes": SimpleNamespace(appRecordUid=b""),
        "blank_text": SimpleNamespace(appRecordUid=" \t"),
        "numeric_uid": SimpleNamespace(appRecordUid=123),
        "boolean_uid": SimpleNamespace(appRecordUid=True),
        "list_uid": SimpleNamespace(appRecordUid=[]),
        "mapping_uid": SimpleNamespace(appRecordUid={"bad": 1}),
        "bad_count": SimpleNamespace(appRecordUid=app_uid, recordShares="bad"),
        "nan_count": SimpleNamespace(appRecordUid=app_uid, clientCount=float("nan")),
        "boolean_count": SimpleNamespace(appRecordUid=app_uid, folderRecords=True),
        "negative_count": SimpleNamespace(appRecordUid=app_uid, recordShares=-1),
        "huge_count": SimpleNamespace(appRecordUid=app_uid, folderShares=2**80),
        "huge_timestamp": SimpleNamespace(appRecordUid=app_uid, lastAccess=2**80),
        "mixed": None,
    }.get(case)
    calls: list[str] = []

    def rest(_params: Any, request: Any, endpoint: str, **_kw: Any) -> Any:
        calls.append(endpoint)
        if endpoint == "vault/get_applications_summary":
            response = APIRequest_pb2.GetApplicationsSummaryResponse()
            if case in ("protobuf", "protobuf_complete", "mixed", "binary_whitespace"):
                entry = response.applicationSummary.add()
                entry.appRecordUid = b" " * 16 if case == "binary_whitespace" else app_uid
            if case in ("protobuf", "protobuf_complete", "empty", "binary_whitespace"):
                return response
            valid = list(response.applicationSummary) if case == "mixed" else []
            return SimpleNamespace(applicationSummary=[bad, *valid])
        if endpoint == "vault/get_app_info":
            # Missing detail rows intentionally keep cached/summary inventory counts unknown.
            response = APIRequest_pb2.GetAppInfoResponse()
            if case == "protobuf_complete":
                for uid in request.appRecordUid:
                    response.appInfo.add().appRecordUid = uid
            return response
        if endpoint == "vault/get_records_details":
            return _kw["rs_type"]()
        raise AssertionError(f"Unexpected offline REST endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", rest)
    payload = run_ksm_usage_report(provider=provider)
    observation = payload["meta"]["observation"]
    expected_uids = {text_uid} if cached else set()
    if case in ("mixed", "protobuf", "protobuf_complete"):
        expected_uids.add(utils.base64_url_encode(app_uid))
    elif case == "binary_whitespace":
        expected_uids.add(utils.base64_url_encode(b" " * 16))
    # Prove exact inventory identities before the existing display redactor
    # masks the base32-looking synthetic summary UID, then check rendered rows.
    assert {app["app_uid"] for app in raw_apps} == expected_uids
    assert {app["app_uid"] for app in payload["apps"]} == {redact(uid) for uid in expected_uids}
    assert len(payload["apps"]) == len(expected_uids)
    if cached:
        raw_cached_app = next(app for app in raw_apps if app["app_uid"] == text_uid)
        assert raw_cached_app["name"] == "Cached app"
        cached_app = next(app for app in payload["apps"] if app["app_uid"] == text_uid)
        assert cached_app["name"] == "Cached app"
    malformed = case not in ("protobuf", "protobuf_complete", "empty", "binary_whitespace")
    if malformed:
        assert "vault/get_applications_summary" in observation["degraded_sources"]
        assert observation["status"] == ("partial" if cached or case == "mixed" else "failed")
        assert not observation["verified_empty"]
    else:
        assert "vault/get_applications_summary" not in observation["degraded_sources"]
        if not cached and case == "empty":
            assert observation["status"] == "complete" and observation["verified_empty"]
    if cached or case in ("mixed", "protobuf", "binary_whitespace"):
        assert payload["apps"]
        if case != "protobuf_complete":
            assert all(app["key_count_known"] is False for app in payload["apps"])
            assert payload["total_keys"] is None
    if case == "protobuf_complete":
        assert observation["status"] == "complete" and not observation["verified_empty"]
        assert payload["total_keys"] == 0
        assert all(app["key_count_known"] for app in payload["apps"])
    assert calls[0] == "vault/get_applications_summary"
