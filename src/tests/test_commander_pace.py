"""Tests for Commander API pacing (sharing plan/apply)."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.providers import _commander_pace as pace_mod


@pytest.fixture(autouse=True)
def _reset_clocks() -> None:
    pace_mod.reset_pace_clocks_for_tests()
    yield
    pace_mod.reset_pace_clocks_for_tests()


def test_pace_before_api_honors_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_PACE_SEC", "0.05")
    with pace_mod.commander_pace_scope():
        pace_mod.pace_before_commander_api()
        t0 = time.monotonic()
        pace_mod.pace_before_commander_api()
        assert time.monotonic() - t0 >= 0.04


def test_pace_inactive_outside_scope() -> None:
    t0 = time.monotonic()
    pace_mod.pace_before_commander_api()
    assert time.monotonic() - t0 < 0.02


def test_sync_down_coalesced_skips_second_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC", "60")
    params = MagicMock()
    with patch("keepercommander.api.sync_down") as mock_sync:
        with pace_mod.commander_pace_scope(pace_sec=0):
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
        assert mock_sync.call_count == 1


def test_legacy_pace_env_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_SHARING_PACE_SEC", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_APPLY_PACE_SEC", "7")
    assert pace_mod.sharing_pace_sec() == 7.0


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): Context-bound sync_down coalescing & local pace skip
# ---------------------------------------------------------------------------


def test_km22_sync_down_coalesced_isolates_all_seven_context_dimensions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every ContextIdentity dimension change must trigger a fresh sync_down."""
    from types import SimpleNamespace

    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC", "60")
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    prov_a = CommanderCliProvider(folder_uid="FOLDER_A")
    prov_b = CommanderCliProvider(folder_uid="FOLDER_A")

    params = SimpleNamespace(
        user="ops@acme.example",
        enterprise_id="ENT_1",
        mc_enterprise_id="",
        _km_folder_uid="FOLDER_A",
        _km_sdk_identity="18.1.9",
        session_token="tok-gen-1",
    )
    prov_a._context_identity_for_params(params)

    with patch("keepercommander.api.sync_down") as mock_sync:
        with pace_mod.commander_pace_scope(pace_sec=0):
            # Baseline context A: first call runs, second coalesces.
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 1

            # 1. principal dimension
            params.user = "sec@acme.example"
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 2

            # 2. tenant_id dimension
            params.enterprise_id = "ENT_2"
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 3

            # 3. target_mc dimension
            params.mc_enterprise_id = "MC_9001"
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 4

            # 4. folder_uid dimension
            prov_a._folder_uid = "FOLDER_B"
            params._km_folder_uid = "FOLDER_B"
            prov_a._context_identity_for_params(params)
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 5

            # 5. provider dimension
            prov_b._folder_uid = "FOLDER_B"
            prov_b._context_identity_for_params(params)
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 6

            # 6. sdk_identity dimension
            params._km_sdk_identity = "18.1.9-alt"
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 7

            # 7. session_generation dimension (session_token rotation)
            params.session_token = "tok-gen-2"
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
            assert mock_sync.call_count == 8

            # Distinct KeeperParams instance with identical attributes must also hydrate once.
            params_other = SimpleNamespace(
                user=params.user,
                enterprise_id=params.enterprise_id,
                mc_enterprise_id=params.mc_enterprise_id,
                _km_folder_uid=params._km_folder_uid,
                _km_sdk_identity=params._km_sdk_identity,
                session_token=params.session_token,
            )
            prov_b._context_identity_for_params(params_other)
            assert pace_mod.sync_down_coalesced(params_other) is True
            assert pace_mod.sync_down_coalesced(params_other) is False
            assert mock_sync.call_count == 9


def test_km22_sync_down_coalesced_ab_a_switchback_ttl_force_invalidation_and_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A -> B -> A switchback, TTL expiry, force=True, invalidation, and failure never serve stale state."""
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_mixins import _shared as shared_mod

    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC", "10")
    now = [1000.0]
    monkeypatch.setattr(pace_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(shared_mod.time, "monotonic", lambda: now[0])

    params = SimpleNamespace(
        user="msp@acme.example",
        enterprise_id="ENT_MSP",
        mc_enterprise_id="",
        _km_folder_uid="FOLDER_MSP",
        session_token="tok-msp",
    )
    should_fail = [False]
    calls: list[str] = []

    def fake_sync(target: object) -> None:
        mc = str(getattr(target, "mc_enterprise_id", "") or "MSP")
        calls.append(mc)
        if should_fail[0]:
            raise RuntimeError("synthetic sync_down failure")

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync)

    with pace_mod.commander_pace_scope(pace_sec=0):
        # A -> B -> A on reused params must execute 3 sync_down calls because B overwrote active vault state.
        assert pace_mod.sync_down_coalesced(params) is True
        params.mc_enterprise_id = "MC_TENANT_B"
        assert pace_mod.sync_down_coalesced(params) is True
        params.mc_enterprise_id = ""
        assert pace_mod.sync_down_coalesced(params) is True
        assert calls == ["MSP", "MC_TENANT_B", "MSP"]

        # Immediate repeat in context A coalesces.
        assert pace_mod.sync_down_coalesced(params) is False
        assert len(calls) == 3

        # TTL expiry forces fresh sync_down.
        now[0] += 11.0
        assert pace_mod.sync_down_coalesced(params) is True
        assert len(calls) == 4

        # force=True bypasses fresh coalesce window.
        assert pace_mod.sync_down_coalesced(params, force=True) is True
        assert len(calls) == 5

        # Post-mutation invalidation forces fresh sync_down on next call.
        shared_mod._invalidate_sync_down_cache(params)
        assert pace_mod.sync_down_coalesced(params) is True
        assert len(calls) == 6

        # Failed sync_down must leave context unready so subsequent call retries instead of coalescing.
        shared_mod._invalidate_sync_down_cache(params)
        should_fail[0] = True
        with pytest.raises(RuntimeError, match="synthetic sync_down failure"):
            pace_mod.sync_down_coalesced(params)
        assert len(calls) == 7

        should_fail[0] = False
        assert pace_mod.sync_down_coalesced(params) is True
        assert len(calls) == 8

        # reset_pace_clocks_for_tests clears module-level coalescing state cleanly.
        pace_mod.reset_pace_clocks_for_tests()
        assert pace_mod.pace_scope_active() is False


def test_km21_km22_local_cached_read_skips_pacing_while_remote_writes_and_shares_pace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Warm in-memory get skips remote pacing; remote mutations/shares pace and invalidate cache."""
    import subprocess as sp
    from types import SimpleNamespace

    import keeper_manifest._obs as obs
    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers._commander import transport_helpers
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    telemetry_scope = getattr(obs, "telemetry_scope")

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    sleeps: list[float] = []
    now = [200.0]

    def fake_monotonic() -> float:
        return now[0]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += max(0.0, seconds)

    monkeypatch.setattr(pace_mod.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(pace_mod.time, "sleep", fake_sleep)

    params = SimpleNamespace(
        user="ops@acme.example",
        enterprise_id="ENT_PACE",
        session_token="live-pace-token",
        record_cache={"UID_REC_00000000000001": {"version": 3, "shares": {}}},
        folder_cache={"FOLDER_P": SimpleNamespace(uid="FOLDER_P", subfolders=[])},
        root_folder=SimpleNamespace(uid="FOLDER_P", subfolders=[]),
    )
    provider = CommanderCliProvider(folder_uid="FOLDER_P")
    provider._keeper_params = params

    sync_calls: list[int] = []

    def fake_sync(target: Any) -> None:
        del target
        sync_calls.append(1)

    class FakeGetCmd:
        def get_parser(self) -> Any:
            import argparse

            parser = argparse.ArgumentParser()
            parser.add_argument("uid")
            parser.add_argument("--format", default="table")
            parser.add_argument("--legacy", action="store_true")
            return parser

        def execute(self, _params: Any, **kwargs: Any) -> str:
            return f'{{"record_uid": "{kwargs["uid"]}", "type": "login", "title": "Cached"}}'

    class FakeShareRecordCmd:
        def get_parser(self) -> Any:
            import argparse

            parser = argparse.ArgumentParser()
            parser.add_argument("--email")
            parser.add_argument("--action")
            parser.add_argument("record")
            return parser

        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return ""

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync)
    monkeypatch.setattr("keepercommander.commands.record.RecordGetUidCommand", FakeGetCmd)
    monkeypatch.setattr(
        transport_helpers,
        "_make_vault_command_instance",
        lambda name: FakeShareRecordCmd() if name == "share-record" else MagicMock(),
    )

    def fake_subprocess_run(args: list[str], **kwargs: Any) -> sp.CompletedProcess[bytes]:
        kwargs["stdout"].write(b"ok\n")
        return sp.CompletedProcess(args, 0, None, None)

    monkeypatch.setattr("subprocess.run", fake_subprocess_run)

    uid = "UID_REC_00000000000001"
    with telemetry_scope() as tel:
        with pace_mod.commander_pace_scope(pace_sec=0.25):
            # 1. Cold read hydrates vault once via sync_down.
            provider._invalidate_keeper_params()
            provider._keeper_params = params
            out1 = provider._run_cmd(["get", uid, "--format", "json"])
            assert '"Cached"' in out1
            assert len(sync_calls) == 1
            sleeps_after_cold = len(sleeps)

            # 2. Three consecutive warm local reads hit memory cache with ZERO pace sleep and ZERO sync_down.
            for _ in range(3):
                out_warm = provider._run_cmd(["get", uid, "--format", "json"])
                assert '"Cached"' in out_warm
            assert len(sync_calls) == 1
            assert len(sleeps) == sleeps_after_cold

            # 3. Remote share mutation & remote write invoke pacing and invalidate read cache.
            provider._run_cmd(
                ["share-record", "--email", "peer@acme.example", "--action", "grant", uid]
            )
            provider._run_cmd(["record-update", "--record", uid, "title=Mutated"])
            assert len(sleeps) > sleeps_after_cold

            # 4. Post-mutation read must re-sync instead of serving pre-mutation cache.
            provider._run_cmd(["get", uid, "--format", "json"])
            assert len(sync_calls) >= 2

        snap = tel.snapshot()

    assert snap["counters"]["pace_skipped_local"] >= 3
    assert snap["counters"]["pace_waits"] >= 1
    assert snap["counters"]["sync_down_executed"] >= 2


def test_km21_km22_real_record_get_paces_unhydrated_teams_and_shares_then_skips_when_hydrated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real RecordGetUidCommand paces remote load_available_teams/get_record_shares, then skips warm get."""
    from keepercommander import api, crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import SyncDown_pb2, record_pb2

    import keeper_manifest._obs as obs
    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    sleeps: list[float] = []
    pace_marks: list[str] = []
    rpc_events: list[tuple[str, int]] = []
    now = [300.0]

    monkeypatch.setattr(pace_mod.time, "monotonic", lambda: now[0])

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += max(0.0, seconds)

    monkeypatch.setattr(pace_mod.time, "sleep", fake_sleep)

    orig_pace = pace_mod.pace_before_commander_api

    def tracked_pace() -> None:
        pace_marks.append("pace")
        orig_pace()

    monkeypatch.setattr(pace_mod, "pace_before_commander_api", tracked_pace)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.pace_before_commander_api",
        tracked_pace,
    )

    data_key = b"K" * 32
    folder_bytes = b"PACE_REAL_FLDR01"
    folder_uid = utils.base64_url_encode(folder_bytes)
    uid_bytes = b"PACE_REAL_REC_01"
    rec_uid = utils.base64_url_encode(uid_bytes)
    rec_key = b"R" * 32

    sync_resp = SyncDown_pb2.SyncDownResponse()
    sync_resp.cacheStatus = SyncDown_pb2.CLEAR
    sync_resp.continuationToken = b"pace-cont-1"
    uf = sync_resp.userFolders.add()
    uf.folderUid = folder_bytes
    uf.revision = 1
    uf.userFolderKey = crypto.encrypt_aes_v1(b"F" * 32, data_key)
    uf.keyType = record_pb2.ENCRYPTED_BY_DATA_KEY
    uf.data = crypto.encrypt_aes_v1(b'{"name":"PaceFolder"}', b"F" * 32)
    rmd = sync_resp.recordMetaData.add()
    rmd.recordUid = uid_bytes
    rmd.recordKey = crypto.encrypt_aes_v2(rec_key, data_key)
    rmd.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM
    rmd.canEdit = True
    rmd.canShare = True
    rmd.owner = True
    rec = sync_resp.records.add()
    rec.recordUid = uid_bytes
    rec.revision = 10
    rec.version = 3
    rec.shared = True
    rec.clientModifiedTime = 1700000000000
    rec.data = crypto.encrypt_aes_v2(
        b'{"type":"login","title":"PaceRec","fields":[],"custom":[]}', rec_key
    )
    ufr = sync_resp.userFolderRecords.add()
    ufr.folderUid = folder_bytes
    ufr.recordUid = uid_bytes
    sync_raw = sync_resp.SerializeToString()

    def fake_rest(_p: Any, request: Any, endpoint: str, *, rs_type: Any = None, **_kw: Any) -> Any:
        rpc_events.append((endpoint, len(pace_marks)))
        if endpoint == "vault/sync_down":
            out = rs_type()
            out.ParseFromString(sync_raw)
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            out = rs_type()
            for u_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = u_b
            return out
        raise AssertionError(f"Unexpected REST endpoint: {endpoint}")

    def fake_comm(_p: Any, request: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        rpc_events.append((str(request.get("command")), len(pace_marks)))
        return {"result": "success", "teams": []}

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(api, "communicate", fake_comm)

    params: Any = KeeperParams()
    params.batch_mode = True
    params.user = "pace@acme.example"
    params.enterprise_id = "ENT_PACE_REAL"
    params.session_token = utils.base64_url_encode(b"PACE_REAL_SESS01")
    params.data_key = data_key
    params.account_uid_bytes = b"PACE_REAL_ACCT01"
    params.forbid_rsa = True

    provider = CommanderCliProvider(folder_uid=folder_uid)
    provider._keeper_params = params

    with obs.telemetry_scope() as tel, pace_mod.commander_pace_scope(pace_sec=0.1):
        provider._run_cmd(["ls", folder_uid, "--format", "json"])
        # Cold standalone get: available_team_cache is None AND shares missing -> both remote RPCs paced.
        provider._run_cmd(["get", rec_uid, "--format", "json"])
        paces_after_cold_get = len(pace_marks)
        sleeps_after_cold_get = len(sleeps)

        # Warm standalone get: shares + available_team_cache hydrated -> 0 remote RPCs, 0 pace calls.
        provider._run_cmd(["get", rec_uid, "--format", "json"])
        snap = tel.snapshot()

    remote_Order = [
        (name, p_count)
        for name, p_count in rpc_events
        if name
        in {
            "vault/sync_down",
            "get_available_teams",
            "vault/get_records_details",
        }
    ]
    assert [name for name, _ in remote_Order] == [
        "vault/sync_down",
        "get_available_teams",
        "vault/get_records_details",
    ]
    # Strict monotonically increasing pace mark before every remote RPC (1, 2, 3).
    assert [p_count for _, p_count in remote_Order] == [1, 2, 3]
    assert sleeps_after_cold_get == 2
    assert len(pace_marks) == paces_after_cold_get
    assert len(sleeps) == sleeps_after_cold_get
    assert snap["counters"]["pace_skipped_local"] == 1
