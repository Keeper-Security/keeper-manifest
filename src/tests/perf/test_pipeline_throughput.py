"""Throughput baselines for legacy migration run-dir import and checksum verify."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from rich.console import Console

from keeper_manifest.cli.cmd_adopt import _sha256_python_fallback
from keeper_manifest.cli.main import main

PRE_OPT_SYNTHETIC_BASELINE: dict[str, Any] = {
    "schema_version": 1,
    "slice": "Phase3-Slice-3D",
    "comparison_mode": "seed_uncompared",
    "head": "0c791cfde2fd0b71bbad635542445013e4df7ac2",  # pragma: allowlist secret
    "raw_diff_sha256": "5cac4a1c00367fce9eeb6a97d6339e2fc8a88ddecc297954f3b20668d3d3034e",  # pragma: allowlist secret
    "commander_pin": "ba6c3a944ba359bbd3d8b3b261a30839f926f8ea",  # pragma: allowlist secret
    "commander_version": "18.1.9",
    "python": "3.14.8",
    "platform": "macOS-26.7.3-arm64-arm-64bit-Mach-O",
    "discover_1_50_500": {
        "1": {
            "record_count": 1,
            "repeats": 3,
            "cold": {
                "counts": {
                    "sync_down": 2,
                    "load_available_teams": 1,
                    "get_record_shares": 1,
                    "rest_requests": 5,
                    "json_commands": 1,
                    "subprocesses": 0,
                    "serialized_json_bytes": 1168,
                    "rpc_request_bytes": 95,
                    "rpc_response_bytes": 838,
                },
                "elapsed_ms_min": 0.421,
                "elapsed_ms_median": 0.559,
                "elapsed_ms_mean": 75.379,
                "samples_ms": [225.157, 0.559, 0.421],
            },
            "warm": {
                "counts": {
                    "sync_down": 2,
                    "load_available_teams": 1,
                    "get_record_shares": 1,
                    "rest_requests": 3,
                    "json_commands": 1,
                    "subprocesses": 0,
                    "serialized_json_bytes": 1168,
                    "rpc_request_bytes": 99,
                    "rpc_response_bytes": 192,
                },
                "elapsed_ms_min": 0.371,
                "elapsed_ms_median": 0.375,
                "elapsed_ms_mean": 0.487,
                "samples_ms": [0.715, 0.375, 0.371],
            },
        },
        "50": {
            "record_count": 50,
            "repeats": 3,
            "cold": {
                "counts": {
                    "sync_down": 51,
                    "load_available_teams": 50,
                    "get_record_shares": 50,
                    "rest_requests": 103,
                    "json_commands": 50,
                    "subprocesses": 0,
                    "serialized_json_bytes": 58302,
                    "rpc_request_bytes": 4015,
                    "rpc_response_bytes": 33962,
                },
                "elapsed_ms_min": 6.764,
                "elapsed_ms_median": 7.101,
                "elapsed_ms_mean": 7.662,
                "samples_ms": [7.101, 9.119, 6.764],
            },
            "warm": {
                "counts": {
                    "sync_down": 51,
                    "load_available_teams": 50,
                    "get_record_shares": 50,
                    "rest_requests": 101,
                    "json_commands": 50,
                    "subprocesses": 0,
                    "serialized_json_bytes": 58302,
                    "rpc_request_bytes": 4019,
                    "rpc_response_bytes": 8669,
                },
                "elapsed_ms_min": 6.109,
                "elapsed_ms_median": 6.398,
                "elapsed_ms_mean": 6.332,
                "samples_ms": [6.398, 6.489, 6.109],
            },
        },
        "500": {
            "record_count": 500,
            "repeats": 3,
            "cold": {
                "counts": {
                    "sync_down": 501,
                    "load_available_teams": 500,
                    "get_record_shares": 500,
                    "rest_requests": 1003,
                    "json_commands": 500,
                    "subprocesses": 0,
                    "serialized_json_bytes": 583412,
                    "rpc_request_bytes": 40015,
                    "rpc_response_bytes": 338544,
                },
                "elapsed_ms_min": 88.054,
                "elapsed_ms_median": 89.261,
                "elapsed_ms_mean": 88.894,
                "samples_ms": [89.261, 88.054, 89.368],
            },
            "warm": {
                "counts": {
                    "sync_down": 501,
                    "load_available_teams": 500,
                    "get_record_shares": 500,
                    "rest_requests": 1001,
                    "json_commands": 500,
                    "subprocesses": 0,
                    "serialized_json_bytes": 583412,
                    "rpc_request_bytes": 40019,
                    "rpc_response_bytes": 86519,
                },
                "elapsed_ms_min": 82.66,
                "elapsed_ms_median": 85.117,
                "elapsed_ms_mean": 84.419,
                "samples_ms": [85.481, 82.66, 85.117],
            },
        },
    },
    "role_report_25": {
        "role_count": 25,
        "repeats": 5,
        "run_keeper_batch_calls": 26,
        "serialized_json_bytes": 6539,
        "elapsed_ms_min": 2.622,
        "elapsed_ms_median": 2.873,
        "elapsed_ms_mean": 2.844,
        "samples_ms": [2.728, 2.622, 2.873, 2.877, 3.123],
    },
    "bundle_10_controls_2_reports": {
        "control_count": 10,
        "distinct_reports": 2,
        "repeats": 5,
        "report_runner_calls": 10,
        "elapsed_ms_min": 3.388,
        "elapsed_ms_median": 4.953,
        "elapsed_ms_mean": 4.551,
        "samples_ms": [5.552, 4.953, 5.406, 3.456, 3.388],
    },
    "import_ms": {
        "samples": 5,
        "elapsed_ms_min": 620.726,
        "elapsed_ms_median": 651.541,
        "elapsed_ms_mean": 651.347,
        "samples_ms": [685.741, 654.39, 620.726, 651.541, 644.337],
    },
    "help_ms": {
        "samples": 5,
        "elapsed_ms_min": 853.084,
        "elapsed_ms_median": 908.754,
        "elapsed_ms_mean": 919.953,
        "samples_ms": [1051.992, 853.084, 858.182, 908.754, 927.754],
    },
}


def _require_benchmark_fixture(request: pytest.FixtureRequest) -> Any:
    """Resolve pytest-benchmark fixture when active, or skip cleanly under `-p no:benchmark`."""
    try:
        return request.getfixturevalue("benchmark")
    except pytest.FixtureLookupError:
        pytest.skip("pytest-benchmark plugin is disabled")


def evaluate_baseline_history_status(history_path: Path | None = None) -> dict[str, Any]:
    """Return explicit `seed_uncompared` provenance when no prior benchmark history file exists."""
    if history_path is None or not history_path.is_file():
        return {
            "status": "seed_uncompared",
            "compared": False,
            "baseline_head": PRE_OPT_SYNTHETIC_BASELINE["head"],
            "baseline_raw_diff_sha256": PRE_OPT_SYNTHETIC_BASELINE["raw_diff_sha256"],
            "commander_pin": PRE_OPT_SYNTHETIC_BASELINE["commander_pin"],
        }
    loaded = json.loads(history_path.read_text(encoding="utf-8"))
    return {
        "status": "compared",
        "compared": True,
        "history_head": loaded.get("head"),
        "baseline_head": PRE_OPT_SYNTHETIC_BASELINE["head"],
    }


def _peak_rss_mib() -> float:
    if sys.platform.startswith("win"):
        pytest.skip("resource.getrusage().ru_maxrss is not available on Windows")
    import resource

    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    bytes_per_unit = 1 if sys.platform == "darwin" else 1024
    return peak_rss * bytes_per_unit / (1024 * 1024)


def _write_audit_log(path: Path) -> None:
    payload: dict[str, Any] = {
        "event": "synthetic-import",
        "record_count": 0,
        "prev_hash": "",
    }
    payload["signature"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")


def _write_integrity(run_dir: Path) -> None:
    manifest_digest = hashlib.sha256((run_dir / "manifest.csv").read_bytes()).hexdigest()
    (run_dir / "manifest.csv.sha256").write_text(
        f"{manifest_digest}  manifest.csv\n",
        encoding="utf-8",
    )
    files = [
        run_dir / "records_import.json",
        run_dir / "inventory.json",
        run_dir / "manifest.csv",
        run_dir / "manifest.csv.sha256",
        run_dir / "audit.log",
    ]
    files.extend(sorted((run_dir / "records_export").glob("*.json")))
    (run_dir / "SHA256SUMS.txt").write_text(
        "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(run_dir).as_posix()}\n"
            for path in files
        ),
        encoding="utf-8",
    )


def _make_run_dir(tmp_path: Path, count: int) -> Path:
    run_dir = tmp_path / f"run-dir-{count}"
    run_dir.mkdir()
    export_dir = run_dir / "records_export"
    export_dir.mkdir()

    with (run_dir / "manifest.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["source_uid", "target_uid", "title", "type", "status", "timestamp"],
        )
        writer.writeheader()
        for i in range(count):
            writer.writerow(
                {
                    "source_uid": f"SRC_{i:06d}",
                    "target_uid": f"TGT_{i:06d}",
                    "title": f"Record {i:06d}",
                    "type": "login",
                    "status": "paired",
                    "timestamp": "2026-05-09T00:00:00Z",
                }
            )
            (export_dir / f"SRC_{i:06d}.json").write_text(
                json.dumps({"uid": f"SRC_{i:06d}", "custom": [], "suspect": False}),
                encoding="utf-8",
            )

    records = [
        {"uid": f"TGT_{i:06d}", "$type": "login", "title": f"Record {i:06d}"} for i in range(count)
    ]
    (run_dir / "records_import.json").write_text(json.dumps({"records": records}), encoding="utf-8")
    (run_dir / "inventory.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "_contract_version": "1.1",
                "entities": {"records": [{"uid": record["uid"]} for record in records]},
            }
        ),
        encoding="utf-8",
    )
    _write_audit_log(run_dir / "audit.log")
    _write_integrity(run_dir)
    return run_dir


def _import_run_dir(run_dir: Path, output: Path) -> int:
    result = CliRunner().invoke(
        main,
        [
            "adopt",
            str(run_dir),
            "--output",
            str(output),
            "--dry-run",
            "--suspect-threshold",
            "0",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    return result.exit_code


def _bench_import(benchmark: Any, tmp_path: Path, count: int, max_seconds: float) -> None:
    run_dir = _make_run_dir(tmp_path, count)
    output = tmp_path / f"manifest-{count}.yaml"
    t0 = time.perf_counter()
    benchmark.pedantic(_import_run_dir, args=(run_dir, output), rounds=1, iterations=1)
    elapsed = time.perf_counter() - t0
    rss = _peak_rss_mib()

    assert elapsed < max_seconds, f"{count}-record import too slow: {elapsed:.2f}s"
    assert rss < 768.0, f"{count}-record import RSS too high: {rss:.2f} MiB"


@pytest.mark.benchmark
@pytest.mark.slow
def test_import_100_record_run_dir_throughput(
    request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    benchmark = _require_benchmark_fixture(request)
    _bench_import(benchmark, tmp_path, count=100, max_seconds=10.0)


@pytest.mark.benchmark
@pytest.mark.slow
def test_import_1000_record_run_dir_throughput(
    request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    benchmark = _require_benchmark_fixture(request)
    _bench_import(benchmark, tmp_path, count=1000, max_seconds=45.0)


@pytest.mark.benchmark
@pytest.mark.slow
def test_verify_10mb_sha256sums_throughput(request: pytest.FixtureRequest, tmp_path: Path) -> None:
    benchmark = _require_benchmark_fixture(request)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"x" * (10 * 1024 * 1024))
    sha_file = tmp_path / "SHA256SUMS.txt"
    sha_file.write_text(f"{hashlib.sha256(payload.read_bytes()).hexdigest()}  payload.bin\n")
    console = Console(record=True)

    t0 = time.perf_counter()
    result = benchmark.pedantic(
        _sha256_python_fallback,
        args=(tmp_path, sha_file, console),
        rounds=1,
        iterations=1,
    )
    elapsed = time.perf_counter() - t0

    assert result is True
    assert elapsed < 5.0, f"10MB SHA256SUMS verify too slow: {elapsed:.2f}s"


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): Deterministic call-budget & telemetry gates
# (Must execute cleanly under `-p no:benchmark`)
# ---------------------------------------------------------------------------


def test_pre_opt_synthetic_baseline_provenance_and_seed_uncompared_semantics(
    tmp_path: Path,
) -> None:
    """Verify Post-M3 pre-optimization synthetic baseline provenance and explicit seed_uncompared mode."""
    assert PRE_OPT_SYNTHETIC_BASELINE["head"] == (
        "0c791cfde2fd0b71bbad635542445013e4df7ac2"  # pragma: allowlist secret
    )
    assert (
        PRE_OPT_SYNTHETIC_BASELINE["raw_diff_sha256"]
        == "5cac4a1c00367fce9eeb6a97d6339e2fc8a88ddecc297954f3b20668d3d3034e"  # pragma: allowlist secret
    )
    assert PRE_OPT_SYNTHETIC_BASELINE["commander_pin"] == (
        "ba6c3a944ba359bbd3d8b3b261a30839f926f8ea"  # pragma: allowlist secret
    )
    assert PRE_OPT_SYNTHETIC_BASELINE["commander_version"] == "18.1.9"
    assert PRE_OPT_SYNTHETIC_BASELINE["comparison_mode"] == "seed_uncompared"

    for scale, exp_sync, exp_shares in (("1", 2, 1), ("50", 51, 50), ("500", 501, 500)):
        entry = PRE_OPT_SYNTHETIC_BASELINE["discover_1_50_500"][scale]
        assert entry["cold"]["counts"]["sync_down"] == exp_sync
        assert entry["cold"]["counts"]["get_record_shares"] == exp_shares
        assert entry["warm"]["counts"]["sync_down"] == exp_sync
        assert entry["warm"]["counts"]["get_record_shares"] == exp_shares
        assert len(entry["cold"]["samples_ms"]) >= 3
        assert len(entry["warm"]["samples_ms"]) >= 3

    assert PRE_OPT_SYNTHETIC_BASELINE["role_report_25"]["run_keeper_batch_calls"] == 26
    assert PRE_OPT_SYNTHETIC_BASELINE["bundle_10_controls_2_reports"]["report_runner_calls"] == 10
    assert PRE_OPT_SYNTHETIC_BASELINE["import_ms"]["samples"] >= 5
    assert PRE_OPT_SYNTHETIC_BASELINE["help_ms"]["samples"] >= 5

    seed_state = evaluate_baseline_history_status(tmp_path / "nonexistent-history.json")
    assert seed_state["status"] == "seed_uncompared"
    assert seed_state["compared"] is False


def _run_synthetic_discover_probe(
    monkeypatch: pytest.MonkeyPatch,
    record_count: int,
    *,
    user: str = "perf-probe@acme.example",
    session_token_raw: bytes = b"PERF_SESS_TOK_01",
    title_canary: str = "PerfSynth",
) -> tuple[Any, list[Any], dict[str, int]]:
    """Run cold + warm synthetic in-process discover() against real SDK commands + fake RPC seam."""
    from keepercommander import api, crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import SyncDown_pb2, record_pb2

    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers._commander import transport_helpers
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    data_key = b"\x71" * 32
    folder_key = b"\x72" * 32
    folder_bytes = b"PERF_FOLDER_0001"
    folder_uid = utils.base64_url_encode(folder_bytes)

    full_resp = SyncDown_pb2.SyncDownResponse()
    full_resp.cacheStatus = SyncDown_pb2.CLEAR
    full_resp.continuationToken = b"perf-sync-v1"

    uf = full_resp.userFolders.add()
    uf.folderUid = folder_bytes
    uf.userFolderKey = crypto.encrypt_aes_v1(folder_key, data_key)
    uf.keyType = record_pb2.ENCRYPTED_BY_DATA_KEY
    uf.revision = 1
    uf.data = crypto.encrypt_aes_v1(b'{"name": "PerfFolder"}', folder_key)

    for idx in range(record_count):
        uid_bytes = f"PERF_REC{idx:08d}".encode("ascii")
        rec_key = hashlib.sha256(uid_bytes).digest()

        rmd = full_resp.recordMetaData.add()
        rmd.recordUid = uid_bytes
        rmd.owner = True
        rmd.canEdit = True
        rmd.canShare = True
        rmd.recordKey = crypto.encrypt_aes_v2(rec_key, data_key)
        rmd.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

        doc = {
            "type": "login",
            "title": f"{title_canary} {idx:04d}",
            "fields": [{"type": "login", "value": [f"svc-{idx:04d}@acme.example"]}],
            "custom": [
                {
                    "type": "text",
                    "label": "keeper_declarative_manager",
                    "value": [json.dumps({"manifest": "perf", "uid_ref": f"perf.{idx:04d}"})],
                }
            ],
        }
        rec = full_resp.records.add()
        rec.recordUid = uid_bytes
        rec.revision = 500 + idx
        rec.version = 3
        rec.shared = True
        rec.data = crypto.encrypt_aes_v2(
            json.dumps(doc, separators=(",", ":")).encode("utf-8"),
            rec_key,
        )

        ufr = full_resp.userFolderRecords.add()
        ufr.folderUid = folder_bytes
        ufr.recordUid = uid_bytes

    full_raw = full_resp.SerializeToString()
    inc_resp = SyncDown_pb2.SyncDownResponse()
    inc_resp.cacheStatus = SyncDown_pb2.KEEP
    inc_resp.continuationToken = b"perf-sync-v1"
    inc_raw = inc_resp.SerializeToString()

    counters = {
        "sync_down": 0,
        "load_available_teams": 0,
        "share_rpc_calls": 0,
        "share_rpc_uids": 0,
        "subprocesses": 0,
    }
    real_sync_down = api.sync_down
    real_load_teams = api.load_available_teams

    def fake_rest(
        _params: Any,
        request: Any,
        endpoint: str,
        *,
        rs_type: Any = None,
        **_kw: Any,
    ) -> Any:
        if endpoint == "vault/sync_down":
            has_tok = bool(getattr(request, "continuationToken", b""))
            out = rs_type()
            out.ParseFromString(inc_raw if has_tok else full_raw)
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            counters["share_rpc_calls"] += 1
            counters["share_rpc_uids"] += len(request.recordUid)
            out = rs_type()
            for uid_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = uid_b
            return out
        raise AssertionError(f"Unexpected REST endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(
        api,
        "communicate",
        lambda _p, _rq, **_kw: {"result": "success", "teams": []},
    )

    def _counted_sync_down(p: Any, *a: Any, **kw: Any) -> Any:
        counters["sync_down"] += 1
        return real_sync_down(p, *a, **kw)

    def _counted_load_teams(p: Any, *a: Any, **kw: Any) -> Any:
        counters["load_available_teams"] += 1
        return real_load_teams(p, *a, **kw)

    def _unexpected_subprocess(*_a: Any, **_kw: Any) -> Any:
        counters["subprocesses"] += 1
        raise AssertionError("unexpected subprocess")

    monkeypatch.setattr(api, "sync_down", _counted_sync_down)
    monkeypatch.setattr(api, "load_available_teams", _counted_load_teams)
    monkeypatch.setattr(transport_helpers, "_bounded_subprocess_run", _unexpected_subprocess)

    params: Any = KeeperParams()
    params.batch_mode = True
    params.user = user
    params.enterprise_id = "ENT_PERF"
    params.session_token = utils.base64_url_encode(session_token_raw)
    params.data_key = data_key
    params.account_uid_bytes = b"PERF_ACCT_000001"
    params.forbid_rsa = True

    provider = CommanderCliProvider(
        folder_uid=folder_uid,
        manifest_source={"schema": "keeper-vault.v1", "records": []},
    )
    provider._keeper_params = params
    cold_rows = provider.discover()
    return provider, cold_rows, counters


def test_km22_discover_500_call_budget_and_complexity_vs_pre_opt_baseline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """500-record discover() enforces O(1) sync_down & batched share RPC call budgets vs pre-opt baseline."""
    pre_500_cold = PRE_OPT_SYNTHETIC_BASELINE["discover_1_50_500"]["500"]["cold"]["counts"]
    pre_500_warm = PRE_OPT_SYNTHETIC_BASELINE["discover_1_50_500"]["500"]["warm"]["counts"]

    provider, cold_rows, counters = _run_synthetic_discover_probe(monkeypatch, 500)
    assert len(cold_rows) == 500
    assert [(r.marker or {}).get("uid_ref") for r in cold_rows] == [
        f"perf.{i:04d}" for i in range(500)
    ]

    # Cold budget: 1 sync_down (down from 501) and 1 batched share RPC covering all 500 UIDs (down from 500).
    assert counters["sync_down"] == 1
    assert counters["sync_down"] < pre_500_cold["sync_down"]
    assert counters["share_rpc_calls"] == 1
    assert counters["share_rpc_calls"] < pre_500_cold["get_record_shares"]
    assert counters["share_rpc_uids"] == 500
    assert counters["load_available_teams"] <= 1
    assert counters["subprocesses"] == 0

    # Warm budget on the same hydrated context: 0 extra sync_down and 0 extra share RPCs.
    for key in counters:
        counters[key] = 0
    warm_rows = provider.discover()
    assert warm_rows == cold_rows
    assert counters["sync_down"] == 0
    assert counters["sync_down"] < pre_500_warm["sync_down"]
    assert counters["share_rpc_calls"] == 0
    assert counters["share_rpc_calls"] < pre_500_warm["get_record_shares"]
    assert counters["load_available_teams"] == 0
    assert counters["subprocesses"] == 0


def test_km21_km22_telemetry_call_budget_accounting_and_zero_canary_labels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RunTelemetry records accurate finite-label counters during discover() with zero secret/UID leakage."""
    import keeper_manifest._obs as obs
    from keeper_manifest.providers import _commander_pace as pace_mod

    telemetry_scope = getattr(obs, "telemetry_scope")
    counter_names = getattr(obs, "COUNTER_NAMES")
    stage_labels = getattr(obs, "STAGE_LABELS")

    uid_canary = "UIDCanaryPerf99887766"
    email_canary = "canary-owner@secret-tenant.example"
    secret_canary = "sk-perfSecretTokenCanary554433"  # pragma: allowlist secret

    pace_mod.reset_pace_clocks_for_tests()
    try:
        with telemetry_scope(correlation_id=f"perf-corr-{secret_canary}") as tel:
            with pace_mod.commander_pace_scope(pace_sec=0.05):
                provider, cold_rows, _ = _run_synthetic_discover_probe(
                    monkeypatch,
                    50,
                    user=email_canary,
                    title_canary=f"Title-{uid_canary}",
                )
                provider._password = secret_canary
                warm_rows = provider.discover()
                assert len(cold_rows) == 50
                assert warm_rows == cold_rows
            snap = tel.snapshot()
    finally:
        pace_mod.reset_pace_clocks_for_tests()

    # Finite label & counter sets only.
    assert set(snap["counters"]).issubset(counter_names)
    stages = snap["stages"]
    if isinstance(stages, dict):
        assert set(stages).issubset(stage_labels)
    elif isinstance(stages, list):
        assert all(item.get("stage") in stage_labels for item in stages if isinstance(item, dict))

    # Call-budget & byte counters reflect cold + warm in-process discovery.
    assert snap["counters"]["commander_in_process_calls"] >= 102
    assert snap["counters"]["sync_down_executed"] == 1
    assert snap["counters"]["pace_skipped_local"] >= 50
    assert snap["counters"].get("stdout_bytes", 0) + snap["counters"].get("response_bytes", 0) > 0

    # Zero canary leakage in exported telemetry snapshot.
    serialized = json.dumps(snap, sort_keys=True)
    for canary in (uid_canary, email_canary, secret_canary):
        assert canary not in serialized


def test_km22_role_report_and_bundle_call_budget_complexity_vs_pre_opt_baseline(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """25-role role-report and 10-control bundle beat pre-optimization N+1 call budgets deterministically."""
    import keeper_manifest.cli._report.runner as keeper_runner
    from keeper_manifest.cli._report.role_report import run_role_report
    from keeper_manifest.cli.cmd_bundle import _generate_bundle

    role_count = 25
    list_rows = [
        {"role_id": 2000 + i, "name": f"Role-{i:02d}", "node": "Root"} for i in range(role_count)
    ]
    role_details = {
        str(2000 + i): {
            "role_id": 2000 + i,
            "name": f"Role-{i:02d}",
            "node_id": 1,
            "node_name": "Root",
            "default_role": i == 0,
            "enforcements": {"require_two_factor": True},
            "users": [f"u{i}@acme.example"],
            "teams": [],
            "managed_nodes": [],
        }
        for i in range(role_count)
    }

    batch_calls: list[list[str]] = []

    def fake_run_keeper_batch(argv: list[str], **_kw: Any) -> str:
        batch_calls.append(list(argv))
        if argv[0] == "enterprise-info":
            return json.dumps(list_rows)
        if argv[0] == "enterprise-role":
            fmt_idx = argv.index("--format") if "--format" in argv else -1
            skip = {fmt_idx, fmt_idx + 1} if fmt_idx >= 0 else set()
            rids = [
                argv[i]
                for i in range(1, len(argv))
                if i not in skip and not argv[i].startswith("-")
            ]
            objs = [role_details[rid] for rid in rids]
            return json.dumps(objs[0] if len(objs) == 1 else objs)
        raise AssertionError(f"Unexpected argv: {argv}")

    monkeypatch.setattr(keeper_runner, "run_keeper_batch", fake_run_keeper_batch)
    role_out = run_role_report(quiet=False, sanitize_uids=False)
    assert len(role_out["rows"]) == role_count
    assert len(batch_calls) == 2
    assert len(batch_calls) < PRE_OPT_SYNTHETIC_BASELINE["role_report_25"]["run_keeper_batch_calls"]

    controls = [
        {
            "control_id": f"CC-{i + 1:02d}",
            "description": f"Control description {i + 1}",
            "report": "compliance-report" if i % 2 == 0 else "security-audit-report",
            "report_args": ["--rebuild"] if i % 2 == 0 else [],
            "evidence_file": f"cc-{i + 1:02d}.json",
        }
        for i in range(10)
    ]
    manifest: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "perf-bundle",
        "frameworks": ["SOC2"],
        "controls": controls,
    }
    runner_invocations: list[tuple[str, tuple[str, ...]]] = []

    def fake_report_runner(report_type: str, extra_args: list[str]) -> dict[str, object]:
        runner_invocations.append((report_type, tuple(extra_args)))
        return {
            "command": report_type,
            "rows": [{"id": 1, "nested": ["shared-sentinel"]}],
        }

    out_dir = tmp_path / "evidence"
    errors, _idx = _generate_bundle(manifest, str(out_dir), report_runner=fake_report_runner)
    assert errors == 0
    assert len(runner_invocations) == 2
    assert (
        len(runner_invocations)
        < PRE_OPT_SYNTHETIC_BASELINE["bundle_10_controls_2_reports"]["report_runner_calls"]
    )
    for idx in range(10):
        written = json.loads((out_dir / f"cc-{idx + 1:02d}.json").read_text(encoding="utf-8"))
        assert written["_control_id"] == f"CC-{idx + 1:02d}"
        assert written["_description"] == f"Control description {idx + 1}"
