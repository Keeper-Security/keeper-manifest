"""Throughput baselines for keeperCMD run-dir import and checksum verify."""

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

pytest.importorskip("pytest_benchmark")

from keeper_manifest.cli.cmd_import_from_keepercmd import _sha256_python_fallback  # noqa: E402
from keeper_manifest.cli.main import main  # noqa: E402

pytestmark = [pytest.mark.benchmark, pytest.mark.slow]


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
            "import-from-keepercmd",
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


def test_import_100_record_run_dir_throughput(benchmark: Any, tmp_path: Path) -> None:
    _bench_import(benchmark, tmp_path, count=100, max_seconds=10.0)


def test_import_1000_record_run_dir_throughput(benchmark: Any, tmp_path: Path) -> None:
    _bench_import(benchmark, tmp_path, count=1000, max_seconds=45.0)


def test_verify_10mb_sha256sums_throughput(benchmark: Any, tmp_path: Path) -> None:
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
