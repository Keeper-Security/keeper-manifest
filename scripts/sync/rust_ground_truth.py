"""Record what the Python CLI answers, so the Rust tests can compare against it.

Usage: python scripts/sync/rust_ground_truth.py            refresh the committed fixture
       python scripts/sync/rust_ground_truth.py --all FILE  record every example instead
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates/km-core/tests/fixtures/python_58_mock_plans_full.json"
# Colour codes and a caller's own settings must not reach the recorded output.
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("KEEPER_", "KSM_"))}
ENV["KEEPER_MANIFEST_NO_COLOR"] = "1"


def _run(command: str, example: str, *options: str) -> subprocess.CompletedProcess[str]:
    cli = [sys.executable, "-P", "-m", "keeper_manifest.cli", "--provider", "mock"]
    return subprocess.run(  # noqa: S603 - fixed command over files in this repository
        [*cli, command, example, *options],
        cwd=ROOT,
        env=ENV,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def record(example: str) -> dict[str, Any]:
    validated = _run("validate", example)
    planned = _run("plan", example, "--json")
    try:
        plan = json.loads(planned.stdout)
    except json.JSONDecodeError:
        plan = None
    return {
        "example": example,
        "validate_rc": validated.returncode,
        "plan_rc": planned.returncode,
        "plan": plan,
    }


def _all_examples() -> list[str]:
    found = []
    for path in sorted((ROOT / "examples").rglob("*.y*ml")):
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if isinstance(document, dict) and "schema" in document:
            found.append(str(path.relative_to(ROOT)))
    return found


def main(argv: list[str]) -> int:
    with ThreadPoolExecutor(max_workers=8) as pool:
        if argv[:1] == ["--all"]:
            rows = list(pool.map(record, _all_examples()))
            Path(argv[1]).write_text(json.dumps(rows, indent=1), encoding="utf-8")
            print(f"recorded {len(rows)} examples")
            return 0
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        families = sorted(fixture)
        rows = list(pool.map(record, [fixture[name]["example"] for name in families]))
    FIXTURE.write_text(
        json.dumps(dict(zip(families, rows, strict=True)), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"recorded {len(rows)} families")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
