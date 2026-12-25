"""Generate the Rust family table and copy the JSON schemas from the Python source.

Usage: python scripts/sync/rust_families.py [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from keeper_manifest.core.capabilities import FAMILY_DESCRIPTORS, FamilyDescriptor

ROOT = Path(__file__).resolve().parents[2]
PYTHON_SCHEMAS = ROOT / "src/keeper_manifest/core/schemas"
RUST = ROOT / "crates/km-schema"
TABLE = RUST / "src/families_generated.rs"


def _text(value: object) -> str:
    return json.dumps(str(value), ensure_ascii=False)


def _option(value: object) -> str:
    return f"Some({_text(value)})" if value else "None"


def _row(family: FamilyDescriptor) -> str:
    live = "apply" in family.operations.get("commander", ())
    fields = (
        ("family_id", _text(family.family_id)),
        ("schema_resource", _text(family.schema_resource)),
        ("schema_json", f'include_str!("../schemas/{family.schema_resource}")'),
        ("lane", _text(family.lane)),
        ("schema_status", _text(family.schema_status)),
        ("public_tier", _text(family.public_tier)),
        ("live_plan_apply_supported", str(live).lower()),
        ("refusal_reason", _option(family.refusal_reason)),
        ("refusal_next_action", _option(family.refusal_next_action)),
    )
    body = "".join(f"        {name}: {value},\n" for name, value in fields)
    return f"    FamilyDescriptor {{\n{body}    }},\n"


def render(current: str) -> str:
    start = current.index("pub const FAMILY_DESCRIPTORS")
    start = current.index("\n", start) + 1
    end = current.index("];", start)
    rows = "".join(_row(FAMILY_DESCRIPTORS[name]) for name in sorted(FAMILY_DESCRIPTORS))
    return current[:start] + rows + current[end:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail when the Rust copy is stale")
    check = parser.parse_args().check
    current = TABLE.read_text(encoding="utf-8")
    wanted = {TABLE: render(current).encode()}
    for source in PYTHON_SCHEMAS.rglob("*.json"):
        wanted[RUST / "schemas" / source.relative_to(PYTHON_SCHEMAS)] = source.read_bytes()
    stale = [p for p, data in wanted.items() if not p.is_file() or p.read_bytes() != data]
    if check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}")
        return 1 if stale else 0
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(wanted[path])
    print(f"updated {len(stale)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
