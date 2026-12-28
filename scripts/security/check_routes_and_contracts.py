#!/usr/bin/env python3
"""Verify sealed gateway contracts and deferred legacy write route invariants.

Checks:
1. ``DEFERRED_LEGACY_WRITE_ROUTES`` and ``SEALED_OPERATION_CONTRACTS`` are
   ``collections.abc.Mapping`` instances (supporting ``MappingProxyType``).
2. Deferred route counts match the closed baseline: ``DEFERRED_LEN == 4``,
   ``QUEUED_STEP4 == 0``, ``LEGACY_VERIFIED == 4``, with no ``sealed`` labels.
3. Sealed contract count matches ``CONTRACTS_LEN == 20``, iterating ``.values()``,
   with ``NON_FOLDER_SCOPED_LEN == 3`` for the exact expected intent classes:
   ``KsmAppCreateIntent``, ``KsmAppDeleteIntent``, ``KsmClientMutateIntent``.
4. AST scan of ``src/keeper_manifest/`` outside ``providers/_gateway/`` finds
   ``0`` ``run_verified_write`` calls and exact-set equality with
   ``DEFERRED_LEGACY_WRITE_ROUTES`` for ``execute_verified_write`` calls.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from keeper_manifest.providers._gateway import SEALED_OPERATION_CONTRACTS, FolderScopeMode
from keeper_manifest.providers._gateway._deferred_routes import DEFERRED_LEGACY_WRITE_ROUTES

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "keeper_manifest"
GATEWAY_PREFIX = "src/keeper_manifest/providers/_gateway/"

EXPECTED_DEFERRED_LEN = 4
EXPECTED_QUEUED_STEP4 = 0
EXPECTED_LEGACY_VERIFIED = 4
EXPECTED_CONTRACTS_LEN = 20
EXPECTED_NON_FOLDER_SCOPED_INTENTS: frozenset[str] = frozenset(
    {
        "KsmAppCreateIntent",
        "KsmAppDeleteIntent",
        "KsmClientMutateIntent",
    }
)


def _call_target_name(node: ast.Call) -> str | None:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        return fn.attr
    return None


def _is_valid_route_key(key: object) -> bool:
    if not isinstance(key, tuple) or len(key) != 3:
        return False
    rel_path, scope_name, index = key
    return (
        isinstance(rel_path, str)
        and bool(rel_path)
        and isinstance(scope_name, str)
        and bool(scope_name)
        and isinstance(index, int)
        and not isinstance(index, bool)
        and index >= 1
    )


def scan_verified_write_calls(
    src_root: Path = SRC_ROOT,
    *,
    repo_root: Path = REPO_ROOT,
) -> tuple[list[tuple[str, str, int]], list[tuple[str, str, int]]]:
    """Scan Python modules outside ``providers/_gateway/`` for verified-write calls.

    Returns ``(execute_verified_write_sites, run_verified_write_sites)`` where each
    entry is ``(repo_relative_posix_path, qualname, 1_based_index_in_scope)``.
    """
    if not src_root.is_dir():
        raise FileNotFoundError(f"source root not found: {src_root}")

    exec_sites: list[tuple[str, str, int]] = []
    run_sites: list[tuple[str, str, int]] = []

    for path in sorted(src_root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(repo_root).as_posix()
        if rel.startswith(GATEWAY_PREFIX):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        scope_stack: list[str] = []
        counts: dict[tuple[str, str, str], int] = {}

        class _Visitor(ast.NodeVisitor):
            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                scope_stack.append(node.name)
                self.generic_visit(node)
                scope_stack.pop()

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                scope_stack.append(node.name)
                self.generic_visit(node)
                scope_stack.pop()

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_Call(self, node: ast.Call) -> None:
                name = _call_target_name(node)
                if name in {"execute_verified_write", "run_verified_write"}:
                    qn = ".".join(scope_stack) or "<module>"
                    idx = counts.get((rel, qn, name), 0) + 1
                    counts[(rel, qn, name)] = idx
                    site = (rel, qn, idx)
                    if name == "execute_verified_write":
                        exec_sites.append(site)
                    else:
                        run_sites.append(site)
                self.generic_visit(node)

        _Visitor().visit(tree)

    return sorted(exec_sites), sorted(run_sites)


def check_routes_and_contracts(
    *,
    deferred_routes: object = DEFERRED_LEGACY_WRITE_ROUTES,
    sealed_contracts: object = SEALED_OPERATION_CONTRACTS,
    src_root: Path = SRC_ROOT,
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], list[str]]:
    """Validate deferred write routes, sealed contracts, and verified-write AST sites."""
    errors: list[str] = []

    deferred_len: int | None = None
    queued_step4: int | None = None
    legacy_verified: int | None = None
    deferred_valid_mapping = isinstance(deferred_routes, Mapping)
    if not deferred_valid_mapping:
        errors.append(
            "DEFERRED_LEGACY_WRITE_ROUTES must be a collections.abc.Mapping, "
            f"got {type(deferred_routes).__name__}"
        )
    else:
        deferred_len = len(deferred_routes)
        queued_step4 = 0
        legacy_verified = 0
        for key, disp in deferred_routes.items():
            if not _is_valid_route_key(key):
                errors.append(f"invalid deferred route key: {key!r}")
            if not isinstance(disp, str):
                errors.append(f"invalid deferred route disposition for {key!r}: {disp!r}")
                continue
            if "sealed" in disp.lower():
                errors.append(f"deferred route {key!r} mislabeled as sealed: {disp!r}")
            if disp == "queued_step4":
                queued_step4 += 1
            elif disp.startswith("legacy_verified:"):
                legacy_verified += 1
            else:
                errors.append(f"unexpected deferred route disposition for {key!r}: {disp!r}")
        if deferred_len != EXPECTED_DEFERRED_LEN:
            errors.append(
                f"DEFERRED_LEN mismatch: expected {EXPECTED_DEFERRED_LEN}, got {deferred_len}"
            )
        if queued_step4 != EXPECTED_QUEUED_STEP4:
            errors.append(
                f"QUEUED_STEP4 mismatch: expected {EXPECTED_QUEUED_STEP4}, got {queued_step4}"
            )
        if legacy_verified != EXPECTED_LEGACY_VERIFIED:
            errors.append(
                f"LEGACY_VERIFIED mismatch: expected {EXPECTED_LEGACY_VERIFIED}, got {legacy_verified}"
            )

    contracts_len: int | None = None
    non_folder_intents: list[str] = []
    non_folder_ops: list[str] = []
    if not isinstance(sealed_contracts, Mapping):
        errors.append(
            "SEALED_OPERATION_CONTRACTS must be a collections.abc.Mapping, "
            f"got {type(sealed_contracts).__name__}"
        )
    else:
        contracts_len = len(sealed_contracts)
        if contracts_len != EXPECTED_CONTRACTS_LEN:
            errors.append(
                f"CONTRACTS_LEN mismatch: expected {EXPECTED_CONTRACTS_LEN}, got {contracts_len}"
            )
        for key, contract in sealed_contracts.items():
            intent_type = getattr(contract, "intent_type", None)
            if not isinstance(intent_type, type):
                errors.append(
                    f"sealed contract for {key!r} missing class intent_type: {contract!r}"
                )
                continue
            if key is not intent_type:
                errors.append(
                    f"sealed contract key mismatch: key={key!r} intent_type={intent_type!r}"
                )
            mode = getattr(contract, "folder_scope_mode", None)
            if not isinstance(mode, FolderScopeMode):
                errors.append(
                    f"sealed contract {intent_type.__name__} has invalid folder_scope_mode: {mode!r}"
                )
                continue
            if mode is FolderScopeMode.NON_FOLDER_SCOPED:
                non_folder_intents.append(intent_type.__name__)
                op_name = getattr(contract, "operation_name", None)
                if isinstance(op_name, str) and op_name:
                    non_folder_ops.append(op_name)
                reason = getattr(contract, "non_folder_scope_reason", None)
                if not isinstance(reason, str) or not reason.strip():
                    errors.append(
                        f"NON_FOLDER_SCOPED contract {intent_type.__name__} missing non_folder_scope_reason"
                    )
        non_folder_intents.sort()
        non_folder_ops.sort()
        if len(non_folder_intents) != len(EXPECTED_NON_FOLDER_SCOPED_INTENTS):
            errors.append(
                "NON_FOLDER_SCOPED_LEN mismatch: "
                f"expected {len(EXPECTED_NON_FOLDER_SCOPED_INTENTS)}, got {len(non_folder_intents)}"
            )
        if set(non_folder_intents) != EXPECTED_NON_FOLDER_SCOPED_INTENTS:
            errors.append(
                "NON_FOLDER_SCOPED_INTENTS mismatch: "
                f"expected {sorted(EXPECTED_NON_FOLDER_SCOPED_INTENTS)}, got {non_folder_intents}"
            )

    exec_sites: list[tuple[str, str, int]] = []
    run_sites: list[tuple[str, str, int]] = []
    try:
        exec_sites, run_sites = scan_verified_write_calls(src_root, repo_root=repo_root)
    except (OSError, SyntaxError, ValueError) as exc:
        errors.append(f"AST scan failed: {exc}")
    else:
        if run_sites:
            errors.append(
                f"AST_RUN_VERIFIED_WRITE_OUTSIDE_GW mismatch: expected 0, got {len(run_sites)} ({run_sites})"
            )
        if len(exec_sites) != EXPECTED_DEFERRED_LEN:
            errors.append(
                "AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW mismatch: "
                f"expected {EXPECTED_DEFERRED_LEN}, got {len(exec_sites)}"
            )
        if deferred_valid_mapping:
            expected_keys = set(deferred_routes.keys())
            actual_keys = set(exec_sites)
            if actual_keys != expected_keys:
                unlisted = sorted(actual_keys - expected_keys)
                stale = sorted(expected_keys - actual_keys)
                errors.append(
                    f"AST execute_verified_write route drift: unlisted={unlisted} stale={stale}"
                )

    summary: dict[str, Any] = {
        "DEFERRED_ROUTES_TYPE": type(deferred_routes).__name__,
        "DEFERRED_LEN": deferred_len,
        "QUEUED_STEP4": queued_step4,
        "LEGACY_VERIFIED": legacy_verified,
        "SEALED_CONTRACTS_TYPE": type(sealed_contracts).__name__,
        "CONTRACTS_LEN": contracts_len,
        "NON_FOLDER_SCOPED_LEN": len(non_folder_intents)
        if isinstance(sealed_contracts, Mapping)
        else None,
        "NON_FOLDER_SCOPED_INTENTS": non_folder_intents,
        "NON_FOLDER_SCOPED_OPS": non_folder_ops,
        "AST_RUN_VERIFIED_WRITE_OUTSIDE_GW": len(run_sites),
        "AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW": len(exec_sites),
        "AST_EXEC_VERIFIED_WRITE_SITES": [
            {"path": rel, "scope": scope, "index": idx} for rel, scope, idx in exec_sites
        ],
        "ROUTES_AND_CONTRACTS": "OK" if not errors else "FAIL",
        "ERRORS": list(errors),
    }
    return summary, errors


def _format_summary_lines(summary: Mapping[str, Any]) -> str:
    keys = (
        "DEFERRED_LEN",
        "QUEUED_STEP4",
        "LEGACY_VERIFIED",
        "CONTRACTS_LEN",
        "NON_FOLDER_SCOPED_LEN",
        "NON_FOLDER_SCOPED_INTENTS",
        "NON_FOLDER_SCOPED_OPS",
        "AST_RUN_VERIFIED_WRITE_OUTSIDE_GW",
        "AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW",
        "ROUTES_AND_CONTRACTS",
    )
    return "\n".join(f"{key}={summary[key]}" for key in keys)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit full verification result as JSON",
    )
    args = parser.parse_args(argv)

    summary, errors = check_routes_and_contracts()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(_format_summary_lines(summary))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
