#!/usr/bin/env python3
"""Verify bijection between PAM Pydantic models, dispositions, diffs, and sidecars.

Stdlib-only AST gate (no subprocess or dynamic import sinks) enforcing:
1. Every field declared on every Pydantic model in ``src/keeper_manifest/core/models.py``
   has a matching entry in ``FIELD_DISPOSITIONS`` (no unregistered or stale fields).
2. Every ``_DIFF_IGNORED_FIELDS`` entry maps to a non-``DIFFED`` disposition (or is
   explicitly listed in ``DIFF_IGNORED_EXTRA_KEYS``), and every ``POLICY_ONLY``,
   ``SIDECAR``, or ``UNSUPPORTED_REJECT`` field on diffed models is present in
   ``_DIFF_IGNORED_FIELDS``.
3. Exact bijection between ``SIDECAR`` ``sidecar_resource_type`` values in
   ``FIELD_DISPOSITIONS``, ``_SIDECAR_RESOURCE_TYPES`` in ``_pam_core_apply.py``,
   sidecar planner producers in ``_vault_records.py``, and standalone sidecar
   apply dispatch branches in ``_pam_core_apply.py``.
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

_MODELS_REL = Path("src/keeper_manifest/core/models.py")
_DISPOSITIONS_REL = Path("src/keeper_manifest/core/field_dispositions.py")
_DIFF_FIELDS_REL = Path("src/keeper_manifest/core/_diff_fields.py")
_PAM_APPLY_REL = Path("src/keeper_manifest/providers/_commander_handlers/_pam_core_apply.py")
_VAULT_RECORDS_REL = Path("src/keeper_manifest/providers/_commander_handlers/_vault_records.py")

_REQUIRED_IGNORED_DISPOSITIONS = frozenset({"POLICY_ONLY", "SIDECAR", "UNSUPPORTED_REJECT"})
_DISP_ALIAS_MAP = {
    "_DIFFED": ("DIFFED", None),
    "_INTENT": ("CREATE_OR_APPLY_INTENT", None),
    "_WRITE_ONLY": ("WRITE_ONLY", None),
    "_META": ("PLACEMENT_OR_METADATA", None),
    "_POLICY": ("POLICY_ONLY", None),
    "_REJECT": ("UNSUPPORTED_REJECT", None),
}


def _parse_file(path: Path) -> ast.Module:
    if not path.is_file():
        raise ValueError(f"missing required file: {path}")
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _extract_model_fields(tree: ast.Module) -> dict[str, set[str]]:
    classes: dict[str, set[str]] = {}
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        fields = {
            stmt.target.id
            for stmt in node.body
            if isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id != "model_config"
        }
        if node.name == "_Model" and not fields:
            continue
        classes[node.name] = fields
    return classes


def _extract_frozenset_assign(tree: ast.Module, name: str) -> set[str]:
    for node in tree.body:
        target_name = None
        value = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value = node.value
        if target_name != name or value is None:
            continue
        if (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id in {"frozenset", "set"}
            and len(value.args) == 1
            and isinstance(value.args[0], (ast.Set, ast.List, ast.Tuple))
        ):
            items: set[str] = set()
            for elt in value.args[0].elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    items.add(elt.value)
                else:
                    raise ValueError(f"non-string literal in {name}")
            return items
        raise ValueError(f"unsupported initializer for {name}")
    raise ValueError(f"missing constant {name}")


def _resolve_disposition_expr(expr: ast.expr) -> tuple[str, str | None]:
    if isinstance(expr, ast.Name) and expr.id in _DISP_ALIAS_MAP:
        return _DISP_ALIAS_MAP[expr.id]
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
        if expr.func.id == "_s" and expr.args:
            arg0 = expr.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                return ("SIDECAR", arg0.value)
            raise ValueError("SIDECAR helper _s() requires a string literal resource type")
        if expr.func.id == "_d" and expr.args:
            arg0 = expr.args[0]
            if (
                isinstance(arg0, ast.Attribute)
                and isinstance(arg0.value, ast.Name)
                and arg0.value.id == "FieldDisposition"
            ):
                return (arg0.attr, None)
        if expr.func.id == "FieldDispositionEntry":
            disp_name: str | None = None
            sidecar_type: str | None = None
            if expr.args and isinstance(expr.args[0], ast.Attribute):
                disp_name = expr.args[0].attr
            for kw in expr.keywords:
                if kw.arg == "disposition" and isinstance(kw.value, ast.Attribute):
                    disp_name = kw.value.attr
                elif (
                    kw.arg == "sidecar_resource_type"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    sidecar_type = kw.value.value
            if disp_name is not None:
                return (disp_name, sidecar_type)
    raise ValueError(f"unsupported disposition expression: {ast.dump(expr)}")


def _extract_field_dispositions(tree: ast.Module) -> dict[str, dict[str, tuple[str, str | None]]]:
    dict_node: ast.Dict | None = None
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "FIELD_DISPOSITIONS"
            and isinstance(node.value, ast.Dict)
        ):
            dict_node = node.value
            break
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "FIELD_DISPOSITIONS"
            and isinstance(node.value, ast.Dict)
        ):
            dict_node = node.value
            break
    if dict_node is None:
        raise ValueError("missing FIELD_DISPOSITIONS dict literal")

    registry: dict[str, dict[str, tuple[str, str | None]]] = {}
    for k_node, v_node in zip(dict_node.keys, dict_node.values, strict=True):
        if not isinstance(k_node, ast.Constant) or not isinstance(k_node.value, str):
            raise ValueError("FIELD_DISPOSITIONS model keys must be string literals")
        if not isinstance(v_node, ast.Dict):
            raise ValueError(f"FIELD_DISPOSITIONS[{k_node.value!r}] must be a dict literal")
        if k_node.value in registry:
            raise ValueError(f"duplicate model key in FIELD_DISPOSITIONS: {k_node.value!r}")
        entries: dict[str, tuple[str, str | None]] = {}
        for fk_node, fv_node in zip(v_node.keys, v_node.values, strict=True):
            if not isinstance(fk_node, ast.Constant) or not isinstance(fk_node.value, str):
                raise ValueError(
                    f"FIELD_DISPOSITIONS[{k_node.value!r}] field keys must be string literals"
                )
            if fk_node.value in entries:
                raise ValueError(
                    f"duplicate field key in FIELD_DISPOSITIONS[{k_node.value!r}]: {fk_node.value!r}"
                )
            disp, sidecar_type = _resolve_disposition_expr(fv_node)
            if disp == "SIDECAR" and not sidecar_type:
                raise ValueError(
                    f"{k_node.value}.{fk_node.value}: SIDECAR requires sidecar_resource_type"
                )
            if disp != "SIDECAR" and sidecar_type is not None:
                raise ValueError(
                    f"{k_node.value}.{fk_node.value}: non-SIDECAR must not set sidecar_resource_type"
                )
            entries[fk_node.value] = (disp, sidecar_type)
        registry[k_node.value] = entries
    return registry


def _extract_sidecar_producers(tree: ast.Module) -> set[str]:
    produced: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith("_plan_"):
            continue
        if node.name == "_plan_unsupported_sidecar_field_rows":
            continue
        for sub in ast.walk(node):
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id == "Change"
            ):
                for kw in sub.keywords:
                    if (
                        kw.arg == "resource_type"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str)
                    ):
                        produced.add(kw.value.value)
    return produced


def _extract_standalone_sidecar_dispatches(tree: ast.Module) -> set[str]:
    dispatched: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        # Match `if "<sidecar_type>" in actionable_types:` inside standalone sidecar block.
        test = node.test
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.In)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Name)
            and test.comparators[0].id == "actionable_types"
            and isinstance(test.left, ast.Constant)
            and isinstance(test.left.value, str)
        ):
            dispatched.add(test.left.value)
    return dispatched


def check_repo(root: Path) -> list[str]:
    errors: list[str] = []
    models_tree = _parse_file(root / _MODELS_REL)
    disp_tree = _parse_file(root / _DISPOSITIONS_REL)
    diff_tree = _parse_file(root / _DIFF_FIELDS_REL)
    apply_tree = _parse_file(root / _PAM_APPLY_REL)
    vault_tree = _parse_file(root / _VAULT_RECORDS_REL)

    model_fields = _extract_model_fields(models_tree)
    registry = _extract_field_dispositions(disp_tree)
    diffed_models = _extract_frozenset_assign(disp_tree, "DIFFED_MODEL_NAMES")
    diff_ignored_extra = _extract_frozenset_assign(disp_tree, "DIFF_IGNORED_EXTRA_KEYS")
    diff_ignored = _extract_frozenset_assign(diff_tree, "_DIFF_IGNORED_FIELDS")
    sidecar_types_apply = _extract_frozenset_assign(apply_tree, "_SIDECAR_RESOURCE_TYPES")
    sidecar_producers = _extract_sidecar_producers(vault_tree)
    sidecar_dispatches = _extract_standalone_sidecar_dispatches(apply_tree)

    # 1. Exact bijection between core/models.py and FIELD_DISPOSITIONS.
    for model_name in sorted(set(model_fields) - set(registry)):
        errors.append(f"unregistered model in core/models.py: {model_name}")
    for model_name in sorted(set(registry) - set(model_fields)):
        errors.append(f"stale model in FIELD_DISPOSITIONS: {model_name}")
    for model_name in sorted(set(model_fields) & set(registry)):
        actual = model_fields[model_name]
        declared = set(registry[model_name])
        for field_name in sorted(actual - declared):
            errors.append(f"unregistered field: {model_name}.{field_name}")
        for field_name in sorted(declared - actual):
            errors.append(f"stale field in FIELD_DISPOSITIONS: {model_name}.{field_name}")

    # 2. Diff-ignored alignment on diffed models.
    field_to_disps: dict[str, set[str]] = {}
    for model_name, fields in registry.items():
        for field_name, (disp, _sc) in fields.items():
            if model_name in diffed_models:
                field_to_disps.setdefault(field_name, set()).add(disp)
                if disp in _REQUIRED_IGNORED_DISPOSITIONS and field_name not in diff_ignored:
                    errors.append(
                        f"{model_name}.{field_name} has disposition {disp} "
                        "but is missing from _DIFF_IGNORED_FIELDS"
                    )
    for ignored_key in sorted(diff_ignored):
        disps = field_to_disps.get(ignored_key)
        if not disps:
            if ignored_key not in diff_ignored_extra:
                errors.append(
                    f"_DIFF_IGNORED_FIELDS key {ignored_key!r} is neither on a diffed model "
                    "nor listed in DIFF_IGNORED_EXTRA_KEYS"
                )
        elif "DIFFED" in disps:
            errors.append(
                f"_DIFF_IGNORED_FIELDS key {ignored_key!r} has DIFFED disposition on a diffed model"
            )

    # 3. Exact sidecar bijection across dispositions, apply set, planner, and standalone dispatch.
    registry_sidecars = {
        sc
        for fields in registry.values()
        for disp, sc in fields.values()
        if disp == "SIDECAR" and sc
    }
    sets = {
        "FIELD_DISPOSITIONS": registry_sidecars,
        "_SIDECAR_RESOURCE_TYPES": sidecar_types_apply,
        "planner_producers": sidecar_producers,
        "standalone_dispatch": sidecar_dispatches,
    }
    all_sidecars = set().union(*sets.values())
    for sidecar in sorted(all_sidecars):
        missing_in = [label for label, values in sets.items() if sidecar not in values]
        if missing_in:
            errors.append(f"sidecar {sidecar!r} missing from: {', '.join(missing_in)}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root path.")
    args = parser.parse_args(argv)
    try:
        errors = check_repo(Path(args.root).resolve())
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("status=ok schema_field_dispositions=bijection_verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
