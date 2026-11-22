#!/usr/bin/env python3
"""
Terraform external data source bridge for Keeper Manifest.
100% Python standard library only (no `import keeper_manifest` required — works
with system `python3` and standalone Rust `keeper-manifest-rs` binaries).

Reads a bounded JSON query from stdin, runs `keeper-manifest plan --json` (or
`validate --json` when command == "validate"), and emits string-valued JSON to
stdout for Terraform's `data.external`.

Credentials are sourced exclusively from environment variables — never from the
Terraform query payload.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_QUERY_BYTES = 1_048_576
DEFAULT_STDOUT_BYTES = 5 * 1024 * 1024
DEFAULT_JSON_DEPTH = 64
DEFAULT_PLAN_TIMEOUT_SECONDS = 120


class ResourceLimitError(ValueError):
    """Raised when stdin query or CLI stdout exceeds byte/depth bounds."""


def positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ResourceLimitError(f"{name} must be a positive integer") from exc
    if value < 1:
        raise ResourceLimitError(f"{name} must be >= 1")
    return value


def _check_json_depth(node: Any, *, max_depth: int, depth_limit_name: str, depth: int = 1) -> None:
    if depth > max_depth:
        raise ResourceLimitError(f"JSON nesting depth exceeded {depth_limit_name}={max_depth}")
    if isinstance(node, dict):
        for val in node.values():
            if isinstance(val, (dict, list)):
                _check_json_depth(
                    val, max_depth=max_depth, depth_limit_name=depth_limit_name, depth=depth + 1
                )
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                _check_json_depth(
                    item, max_depth=max_depth, depth_limit_name=depth_limit_name, depth=depth + 1
                )


def json_loads_limited(
    raw: str | bytes,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
    byte_limit_name: str,
    depth_limit_name: str,
) -> Any:
    raw_bytes = raw if isinstance(raw, (bytes, bytearray)) else raw.encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise ResourceLimitError(f"{label} exceeds {byte_limit_name}={max_bytes} bytes")
    text = raw_bytes.decode("utf-8") if isinstance(raw_bytes, (bytes, bytearray)) else raw
    parsed = json.loads(text)
    _check_json_depth(parsed, max_depth=max_depth, depth_limit_name=depth_limit_name)
    return parsed


def _max_query_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES", DEFAULT_QUERY_BYTES)


def _max_stdout_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES", DEFAULT_STDOUT_BYTES)


def _max_json_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH", DEFAULT_JSON_DEPTH)


def _plan_timeout_seconds() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_TF_BRIDGE_TIMEOUT_SECONDS", DEFAULT_PLAN_TIMEOUT_SECONDS
    )


def _read_query() -> dict[str, Any]:
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    raw = stream.read(_max_query_bytes() + 1)
    query = json_loads_limited(
        raw,
        max_bytes=_max_query_bytes(),
        max_depth=_max_json_depth(),
        label="Terraform bridge query",
        byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES",
        depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
    )
    if not isinstance(query, dict):
        raise ResourceLimitError("Terraform bridge query must be a JSON object")
    return query


def _emit_error(message: str, exit_code: int = 1) -> None:
    sys.stderr.write(f"{message}\n")
    json.dump(
        {
            "exit_code": str(exit_code),
            "create": "0",
            "update": "0",
            "delete": "0",
            "conflict": "0",
            "noop": "0",
            "skip": "0",
            "manifest_name": "",
            "plan_digest": "",
            "stderr": message[:500],
            "json_parse_error": message,
        },
        sys.stdout,
    )
    sys.exit(exit_code)


def _query_string(query: dict[str, Any], key: str, default: str) -> str:
    value = query.get(key, default)
    if not isinstance(value, str):
        raise ResourceLimitError(f"Terraform bridge query field {key!r} must be a string")
    return value


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


_TOP_LEVEL_NAME_RE = re.compile(r"^(?:manifest_name|name)\s*:\s*(.+?)\s*$")


def _infer_manifest_name(manifest_path: str) -> str:
    """Infer effective manifest_name from a YAML/JSON manifest without third-party libs."""
    path = Path(manifest_path)
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                explicit = doc.get("manifest_name") or doc.get("name")
                if isinstance(explicit, str) and explicit.strip():
                    return explicit.strip()
        except json.JSONDecodeError:
            pass
    for line in text.splitlines():
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        match = _TOP_LEVEL_NAME_RE.match(line)
        if not match:
            continue
        raw_val = match.group(1).strip()
        if raw_val and raw_val[0] in {"'", '"'}:
            quote = raw_val[0]
            end = raw_val.find(quote, 1)
            if end > 1:
                candidate = raw_val[1:end].strip()
                if candidate:
                    return candidate
        else:
            candidate = raw_val.split("#", 1)[0].strip()
            if candidate and candidate not in {"null", "~"}:
                return candidate
    return path.stem


def _validate_destroy_manifest_name(
    *,
    destroy_behavior: str,
    destroy_manifest_path: str,
    primary_manifest_name: str,
) -> str | None:
    """Return an error string if destroy_manifest_path cannot match primary manifest ownership."""
    if destroy_behavior != "apply_destroy_manifest" or not destroy_manifest_path:
        return None
    target = Path(destroy_manifest_path)
    if not target.is_file():
        return f"destroy_manifest_path {destroy_manifest_path!r} does not exist or is not a file"
    if not primary_manifest_name:
        return None
    try:
        destroy_name = _infer_manifest_name(destroy_manifest_path)
    except OSError as exc:
        return f"failed to read destroy_manifest_path {destroy_manifest_path!r}: {exc}"
    if destroy_name != primary_manifest_name:
        return (
            f"destroy_manifest_path manifest_name {destroy_name!r} does not match "
            f"manifest_path manifest_name {primary_manifest_name!r}; set matching "
            f"'name: {primary_manifest_name}' in {destroy_manifest_path} so "
            f"--allow-delete ownership checks do not silently skip records"
        )
    return None


def _plan_change_digest(summary: dict[str, Any], changes: Any) -> str:
    """Deterministic digest of planned deltas (excludes volatile stderr)."""
    normalized = {
        "create": int(summary.get("create", 0) or 0),
        "update": int(summary.get("update", 0) or 0),
        "delete": int(summary.get("delete", 0) or 0),
        "conflict": int(summary.get("conflict", 0) or 0),
        "noop": int(summary.get("noop", 0) or 0),
        "skip": int(summary.get("skip", 0) or 0),
        "changes": [
            {
                "kind": c.get("kind"),
                "uid_ref": c.get("uid_ref"),
                "resource_type": c.get("resource_type"),
                "after": c.get("after"),
            }
            for c in (changes if isinstance(changes, list) else [])
            if isinstance(c, dict) and c.get("kind") in {"create", "update", "delete", "conflict"}
        ],
    }
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def main() -> None:
    """Run ``keeper-manifest plan --json`` (or ``validate --json``) for Terraform's external data source."""
    try:
        query = _read_query()
        manifest_path = _query_string(query, "manifest_path", "")
        provider = _query_string(query, "provider", "commander")
        command = _query_string(query, "command", "plan").strip() or "plan"
        km_bin = (
            _query_string(query, "keeper_manifest_bin", "keeper-manifest").strip()
            or "keeper-manifest"
        )
        config_path = _query_string(query, "config_path", "").strip()
        folder_uid = _query_string(query, "folder_uid", "").strip()
        extra_args_raw = _query_string(query, "extra_args", "").strip()
        allow_delete = _truthy(_query_string(query, "allow_delete", "false"))
        fail_on_conflict = _truthy(_query_string(query, "fail_on_conflict", "true"))
        destroy_behavior = _query_string(query, "destroy_behavior", "none").strip() or "none"
        destroy_manifest_path = _query_string(query, "destroy_manifest_path", "").strip()
    except (json.JSONDecodeError, ResourceLimitError) as exc:
        _emit_error(str(exc))

    # Credentials must arrive via environment, not query payload (avoids Terraform state leakage)
    env = os.environ.copy()
    if config_path:
        env["KEEPER_CONFIG"] = config_path

    extra_args = shlex.split(extra_args_raw) if extra_args_raw else []

    if command == "validate":
        cmd = [km_bin, "validate", manifest_path, "--json", *extra_args]
    else:
        cmd = [km_bin]
        if folder_uid:
            cmd.extend(["--folder-uid", folder_uid])
        cmd.extend(["plan", manifest_path, "--json", "--provider", provider])
        if allow_delete:
            cmd.append("--allow-delete")
        cmd.extend(extra_args)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=_plan_timeout_seconds(),
        )
    except FileNotFoundError as exc:
        _emit_error(
            f"keeper-manifest executable {km_bin!r} not found on PATH: {exc}",
            exit_code=1,
        )
    except (subprocess.TimeoutExpired, ResourceLimitError, OSError) as exc:
        _emit_error(str(exc), exit_code=1)

    plan_data: dict[str, Any] = {}
    json_parse_error = ""
    summary: dict[str, Any] = {}
    has_summary = False
    try:
        plan_data = json_loads_limited(
            result.stdout,
            max_bytes=_max_stdout_bytes(),
            max_depth=_max_json_depth(),
            label=f"keeper-manifest {command} stdout",
            byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
        )
        if not isinstance(plan_data, dict):
            raise ResourceLimitError(f"keeper-manifest {command} stdout must be a JSON object")
        if command == "validate":
            has_summary = True
            summary = {}
        else:
            raw_summary = plan_data.get("summary")
            if isinstance(raw_summary, dict):
                summary = raw_summary
                has_summary = True
            else:
                json_parse_error = "keeper-manifest plan JSON missing required 'summary' object"
    except (json.JSONDecodeError, ValueError, ResourceLimitError) as exc:
        summary = {}
        json_parse_error = str(exc)

    primary_manifest_name = str(plan_data.get("manifest_name", "") or "").strip()
    if command != "validate" and not json_parse_error:
        destroy_err = _validate_destroy_manifest_name(
            destroy_behavior=destroy_behavior,
            destroy_manifest_path=destroy_manifest_path,
            primary_manifest_name=primary_manifest_name,
        )
        if destroy_err:
            _emit_error(destroy_err, exit_code=1)

    plan_digest = (
        _plan_change_digest(summary, plan_data.get("changes"))
        if has_summary and command != "validate"
        else ""
    )

    output = {
        "exit_code": str(result.returncode),
        "create": str(summary.get("create", 0)),
        "update": str(summary.get("update", 0)),
        "delete": str(summary.get("delete", 0)),
        "conflict": str(summary.get("conflict", 0)),
        "noop": str(summary.get("noop", 0)),
        "skip": str(summary.get("skip", 0)),
        "manifest_name": primary_manifest_name,
        "plan_digest": plan_digest,
        "stderr": result.stderr[:500] if result.stderr else "",
        "json_parse_error": json_parse_error,
    }

    # Terraform external data source requires all values to be strings
    json.dump(output, sys.stdout)

    # TF-05: Fail non-zero whenever stdout JSON could not be parsed or lacks `summary`
    # (prevents schema validation exit code 2 from masquerading as valid plan changes).
    if json_parse_error or (command != "validate" and not has_summary):
        sys.stderr.write(f"{json_parse_error or result.stderr or 'keeper-manifest plan failed'}\n")
        sys.exit(1)

    if command == "validate":
        if result.returncode != 0 or plan_data.get("valid") is False:
            sys.stderr.write(f"{result.stderr or 'keeper-manifest validate failed'}\n")
            sys.exit(result.returncode or 2)
        return

    # Exit 4 (conflicts): respect fail_on_conflict flag so `has_conflicts` output is reachable
    # when operators set fail_on_conflict = false.
    if result.returncode == 4 and not fail_on_conflict:
        return

    # Exit 0 (clean) and exit 2 (changes present with valid summary JSON) are informational.
    if result.returncode not in (0, 2):
        sys.stderr.write(
            f"{result.stderr or f'keeper-manifest plan exited {result.returncode}'}\n"
        )
        sys.exit(result.returncode)


if __name__ == "__main__":
    main()
