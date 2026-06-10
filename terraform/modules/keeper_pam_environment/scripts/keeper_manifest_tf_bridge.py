#!/usr/bin/env python3
"""
Terraform external data source bridge for Keeper Manifest.
Reads JSON query from stdin, runs keeper-manifest plan --json, returns result to stdout.
Propagates Keeper Manifest exit codes via sys.exit so Terraform sees plan/conflict failures.
Credentials are sourced exclusively from environment variables — never from query payload.
"""

import json
import os
import subprocess
import sys
from typing import Any

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
)

DEFAULT_QUERY_BYTES = 1_048_576
DEFAULT_STDOUT_BYTES = 5 * 1024 * 1024
DEFAULT_JSON_DEPTH = 64
DEFAULT_PLAN_TIMEOUT_SECONDS = 120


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
    json.dump(
        {
            "exit_code": str(exit_code),
            "create": "0",
            "update": "0",
            "delete": "0",
            "conflict": "0",
            "noop": "0",
            "manifest_name": "",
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


def main() -> None:
    """Run ``keeper-manifest plan --json`` for Terraform's external data source.

    Reads a bounded JSON query from stdin, invokes the local ``keeper-manifest`` CLI with
    a timeout, and writes string-valued JSON for Terraform. Exits non-zero
    for invalid input or Keeper Manifest failures other than informational exit code 2.
    """
    try:
        query = _read_query()
        manifest_path = _query_string(query, "manifest_path", "")
        provider = _query_string(query, "provider", "commander")
    except (json.JSONDecodeError, ResourceLimitError) as exc:
        _emit_error(str(exc))

    # Credentials must arrive via environment, not query payload (avoids Terraform state leakage)
    env = os.environ.copy()

    cmd = ["keeper-manifest", "plan", manifest_path, "--json", "--provider", provider]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=_plan_timeout_seconds(),
        )
    except (subprocess.TimeoutExpired, ResourceLimitError) as exc:
        _emit_error(str(exc))

    plan_data: dict = {}
    json_parse_error = ""
    try:
        plan_data = json_loads_limited(
            result.stdout,
            max_bytes=_max_stdout_bytes(),
            max_depth=_max_json_depth(),
            label="keeper-manifest plan stdout",
            byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
        )
        if not isinstance(plan_data, dict):
            raise ResourceLimitError("keeper-manifest plan stdout must be a JSON object")
        summary = plan_data.get("summary", {})
    except (json.JSONDecodeError, ValueError, ResourceLimitError) as exc:
        summary = {}
        json_parse_error = str(exc)

    output = {
        "exit_code": str(result.returncode),
        "create": str(summary.get("create", 0)),
        "update": str(summary.get("update", 0)),
        "delete": str(summary.get("delete", 0)),
        "conflict": str(summary.get("conflict", 0)),
        "noop": str(summary.get("noop", 0)),
        "manifest_name": str(plan_data.get("manifest_name", "")),
        "stderr": result.stderr[:500] if result.stderr else "",
        "json_parse_error": json_parse_error,
    }

    # Terraform external data source requires all values to be strings
    json.dump(output, sys.stdout)

    # Propagate non-zero exits so Terraform marks the data source as failed.
    # Exit 2 (changes present) is informational — Terraform can handle it via
    # the has_changes output; do not fail on 2.
    if result.returncode not in (0, 2):
        sys.exit(result.returncode)


if __name__ == "__main__":
    main()
