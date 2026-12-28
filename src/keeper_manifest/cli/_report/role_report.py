"""Enterprise role-report: role-list + per-role JSON + enforcement catalog."""

from __future__ import annotations

import json
from typing import Any

import keeper_manifest._obs as _obs
import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import (
    build_envelope,
    parse_report_json_array,
    prepare_report_rows,
)
from keeper_manifest.core.errors import CapabilityError

_ROLE_LIST_COLUMNS = ("role_id", "name", "node")
_ROLE_BATCH_CHUNK_SIZE = 200


def _enforcement_catalog_keys() -> tuple[list[str], int]:
    from keeper_manifest.providers._commander_facade import commander_module

    kc_constants = commander_module("keepercommander.constants")
    keys = sorted({key for _, key, _ in kc_constants.enforcement_list()})
    return keys, len(keys)


def _role_list_argv(*, node: str | None) -> list[str]:
    argv = [
        "enterprise-info",
        "-r",
        "-v",
        "--format",
        "json",
        "--columns",
        ",".join(_ROLE_LIST_COLUMNS),
    ]
    if node:
        argv.extend(["--node", node])
    return argv


def _parse_role_info_stdout(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text:
        raise CapabilityError(
            reason="enterprise-role JSON stdout was empty",
            next_action="run `keeper enterprise-role <ROLE> --format json` manually",
        )
    try:
        parsed: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CapabilityError(
            reason=f"enterprise-role returned non-JSON stdout: {exc}",
            context={"head": text[:400]},
            next_action="inspect Commander output format",
        ) from exc

    if isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, list):
        if len(parsed) != 1:
            raise CapabilityError(
                reason="enterprise-role JSON list must contain exactly one role object",
                context={"sample": str(parsed)[:200]},
                next_action="use a single role argument with `--format json`",
            )
        item = parsed[0]
        if not isinstance(item, dict):
            raise CapabilityError(
                reason="enterprise-role JSON row was not an object",
                context={"sample": str(item)[:200]},
                next_action="upgrade Keeper Commander to a compatible version",
            )
        return item

    raise CapabilityError(
        reason="unexpected enterprise-role JSON type",
        context={"sample": str(parsed)[:200]},
        next_action="inspect Commander stdout",
    )


def _validate_single_role_id(role_info: dict[str, Any], *, expected_id: str) -> None:
    returned_id = role_info.get("role_id")
    if returned_id is not None and str(returned_id) != str(expected_id):
        raise CapabilityError(
            reason="enterprise-role response role_id did not match requested role",
            context={"requested_role_id": str(expected_id), "returned_role_id": str(returned_id)},
            next_action="verify the requested enterprise role exists and retry",
        )


def _validate_chunk_role_items(
    chunk_items: list[dict[str, Any]],
    *,
    requested_ids: list[str],
) -> None:
    if len(chunk_items) != len(requested_ids):
        raise CapabilityError(
            reason=(
                f"enterprise-role batch returned {len(chunk_items)} role objects "
                f"for {len(requested_ids)} requested roles"
            ),
            context={"requested_count": len(requested_ids), "returned_count": len(chunk_items)},
            next_action="verify all requested enterprise roles exist and retry",
        )
    seen_non_null_ids: set[str] = set()
    for expected_id, item in zip(requested_ids, chunk_items, strict=True):
        _validate_single_role_id(item, expected_id=expected_id)
        returned_id = item.get("role_id")
        if returned_id is not None:
            rid_str = str(returned_id)
            if rid_str in seen_non_null_ids:
                raise CapabilityError(
                    reason="enterprise-role batch response contained duplicate role_id",
                    context={"duplicate_role_id": rid_str},
                    next_action="verify Commander enterprise-role JSON output and retry",
                )
            seen_non_null_ids.add(rid_str)


def _parse_role_batch_stdout(
    raw: str,
    *,
    requested_ids: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    if len(requested_ids) == 1:
        single_item = _parse_role_info_stdout(raw)
        _validate_single_role_id(single_item, expected_id=requested_ids[0])
        return [single_item], False

    text = (raw or "").strip()
    if not text:
        raise CapabilityError(
            reason="enterprise-role JSON stdout was empty",
            next_action="run `keeper enterprise-role <ROLE...> --format json` manually",
        )
    try:
        parsed: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CapabilityError(
            reason=f"enterprise-role returned non-JSON stdout: {exc}",
            context={"head": text[:400]},
            next_action="inspect Commander output format",
        ) from exc

    if isinstance(parsed, dict):
        # Custom per-role queue stubs return the first requested role object even when passed
        # multiple IDs, whereas Commander unwraps a single remaining role when all other IDs in
        # a 2-role chunk were missing. Only permit per-role fallback when role_id matches chunk[0].
        _validate_single_role_id(parsed, expected_id=requested_ids[0])
        return [parsed], True

    if isinstance(parsed, list):
        for item in parsed:
            if not isinstance(item, dict):
                raise CapabilityError(
                    reason="enterprise-role JSON row was not an object",
                    context={"sample": str(item)[:200]},
                    next_action="upgrade Keeper Commander to a compatible version",
                )
        if len(parsed) != len(requested_ids):
            raise CapabilityError(
                reason=(
                    f"enterprise-role batch returned {len(parsed)} role objects "
                    f"for {len(requested_ids)} requested roles"
                ),
                context={"requested_count": len(requested_ids), "returned_count": len(parsed)},
                next_action="verify all requested enterprise roles exist and retry",
            )
        by_id: dict[str, dict[str, Any]] = {}
        for item in parsed:
            rid_val = item.get("role_id")
            if rid_val is not None:
                by_id[str(rid_val)] = item
        if len(by_id) == len(requested_ids) and all(rid in by_id for rid in requested_ids):
            return [by_id[rid] for rid in requested_ids], False
        raise CapabilityError(
            reason="enterprise-role batch response role_id set did not match requested roles",
            context={"requested_count": len(requested_ids)},
            next_action="verify Commander enterprise-role JSON output and retry",
        )

    raise CapabilityError(
        reason="unexpected enterprise-role JSON type",
        context={"sample": str(parsed)[:200]},
        next_action="inspect Commander stdout",
    )


def _summarize_role(*, role_info: dict[str, Any]) -> dict[str, Any]:
    enforcements = role_info.get("enforcements") or {}
    if not isinstance(enforcements, dict):
        enforcements = {}

    return {
        "role_id": role_info.get("role_id"),
        "name": role_info.get("name"),
        "node_id": role_info.get("node_id"),
        "node_path": role_info.get("node_name"),
        "default_role": bool(role_info.get("default_role")),
        "enforcements": enforcements,
        "enforcement_policy_count": len(enforcements),
        "member_users": role_info.get("users") or [],
        "member_teams": role_info.get("teams") or [],
        "scoped_nodes": role_info.get("managed_nodes") or [],
    }


def run_role_report(
    *,
    node: str | None = None,
    role: str | None = None,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """List roles (``enterprise-info -r``) and enrich in batches via ``enterprise-role --format json``."""
    with (
        _obs.phase_span("role_report"),
        keeper_runner.open_in_process_report_session(
            keeper_bin=keeper_bin,
            config_file=config_file,
            password=password,
        ),
    ):
        catalog_keys, catalog_count = _enforcement_catalog_keys()
        list_raw = keeper_runner.run_keeper_batch(
            _role_list_argv(node=node),
            keeper_bin=keeper_bin,
            config_file=config_file,
            password=password,
        )
        list_raw = keeper_runner.extract_json_array_stdout(list_raw)
        list_rows = parse_report_json_array(
            list_raw,
            command="enterprise-info -r -v --format json",
        )

        if role:
            wanted = str(role).strip().lower()
            list_rows = [
                row
                for row in list_rows
                if str(row.get("role_id", "")).lower() == wanted
                or str(row.get("name", "")).lower() == wanted
            ]

        requested_role_ids = [
            str(row["role_id"]) for row in list_rows if row.get("role_id") is not None
        ]
        merged: list[dict[str, Any]] = []
        for offset in range(0, len(requested_role_ids), _ROLE_BATCH_CHUNK_SIZE):
            chunk = requested_role_ids[offset : offset + _ROLE_BATCH_CHUNK_SIZE]
            info_raw = keeper_runner.run_keeper_batch(
                ["enterprise-role", *chunk, "--format", "json"],
                keeper_bin=keeper_bin,
                config_file=config_file,
                password=password,
            )
            batch_items, needs_single_fallback = _parse_role_batch_stdout(
                info_raw,
                requested_ids=chunk,
            )
            chunk_items = list(batch_items)
            if needs_single_fallback:
                for rid in chunk[1:]:
                    single_raw = keeper_runner.run_keeper_batch(
                        ["enterprise-role", rid, "--format", "json"],
                        keeper_bin=keeper_bin,
                        config_file=config_file,
                        password=password,
                    )
                    single_info = _parse_role_info_stdout(single_raw)
                    _validate_single_role_id(single_info, expected_id=rid)
                    chunk_items.append(single_info)
            _validate_chunk_role_items(chunk_items, requested_ids=chunk)
            for role_info in chunk_items:
                merged.append(_summarize_role(role_info=role_info))

        fingerprint_keys = (
            "role_id",
            "node_id",
            "team_id",
            "user_id",
            "team_uid",
        )
        sanitized_rows = prepare_report_rows(
            merged,
            sanitize_uids=sanitize_uids,
            quiet=quiet,
            fingerprint_keys=fingerprint_keys,
        )

        return build_envelope(
            command="role-report",
            rows=sanitized_rows,
            meta={
                "sources": [
                    "enterprise-info -r (role-list)",
                    "enterprise-role --format json (role-info)",
                    "keepercommander.constants.enforcement_list (enforcement-list)",
                ],
                "role_list_columns": list(_ROLE_LIST_COLUMNS),
                "node": node or "",
                "role_filter": role or "",
                "quiet": quiet,
                "sanitize_uids": sanitize_uids,
                "role_count": len(sanitized_rows),
                "enforcement_catalog_count": catalog_count,
                "enforcement_catalog_keys": catalog_keys,
            },
        )
