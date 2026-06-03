#!/usr/bin/env python3
"""Bulk-toggle RDP connection settings (drive/audio/clipboard/printer redirection,
or any other key inside ``pamSettings.connection``) across PAM Machine records.

Why this exists
---------------
``pam connection edit`` (``PAMConnectionEditCommand`` in
``keepercommander.commands.tunnel_and_connections``) exposes only a small
slice of the connection settings: ``protocol``, ``connections``,
``connections_recording``, ``typescript_recording``, ``connections_override_port``,
``admin``, ``launch_user``, ``key_events``. There is **no** Commander CLI flag
for drive (a.k.a. device) redirection.

The actual redirection options live inside the record's typed
``pamSettings`` field, which is a JSON blob shaped like::

    {
      "type": "pamSettings",
      "value": [
        {
          "connection": {
            "protocol": "rdp",
            "port": "3389",
            "<your-redirection-key>": "<true|false|per-user|per-resource>",
            ...
          }
        }
      ]
    }

So we read the record, mutate the connection map in-place, and write it back
via ``record_management.update_record`` (the same path Commander itself uses).

Usage
-----
    # 1. Inspect — list every pamMachine and dump its current connection map.
    python set_rdp_redirection.py --inspect

    # 2. Dry-run — show what would change, no writes.
    python set_rdp_redirection.py \\
        --field enable_drive_redirection=true \\
        --dry-run

    # 3. Live — same command without --dry-run actually writes.
    python set_rdp_redirection.py \\
        --field enable_drive_redirection=true

    # Scope to a single shared folder (safer for first runs):
    python set_rdp_redirection.py \\
        --folder-uid <SHARED_FOLDER_UID> \\
        --field enable_drive_redirection=true \\
        --dry-run

    # Multiple fields in one pass:
    python set_rdp_redirection.py \\
        --field enable_drive_redirection=true \\
        --field enable_printing=true \\
        --field disable_audio=false \\
        --dry-run

Prereqs
-------
    pip install keepercommander

    Either:
      a) ``keeper shell`` once to log in (the default config at
         ~/.keeper/config.json will be picked up); or
      b) export ``KEEPER_CONFIG`` to a config.json with persistent device token.

Field-name note
---------------
The exact key Keeper writes inside ``pamSettings.connection`` for drive
redirection is **not stable across releases** and is not exposed via
``pam connection edit``. ``--inspect`` first; pick the key you actually see;
then set it. Running blindly with a guessed key is the #1 way to ship a
nice-looking no-op.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Iterable, Mapping
from typing import Any

LOG = logging.getLogger("set_rdp_redirection")


def _parse_field_arg(raw: str) -> tuple[str, Any]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError(
            f"--field expects key=value, got {raw!r}",
        )
    key, _, val = raw.partition("=")
    key = key.strip()
    val = val.strip()
    if not key:
        raise argparse.ArgumentTypeError("--field key is empty")
    # Coerce booleans / ints; leave everything else as a string.
    lowered = val.lower()
    if lowered in {"true", "false"}:
        return key, lowered == "true"
    if lowered in {"null", "none"}:
        return key, None
    try:
        return key, int(val)
    except ValueError:
        return key, val


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Bulk toggle RDP redirection settings on PAM Machine records.",
    )
    p.add_argument(
        "--field",
        action="append",
        type=_parse_field_arg,
        default=[],
        metavar="KEY=VALUE",
        help=(
            "Field inside pamSettings.connection to set. Repeatable. "
            "Example: --field enable_drive_redirection=true. "
            "Booleans (true/false), ints, and strings are recognized."
        ),
    )
    scope = p.add_mutually_exclusive_group()
    scope.add_argument(
        "--folder-uid",
        help="Limit to records inside this shared-folder UID (recursive).",
    )
    scope.add_argument(
        "--all",
        action="store_true",
        help="Operate on every pamMachine record visible to the logged-in user.",
    )
    p.add_argument(
        "--protocol",
        default="rdp",
        help="Only touch records whose pamSettings.connection.protocol matches this (default: rdp). Use '*' to match any.",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the diff without writing.",
    )
    p.add_argument(
        "--inspect",
        action="store_true",
        help="Just dump the current pamSettings.connection of every matched record. Implies --dry-run.",
    )
    p.add_argument(
        "--config",
        default=None,
        help="Path to Commander config.json (defaults to ~/.keeper/config.json).",
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
    )
    args = p.parse_args(argv)

    if not args.inspect and not args.field:
        p.error("either --inspect or at least one --field is required")
    if not args.folder_uid and not args.all and not args.inspect:
        p.error("specify --folder-uid <UID> or --all (use --inspect to preview without scope)")
    return args


# --- Commander wiring -----------------------------------------------------


def _login(config_path: str | None) -> Any:
    """Return a logged-in KeeperParams. Uses persistent token if available."""
    try:
        from keepercommander import api
        from keepercommander.params import KeeperParams
    except ImportError as exc:  # pragma: no cover
        sys.exit(
            f"keepercommander not installed in this interpreter: {exc}\n"
            f"Try: pip install keepercommander",
        )

    params = KeeperParams()
    if config_path:
        params.config_filename = config_path
    api.login(params)
    if not params.session_token:
        sys.exit("login failed — run `keeper shell` once first to register the device.")
    api.sync_down(params)
    return params


def _iter_pam_machines(params: Any, folder_uid: str | None) -> Iterable[Any]:
    """Yield every pamMachine TypedRecord visible to the session.

    If ``folder_uid`` is set, restrict to records that live inside the named
    shared folder (or any of its subfolders).
    """
    from keepercommander import vault

    allowed_uids: set[str] | None = None
    if folder_uid:
        allowed_uids = set()
        stack: list[str] = [folder_uid]
        while stack:
            fuid = stack.pop()
            for ruid in params.subfolder_record_cache.get(fuid, []) or []:
                allowed_uids.add(ruid)
            for child_uid, child in params.folder_cache.items():
                if getattr(child, "parent_uid", None) == fuid:
                    stack.append(child_uid)
        if not allowed_uids:
            LOG.warning(
                "no records found under folder %s — confirm it's a shared folder UID, not a record UID.",
                folder_uid,
            )

    for uid in list(params.record_cache.keys()):
        if allowed_uids is not None and uid not in allowed_uids:
            continue
        try:
            rec = vault.KeeperRecord.load(params, uid)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(rec, vault.TypedRecord):
            continue
        if rec.record_type != "pamMachine":
            continue
        yield rec


def _pam_settings_field(record: Any) -> Any | None:
    """Return the pamSettings TypedField (the one whose .type == 'pamSettings')."""
    for field in list(record.fields) + list(record.custom):
        if getattr(field, "type", None) == "pamSettings":
            return field
    return None


def _connection_map(field: Any) -> dict[str, Any] | None:
    """Return the mutable connection dict inside pamSettings.value[0]."""
    if not field.value:
        return None
    head = field.value[0]
    if not isinstance(head, dict):
        return None
    connection = head.get("connection")
    if not isinstance(connection, dict):
        connection = {}
        head["connection"] = connection
    return connection


def _matches_protocol(connection: Mapping[str, Any], desired: str) -> bool:
    if desired == "*":
        return True
    proto = (connection.get("protocol") or "").strip().lower()
    return proto == desired.strip().lower()


def _apply_field_updates(
    connection: dict[str, Any],
    updates: list[tuple[str, Any]],
) -> list[tuple[str, Any, Any]]:
    """Apply updates in-place. Return [(key, before, after), ...] for the diff."""
    diff: list[tuple[str, Any, Any]] = []
    for key, new_value in updates:
        before = connection.get(key, "<unset>")
        if before == new_value:
            continue
        connection[key] = new_value
        diff.append((key, before, new_value))
    return diff


def _write_record(params: Any, record: Any) -> None:
    from keepercommander import api, record_management

    record_management.update_record(params, record)
    api.sync_down(params)


# --- Main ----------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
    )

    params = _login(args.config)
    LOG.info("logged in as %s; %d records in cache", params.user, len(params.record_cache))

    matched = 0
    changed = 0
    skipped_no_settings = 0
    skipped_wrong_protocol = 0

    for record in _iter_pam_machines(params, args.folder_uid):
        field = _pam_settings_field(record)
        if field is None:
            skipped_no_settings += 1
            continue
        connection = _connection_map(field)
        if connection is None:
            skipped_no_settings += 1
            continue
        if not _matches_protocol(connection, args.protocol):
            skipped_wrong_protocol += 1
            continue
        matched += 1

        if args.inspect:
            print(f"\n=== {record.record_uid} :: {record.title}")
            print(json.dumps(connection, indent=2, sort_keys=True))
            continue

        diff = _apply_field_updates(connection, args.field)
        if not diff:
            LOG.debug("%s (%s): already at desired state", record.record_uid, record.title)
            continue

        diff_str = ", ".join(f"{k}: {b!r} -> {a!r}" for k, b, a in diff)
        if args.dry_run:
            LOG.info("[dry-run] %s (%s) :: %s", record.record_uid, record.title, diff_str)
            changed += 1
            continue

        try:
            _write_record(params, record)
        except Exception as exc:  # noqa: BLE001
            LOG.error("FAILED %s (%s): %s", record.record_uid, record.title, exc)
            continue
        LOG.info("updated  %s (%s) :: %s", record.record_uid, record.title, diff_str)
        changed += 1

    summary = (
        f"\nMatched {matched} pamMachine record(s); "
        f"{'would change' if args.dry_run else 'changed'} {changed}; "
        f"skipped {skipped_no_settings} without pamSettings, "
        f"{skipped_wrong_protocol} with non-{args.protocol} protocol."
    )
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
