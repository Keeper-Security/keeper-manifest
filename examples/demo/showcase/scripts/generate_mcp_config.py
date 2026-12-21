#!/usr/bin/env python3
"""Generate ~/.keeper/keeper-mcp-config.json by recreating the cursor-mcp-device client.

Usage:
    KEEPER_CONFIG=~/.keeper/lab-commander-config.json python3 generate_mcp_config.py

This script:
  1. Authenticates with Commander using the KEEPER_CONFIG env var
  2. Removes the existing cursor-mcp-device client (if present)
  3. Creates a fresh client and captures the one-time token
  4. Exchanges the token via the KSM Python SDK to write the config JSON

Run this once after applying examples/demo/showcase/11-mcp-ksm.yaml to populate
~/.keeper/keeper-mcp-config.json so the keeper-ksm MCP server in Cursor works.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
from pathlib import Path

APP_NAME = "keeper-mcp-cursor"
CLIENT_NAME = "cursor-mcp-device"
OUTPUT_PATH = Path("~/.keeper/keeper-mcp-config.json").expanduser()


def _get_provider():
    """Return an authenticated CommanderCliProvider instance."""
    sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    return CommanderCliProvider()


def main() -> None:
    print(
        f"Authenticating via keeper-manifest provider (KEEPER_CONFIG={os.environ.get('KEEPER_CONFIG')})..."
    )
    provider = _get_provider()

    # Trigger authentication by fetching params
    params = provider._get_keeper_params()  # noqa: SLF001
    from keepercommander import api as cmd_api
    from keepercommander.commands.ksm import KSMCommand

    print("Syncing vault...")
    cmd_api.sync_down(params)

    # Find app UID from name
    app_record = KSMCommand.get_app_record(params, APP_NAME)
    if not app_record:
        sys.exit(f"KSM app '{APP_NAME}' not found - apply 11-mcp-ksm.yaml first")
    if isinstance(app_record, dict):
        app_uid = app_record.get("record_uid") or app_record.get("uid", "")
    else:
        app_uid = getattr(app_record, "record_uid", "") or str(app_record)
    print(f"Found app '{APP_NAME}' uid={app_uid}")

    # Remove existing client device so we get a fresh token
    import base64

    app_info_list = KSMCommand.get_app_info(params, app_uid) or []
    for app_info in app_info_list:
        for client in app_info.clients:
            cname = getattr(client, "name", "")
            if cname == CLIENT_NAME:
                raw_id = getattr(client, "id", b"")
                if isinstance(raw_id, bytes) and raw_id:
                    cid = base64.urlsafe_b64encode(raw_id).rstrip(b"=").decode()
                else:
                    cid = str(raw_id)
                print(f"Removing existing client '{CLIENT_NAME}' id={cid!r}...")
                try:
                    KSMCommand.remove_client(params, app_uid, [cid], force=True)
                except Exception as exc:
                    print(f"  Warning: could not remove client: {exc}")
                break

    # Create a new client device and capture the one-time token without echoing it.
    print(f"Creating new client '{CLIENT_NAME}'...")
    with contextlib.redirect_stdout(io.StringIO()):
        token_rows = KSMCommand.add_client(
            params,
            app_uid,
            count=1,
            unlock_ip=False,  # set unlock_ip=True only if the workstation IP is dynamic
            first_access_expire_on=60 * 23,  # 23 hours to complete the first SDK exchange
            access_expire_in_min=None,  # consider a finite expiry for non-demo tenants
            client_name=CLIENT_NAME,
            config_init=None,
            silent=True,
            client_type=1,
        )
    if not token_rows:
        sys.exit("add_client returned no token rows")

    token = None
    for row in token_rows if isinstance(token_rows, list) else [token_rows]:
        if isinstance(row, dict):
            token = row.get("oneTimeToken") or row.get("one_time_token")
            if token:
                break
    if not token:
        sys.exit("Could not extract oneTimeToken from add_client result")
    print("Acquired one-time token.")

    # Exchange the one-time token via the KSM Python SDK
    print(f"Initialising KSM config at {OUTPUT_PATH}...")
    try:
        from keeper_secrets_manager_core import SecretsManager
        from keeper_secrets_manager_core.storage import FileKeyValueStorage

        storage = FileKeyValueStorage(str(OUTPUT_PATH))
        sm = SecretsManager(token=token, config=storage)
        # A no-op fetch to persist the config
        sm.get_secrets([])
    except Exception as exc:
        sys.exit(f"KSM SDK exchange failed: {exc}")

    if OUTPUT_PATH.exists():
        print(f"ok  Config written to {OUTPUT_PATH}")
        print("   Restart Cursor to activate the keeper-ksm MCP server.")
    else:
        sys.exit(f"SDK ran without error but {OUTPUT_PATH} was not created")


if __name__ == "__main__":
    main()
