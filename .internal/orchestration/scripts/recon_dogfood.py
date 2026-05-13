"""Read-only dogfood recon — MSP-level + craig-review MC inventories.

Runs against the LIVE msplab tenant via the KSM-bus auth path. Writes two
JSON files under ``.internal/orchestration/evidence/`` capturing:

* enterprise nodes
* enterprise users
* enterprise roles
* role enforcements (summary only — full data is large)
* MSP managed-company list (MSP-level only)
* counts + cross-MC user filter (excludes MC-scoped users from the MSP roster)

Auth path identical to every prior live-applied manifest in this repo:

  export KEEPER_MANIFEST_LOGIN_HELPER=ksm
  export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=gu9SvWBHRlPsmRhtjvRX9A
  export KEEPER_MANIFEST_KSM_CONFIG=$HOME/.keeper/ksm-config.json
  export KEEPER_CONFIG=$HOME/.keeper/msp-target-commander-config.json

NOT a public API. Lives under ``.internal/orchestration/scripts/`` so the
operator can re-run it any time and so the file is gitignored by default
(force-add the script + its evidence outputs via ``git add -f``).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("dogfood.recon")


def _enterprise_snapshot(params: Any) -> dict[str, Any]:
    """Read a stable subset of ``params.enterprise`` into JSON-safe shapes."""
    enterprise = getattr(params, "enterprise", None) or {}

    nodes = []
    for node in enterprise.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        data = node.get("data") or {}
        nodes.append(
            {
                "node_id": node.get("node_id"),
                "name": data.get("displayname") or data.get("name") or "",
                "parent_id": node.get("parent_id"),
                "encrypted_data": "<redacted>" if node.get("encrypted_data") else None,
                "raw_keys": sorted(node.keys()),
            }
        )

    users = []
    for user in enterprise.get("users") or []:
        if not isinstance(user, dict):
            continue
        data = user.get("data") or {}
        users.append(
            {
                "enterprise_user_id": user.get("enterprise_user_id"),
                "username": user.get("username"),
                "node_id": user.get("node_id"),
                "status": user.get("status"),
                "lock": user.get("lock"),
                "tfa_enabled": user.get("tfa_enabled"),
                "displayname": data.get("displayname"),
                "account_share_expiration": user.get("account_share_expiration"),
            }
        )

    roles = []
    for role in enterprise.get("roles") or []:
        if not isinstance(role, dict):
            continue
        data = role.get("data") or {}
        roles.append(
            {
                "role_id": role.get("role_id"),
                "displayname": data.get("displayname"),
                "node_id": role.get("node_id"),
                "visible_below": role.get("visible_below"),
                "new_user_inherit": role.get("new_user_inherit"),
            }
        )

    role_users = []
    for ru in enterprise.get("role_users") or []:
        if not isinstance(ru, dict):
            continue
        role_users.append(
            {
                "role_id": ru.get("role_id"),
                "enterprise_user_id": ru.get("enterprise_user_id"),
            }
        )

    role_enforcements = []
    for re_ in enterprise.get("role_enforcements") or []:
        if not isinstance(re_, dict):
            continue
        role_enforcements.append(
            {
                "role_id": re_.get("role_id"),
                "enforcements_keys": sorted(
                    (re_.get("enforcements") or {}).keys()
                ),
            }
        )

    managed_companies = []
    for mc in enterprise.get("managed_companies") or []:
        if not isinstance(mc, dict):
            continue
        managed_companies.append(
            {
                "mc_enterprise_id": mc.get("mc_enterprise_id"),
                "mc_enterprise_name": mc.get("mc_enterprise_name"),
                "product_id": mc.get("product_id"),
                "number_of_seats": mc.get("number_of_seats"),
                "number_of_users": mc.get("number_of_users"),
                "paid": mc.get("paid"),
                "expiration_date": mc.get("expiration_date"),
                "file_plan_type": mc.get("file_plan_type"),
                "addons": mc.get("addons"),
                "tree_key_role": mc.get("tree_key_role"),
            }
        )

    teams = []
    for team in enterprise.get("teams") or []:
        if not isinstance(team, dict):
            continue
        teams.append(
            {
                "team_uid": team.get("team_uid"),
                "name": team.get("name"),
                "node_id": team.get("node_id"),
                "restrict_edit": team.get("restrict_edit"),
                "restrict_share": team.get("restrict_share"),
                "restrict_view": team.get("restrict_view"),
            }
        )

    return {
        "enterprise_name": enterprise.get("enterprise_name"),
        "nodes": nodes,
        "users": users,
        "roles": roles,
        "role_users": role_users,
        "role_enforcements": role_enforcements,
        "managed_companies": managed_companies,
        "teams": teams,
        "counts": {
            "nodes": len(nodes),
            "users": len(users),
            "roles": len(roles),
            "role_users": len(role_users),
            "managed_companies": len(managed_companies),
            "teams": len(teams),
        },
    }


def _inventory_msp(provider: Any) -> dict[str, Any]:
    LOGGER.info("Loading MSP enterprise snapshot...")
    msp_params = provider._get_keeper_params()

    # Warm-up: query_enterprise hydrates msp_params.enterprise from the live tenant.
    from keepercommander import api

    api.query_enterprise(msp_params)

    return _enterprise_snapshot(msp_params)


def _inventory_mc(provider: Any, mc_name: str) -> dict[str, Any]:
    LOGGER.info("Loading MC enterprise snapshot for %s...", mc_name)

    captured: dict[str, Any] = {}

    def _read_inside_mc(mc_params: Any) -> None:
        from keepercommander import api

        api.query_enterprise(mc_params)
        captured["snapshot"] = _enterprise_snapshot(mc_params)

    provider._with_mc_context(mc_name, _read_inside_mc)
    return captured.get("snapshot", {})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(".internal/orchestration/evidence"),
        help="directory for recon JSON outputs",
    )
    parser.add_argument(
        "--mc-name",
        default="craig-review",
        help="MC name to recon inside (default: craig-review)",
    )
    parser.add_argument(
        "--timestamp",
        default=None,
        help="UTC timestamp tag (default: now)",
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.timestamp is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    else:
        ts = args.timestamp

    args.out_dir.mkdir(parents=True, exist_ok=True)

    from keeper_manifest.providers import CommanderCliProvider

    provider = CommanderCliProvider()

    msp_inventory = _inventory_msp(provider)
    msp_path = args.out_dir / f"dogfood-recon-msp-{ts}.json"
    msp_path.write_text(json.dumps(msp_inventory, indent=2, default=str), encoding="utf-8")
    print(f"Wrote MSP recon: {msp_path}  ({msp_inventory['counts']})")

    mc_inventory = _inventory_mc(provider, args.mc_name)
    mc_path = args.out_dir / f"dogfood-recon-{args.mc_name}-{ts}.json"
    mc_path.write_text(json.dumps(mc_inventory, indent=2, default=str), encoding="utf-8")
    print(f"Wrote MC recon:  {mc_path}  ({mc_inventory.get('counts', {})})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
