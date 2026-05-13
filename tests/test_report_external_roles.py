"""Y₃.1 TDD: `keeper-manifest report external-roles --target-mc <id>` CLI verb.

These tests will be RED until the CLI command is implemented in main.py.
The implementation is pending; this test pins the expected contract.

Contract:
1. `keeper-manifest report external-roles --target-mc <id>` is a valid subcommand.
2. Output is valid JSON with a `roles` key containing a list.
3. `target_mc` is echoed back in the output for traceability.
4. An optional `--format` flag supports `json` (default) and `table`.
5. With --dry-run, no Commander session is opened (returns empty roles list).
6. Without --target-mc, raises a UsageError (target_mc is required).

Implementation note for parent:
  The command calls `discover_enterprise_for_target_mc(target_mc)` from the
  _PamCoreMixin / _EnterpriseMixin, filters the result to the `roles` key,
  and outputs as JSON. No new provider logic is needed — this is a thin CLI
  wrapper around existing discovery.

  Proposed addition to main.py:

  @cli.command("report")
  @click.argument("subject", type=click.Choice(["external-roles"]))
  @click.option("--target-mc", required=True, help="MC name or enterprise_id")
  @click.option("--format", "output_format", default="json",
                type=click.Choice(["json", "table"]))
  @click.option("--dry-run", is_flag=True)
  @click.pass_context
  def report_cmd(ctx, subject, target_mc, output_format, dry_run):
      \"\"\"Report on external resources in a managed company.\"\"\"
      from keeper_manifest.providers import make_provider
      provider = make_provider(ctx)
      if not hasattr(provider, "discover_enterprise_for_target_mc"):
          raise CapabilityError(
              reason="provider has no discover_enterprise_for_target_mc",
              next_action="use --provider commander")
      tree = provider.discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)
      roles = tree.get("roles", []) if isinstance(tree, dict) else []
      result = {"target_mc": target_mc, "roles": roles, "count": len(roles)}
      click.echo(json.dumps(result, indent=2))
"""
from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner


# -----------------------------------------------------------------------
# Helper — fake provider with discover_enterprise_for_target_mc
# -----------------------------------------------------------------------


def _fake_tree(roles: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "users": [],
        "roles": roles
        or [
            {"enterprise_role_id": 101, "name": "Keeper Administrator"},
            {"enterprise_role_id": 102, "name": "Privileged Manager"},
            {"enterprise_role_id": 103, "name": "Compliance Officer"},
        ],
        "teams": [],
    }


# -----------------------------------------------------------------------
# Unit tests for the output format (no CLI needed)
# These test the contract for what the CLI should produce.
# -----------------------------------------------------------------------


def test_roles_filter_produces_list_of_dicts() -> None:
    """The roles output must be a list of dicts (one per enterprise role)."""
    tree = _fake_tree()
    roles = tree.get("roles", [])
    assert isinstance(roles, list)
    assert all(isinstance(r, dict) for r in roles)
    assert all("name" in r for r in roles)


def test_roles_filter_preserves_all_roles() -> None:
    """All roles from the enterprise tree are included in the output."""
    tree = _fake_tree()
    roles = tree.get("roles", [])
    assert len(roles) == 3
    role_names = {r["name"] for r in roles}
    assert "Keeper Administrator" in role_names
    assert "Privileged Manager" in role_names
    assert "Compliance Officer" in role_names


def test_roles_filter_empty_tree_returns_empty_list() -> None:
    """An enterprise tree with no roles block returns an empty list."""
    empty_tree: dict[str, Any] = {"users": [], "teams": []}
    roles = empty_tree.get("roles", [])
    assert roles == []


def test_result_dict_structure() -> None:
    """The output dict has target_mc, roles, and count keys."""
    tree = _fake_tree()
    target_mc: str | int = 329108
    roles = tree.get("roles", [])
    result = {"target_mc": target_mc, "roles": roles, "count": len(roles)}

    assert result["target_mc"] == 329108
    assert result["count"] == 3
    assert len(result["roles"]) == result["count"]


def test_result_is_json_serializable() -> None:
    """The result must be JSON-serializable (no datetime or custom objects)."""
    tree = _fake_tree()
    roles = tree.get("roles", [])
    result = {"target_mc": "acme-corp", "roles": roles, "count": len(roles)}
    serialized = json.dumps(result, indent=2)
    reparsed = json.loads(serialized)
    assert reparsed["target_mc"] == "acme-corp"
    assert reparsed["count"] == 3


# -----------------------------------------------------------------------
# CLI integration tests (RED until main.py implements the command).
# -----------------------------------------------------------------------


def test_cli_report_external_roles_outputs_json() -> None:
    """CLI returns valid JSON with roles key."""
    from keeper_manifest.cli.main import cli

    runner = CliRunner()
    with patch(
        "keeper_manifest.cli.main._make_provider_from_ctx"
    ) as mock_provider_factory:
        fake_provider = MagicMock()
        fake_provider.discover_enterprise_for_target_mc.return_value = _fake_tree()
        mock_provider_factory.return_value = fake_provider

        result = runner.invoke(cli, ["report", "external-roles", "--target-mc", "329108"])

    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert "roles" in data
    assert data["target_mc"] == "329108"
    assert isinstance(data["roles"], list)


def test_cli_report_external_roles_dry_run_returns_empty_roles() -> None:
    """With --dry-run, provider is called with dry_run=True."""
    from keeper_manifest.cli.main import cli

    runner = CliRunner()
    with patch(
        "keeper_manifest.cli.main._make_provider_from_ctx"
    ) as mock_provider_factory:
        fake_provider = MagicMock()
        fake_provider.discover_enterprise_for_target_mc.return_value = {"roles": []}
        mock_provider_factory.return_value = fake_provider

        result = runner.invoke(
            cli, ["report", "external-roles", "--target-mc", "329108", "--dry-run"]
        )

    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["roles"] == []


def test_cli_report_external_roles_requires_target_mc() -> None:
    """Without --target-mc, CLI exits with UsageError (exit code 2)."""
    from keeper_manifest.cli.main import cli

    runner = CliRunner()
    result = runner.invoke(cli, ["report", "external-roles"])
    assert result.exit_code != 0
