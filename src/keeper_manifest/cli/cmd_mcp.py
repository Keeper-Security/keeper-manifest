"""MCP launcher command group."""

from __future__ import annotations

import sys

import click

EXIT_GENERIC = 1
_MCP_HELP = "Run the Keeper Manifest MCP (Model Context Protocol) server."


@click.group("mcp", help=_MCP_HELP)
def mcp_cli() -> None:
    """MCP server commands."""


@mcp_cli.command("serve")
def mcp_serve() -> None:
    """Start the Keeper Manifest MCP stdio server (JSON-RPC)."""
    try:
        from keeper_manifest_mcp_server.server import main as mcp_main  # noqa: PLC0415
    except ImportError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        click.echo(
            km_output.safe_text(
                "The MCP server ships in a separate distribution.\n"
                "Install it with: pip install keeper-manifest-mcp-server\n"
                f"  detail: {exc}",
                mode="terminal",
                allow_newlines=True,
            ),
            err=True,
        )
        sys.exit(EXIT_GENERIC)
    # Pass no arguments: ``mcp serve`` belongs to this CLI, not to the server.
    sys.exit(mcp_main([]))
