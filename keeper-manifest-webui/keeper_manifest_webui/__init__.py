"""Keeper Manifest web UI — Keeper-styled, browser-based front-end for the keeper-manifest CLI.

The package exposes:

- :func:`keeper_manifest_webui.server.create_app` — FastAPI application factory.
- :func:`keeper_manifest_webui.server.run` — convenience launcher used by the ``keeper-manifest webui`` CLI
  command and the ``keeper-manifest-webui`` console script.

Why a thin web UI? The keeper-manifest CLI is the single source of truth for the
declarative lifecycle (validate / plan / diff / apply / import / export /
report). Re-implementing that surface in a separate Python module would
duplicate exit-code contracts, redaction, capability gating, and provider
selection. Instead the backend invokes the ``keeper-manifest`` CLI as a subprocess and
parses its existing JSON output. This keeps the web UI honest: anything you
see in the browser came out of the same binary an operator would run on the
shell, and exit codes flow through unchanged.
"""

from keeper_manifest_webui.server import create_app, run

__all__ = ["create_app", "run"]
