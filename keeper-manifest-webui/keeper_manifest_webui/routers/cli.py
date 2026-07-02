"""Constrained CLI execution route for the WebUI app."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any

from fastapi import FastAPI, HTTPException
from keeper_manifest.core.redact import _redact_argv, _redact_string

from keeper_manifest_webui import server as srv
from keeper_manifest_webui.models import CliExecuteRequest, CommandResult
from keeper_manifest_webui.providers import provider_environment

_ALLOWED_EXECUTABLES = ("keeper-manifest", "keeper")


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def register_cli_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.post("/api/cli/execute", dependencies=auth)
    def cli_execute(req: CliExecuteRequest) -> CommandResult:
        try:
            tokens = shlex.split(req.command)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid command string or unmatched quotes: {exc}"
            )

        if not tokens:
            raise HTTPException(status_code=400, detail="Command cannot be empty")

        exe = tokens[0]
        args = tokens[1:]

        # Validate that we only run keeper-manifest or keeper
        if exe not in _ALLOWED_EXECUTABLES:
            raise HTTPException(
                status_code=400,
                detail="Security violation: only 'keeper-manifest' and 'keeper' (Keeper Commander) CLI commands are permitted.",
            )

        # Validate provider and handle errors gracefully
        try:
            provider = srv._validate_provider(req.provider)
        except srv.InvalidProviderError as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc),
            )

        # Reject any tokens containing command execution/shell-spawning keywords or options
        blocked_keywords = {
            "run",
            "exec",
            "shell",
            "system",
            "sh",
            "bash",
            "python",
            "cmd",
            "powershell",
            "zsh",
            "eval",
            "subprocess",
            "spawn",
            "os",
        }
        for token in tokens:
            token_lower = token.lower()
            if token_lower in blocked_keywords or any(
                bk in token_lower for bk in ("--run", "--exec", "--shell", "--system")
            ):
                raise HTTPException(
                    status_code=400,
                    detail=f"Security violation: Prohibited execution or shell-spawning parameter detected: '{token}'",
                )

        value_flags = {"--provider", "--folder-uid", "--target-mc", "--config"}

        def _first_subcommand(tokens: list[str]) -> str | None:
            skip_next = False
            for token in tokens:
                if skip_next:
                    skip_next = False
                    continue
                if token in value_flags:
                    skip_next = True
                    continue
                if not token.startswith("-"):
                    return token
            return None

        # Enforce strict subcommand allowlist
        if exe == "keeper-manifest":
            subcommand = _first_subcommand(args)

            allowed_subcommands = {
                "plan",
                "apply",
                "validate",
                "diff",
                "discover",
                "history",
                "adopt",
                "snapshot",
                "verify",
                "staleness",
                "orphan-detect",
                "rotation-coverage",
                "env",
                "pull",
                "scan",
                "shim-info",
                "bundle",
            }
            if subcommand is not None and subcommand not in allowed_subcommands:
                raise HTTPException(
                    status_code=400,
                    detail=f"Security violation: subcommand '{subcommand}' is not permitted.",
                )
            if subcommand == "run" or "run" in tokens:
                raise HTTPException(
                    status_code=400,
                    detail="Security violation: 'run' subcommand/passthrough is strictly prohibited.",
                )
        else:  # exe == "keeper"
            subcommand = _first_subcommand(args)

            allowed_keeper_subcommands = {"whoami", "version", "status", "pam", "ls", "sync-down"}
            if subcommand is not None and subcommand not in allowed_keeper_subcommands:
                raise HTTPException(
                    status_code=400,
                    detail=f"Security violation: Keeper Commander subcommand '{subcommand}' is not permitted.",
                )

        # Set up environment variables matching the active provider
        env = provider_environment(provider, srv._PROVIDERS_CONFIG, base_env=os.environ)

        if exe == "keeper-manifest":
            # If user already typed --provider, respect it; otherwise inject the active provider
            if "--provider" not in args:
                args = ["--provider", provider] + args
            res = srv._run_keeper_manifest(args, timeout=120)
            res.stdout = _redact_string(res.stdout) if res.stdout else ""
            res.stderr = _redact_string(res.stderr) if res.stderr else ""
            return res
        else:  # exe == "keeper"
            keeper_bin = shutil.which("keeper")
            if not keeper_bin:
                cmd = [sys.executable, "-m", "keepercommander", *args]
            else:
                cmd = [keeper_bin, *args]

            started = time.monotonic()
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=120,
                    cwd=srv._resolve_workspace(),
                )
                duration_ms = int((time.monotonic() - started) * 1000)
                return CommandResult(
                    exit_code=proc.returncode,
                    stdout=_redact_string(proc.stdout) if proc.stdout else "",
                    stderr=_redact_string(proc.stderr) if proc.stderr else "",
                    duration_ms=duration_ms,
                    command=_redact_argv(cmd),
                )
            except subprocess.TimeoutExpired as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                return CommandResult(
                    exit_code=124,
                    stdout=_redact_string(_coerce_text(exc.stdout)),
                    stderr=f"Command timed out after 120s:\n{_redact_string(_coerce_text(exc.stderr))}",
                    duration_ms=duration_ms,
                    command=_redact_argv(cmd),
                )
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                return CommandResult(
                    exit_code=1,
                    stdout="",
                    stderr=f"Failed to execute command: {_redact_string(str(exc))}",
                    duration_ms=duration_ms,
                    command=_redact_argv(cmd),
                )
