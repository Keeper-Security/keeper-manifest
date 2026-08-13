"""Constrained CLI execution route for the WebUI app."""

from __future__ import annotations

import os
import re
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

# A subcommand is a single lowercase verb. Anything else -- embedded whitespace in
# particular -- means the token is not really a subcommand, and forwarding it would
# let a whitespace-bearing token like `rm UID` be re-split by the target program.
_SUBCOMMAND_RE = re.compile(r"^[a-z][a-z0-9-]*$")


def _normalize_equals_flags(tokens: list[str]) -> list[str]:
    """Split ``--flag=value`` into two tokens so later checks cannot be evaded.

    Both Click and Keeper Commander accept the space-separated form, so this
    rewrite is behaviour-preserving for the child process.
    """
    normalized: list[str] = []
    for token in tokens:
        if token.startswith("-") and "=" in token:
            flag, _, value = token.partition("=")
            normalized.append(flag)
            normalized.append(value)
        else:
            normalized.append(token)
    return normalized


def _looks_like_path(token: str) -> bool:
    """Return True when *token* should be treated as a filesystem path.

    Deliberately broad: a token that names a file the child would read or write
    must be fenced even when the flag introducing it is not one we enumerated.
    """
    if not token:
        return False
    if token.startswith("~") or os.path.isabs(token):
        return True
    if "/" in token or "\\" in token:
        return True
    # Bare filenames with a manifest-ish suffix (e.g. `bundle acme.yaml`).
    return os.path.splitext(token)[1].lower() in {".yaml", ".yml", ".json", ".csv"}


def _reject_control_characters(tokens: list[str]) -> None:
    """Refuse control characters and non-space Unicode whitespace in any token."""
    for token in tokens:
        if any(ord(ch) < 32 or (ch.isspace() and ch != " ") for ch in token):
            raise HTTPException(
                status_code=400,
                detail="Security violation: control or non-space whitespace characters are not permitted.",
            )


def _require_allowlisted_subcommand(
    subcommand: str | None, allowed: set[str], *, label: str
) -> None:
    """Fail closed unless *subcommand* is a plain verb on the allowlist.

    Previously this check was skipped entirely when no subcommand could be
    identified, so a command consisting only of flags and flag-values bypassed
    the allowlist while the target program still found a positional to run.
    """
    if subcommand is None:
        raise HTTPException(
            status_code=400,
            detail=f"Security violation: no {label} found; a permitted {label} is required.",
        )
    if not _SUBCOMMAND_RE.match(subcommand):
        raise HTTPException(
            status_code=400,
            detail=f"Security violation: malformed {label} '{subcommand}'.",
        )
    if subcommand not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Security violation: {label} '{subcommand}' is not permitted.",
        )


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
            ) from exc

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
            ) from exc

        # The executable + subcommand allowlist is the security boundary.
        #
        # Two rules make that boundary hold, and both matter:
        #
        #  1. `--flag=value` is normalized to two tokens *before* any inspection.
        #     Otherwise every check below can be evaded with the equals form.
        #  2. Value-consuming flags are tracked per executable. A flag that the
        #     target program does not know (e.g. `--target-mc` for Commander) is
        #     NOT skipped here, because Commander parses with `parse_known_args`
        #     and would push the token we skipped into the positional `command`
        #     slot -- turning `--target-mc 'pam gateway remove UID' --config ls`
        #     into a live tenant mutation that looked allowlisted.
        args = _normalize_equals_flags(args)
        _reject_control_characters(args)

        # Flags that genuinely consume a following value, per executable.
        value_flags = {"--provider"} if exe == "keeper-manifest" else {"--config", "--folder-uid"}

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

        # Secret-revealing flags are never appropriate on this convenience route:
        # its responses are echoed into WebUI run history and any fronting proxy log.
        denied_flags = {"--reveal", "--unmask", "--unmask-all", "--keeper-bin"}
        for token in args:
            if token in denied_flags:
                raise HTTPException(
                    status_code=400,
                    detail=(f"Security violation: '{token}' is not permitted in Interactive CLI."),
                )

        # Enforce strict subcommand allowlist
        if exe == "keeper-manifest":
            subcommand = _first_subcommand(args)

            allowed_subcommands = {
                "plan",
                "validate",
                "diff",
                "discover",
                "export",
                "history",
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
                "orient",
                "doctor",
            }
            _require_allowlisted_subcommand(subcommand, allowed_subcommands, label="subcommand")
            # Live mutate verbs must use the Apply / Import views (ack + dry-run gates).
            if subcommand in {"apply", "import", "run"} or "run" in tokens:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Security violation: mutating subcommands are not permitted in "
                        "Interactive CLI. Use the Apply or Import views (dry-run + ack)."
                    ),
                )
        else:  # exe == "keeper"
            subcommand = _first_subcommand(args)

            # Commander groups are not safe allowlist entries: nested verbs
            # such as `pam gateway remove` mutate the tenant.
            allowed_keeper_subcommands = {"whoami", "version", "status", "ls", "sync-down"}
            _require_allowlisted_subcommand(
                subcommand,
                allowed_keeper_subcommands,
                label="Keeper Commander subcommand",
            )

        # Path-bearing arguments in this convenience route are confined to
        # the WebUI workspace. Dedicated operator routes perform the same
        # check, but this route must not become a filesystem write escape hatch.
        # Enumerating path-bearing flag names does not work: the set was missing
        # `--output-dir`, `--manifest`, `--manifest-dir`, `--state-from`, `--include`,
        # and every bare positional (`bundle <manifest>`, `verify <run_dir>`,
        # `export <commander_json>`). Instead, fence *every* token that looks like a
        # path, regardless of which flag introduced it, and reject rather than
        # silently rewrite anything that leaves the workspace.
        for index, token in enumerate(args):
            if token.startswith("-") or not _looks_like_path(token):
                continue
            resolved = srv._resolve_workspace_dir(
                token,
                must_exist=False,
                escape_detail=f"CLI path escapes workspace: {token}",
            )
            args[index] = str(resolved)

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
                    check=False,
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
