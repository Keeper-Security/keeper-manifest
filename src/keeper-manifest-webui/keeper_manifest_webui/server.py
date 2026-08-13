"""FastAPI server for the Keeper Manifest web UI.

Design notes
------------

The web UI is a *thin* layer over the ``keeper-manifest`` CLI:

- Every "action" endpoint shells out to ``keeper-manifest <subcommand> [--json]`` and
  returns the parsed JSON plus the captured stdout/stderr/exit code.
- The exit-code contract documented in ``AGENTS.md`` is preserved verbatim;
  the frontend renders the meaning of each code rather than re-classifying
  failures here.
- Apply / import are gated server-side: the request body must include the
  string ``"I understand"`` in ``ack`` before ``--auto-approve`` is added.
  This is a UX confirmation, not a security control - anyone scripting curl
  against the API can supply the literal. The real security boundary is
  the bind host + token; see ``security`` below.

Security
--------

- **Loopback-only by default.** ``run()`` refuses to bind to a non-loopback
  host unless ``insecure_bind=True`` is set explicitly (CLI flag
  ``--insecure-bind``). The same flag also unlocks setting ``--token`` so
  network exposure is always paired with bearer auth.
- **CORS is off by default.** Same-origin XHRs do not need it. Set
  ``KEEPER_MANIFEST_WEBUI_CORS_ORIGINS`` (comma-separated) only if you proxy the static
  assets from a different origin and understand the implications.
- **Optional bearer token.** Set ``KEEPER_MANIFEST_WEBUI_TOKEN`` (or ``--token`` on the
  CLI) and every ``/api/*`` request must carry
  ``Authorization: Bearer <token>``. Static assets remain unauthenticated so
  the login screen can render.
- **No silent provider substitution.** Endpoints validate provider
  preconditions (e.g. reports require ``commander``) and refuse with a
  structured 400 rather than rewriting the request.
- **Path-traversal guard** on every manifest endpoint; manifest writes are
  size-capped, atomic, and limited to ``*.yaml`` / ``*.yml`` / ``*.json``.
- **No secret values are read or returned anywhere.** Plan / diff JSON is
  already redacted by ``keeper-manifest.core.redact``; the backend just forwards.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.metadata
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock
from typing import Any

from keeper_manifest.core.redact import _redact_argv
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
    read_text_limited,
)

from keeper_manifest_webui.models import (
    ApplyRequest,
    CliExecuteRequest,
    CommandResult,
    ManifestWriteRequest,
    MigrateApplyRequest,
    MigrateBridgeRequest,
    MigrateInjectSdkRequest,
    MigratePlanRequest,
    MigrateScanRequest,
    ReportRequest,
    RunRequest,
    ValidateRequest,
)
from keeper_manifest_webui.providers import (
    load_providers_config,
    provider_environment,
    provider_from_args,
    translate_provider_args,
)

try:
    from fastapi import (
        Depends,
        FastAPI,
        Header,
        HTTPException,
        Query,
    )
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse, Response
    from fastapi.staticfiles import StaticFiles
except ImportError as exc:  # pragma: no cover - import-time guard
    raise ImportError(
        "The Keeper Manifest web UI requires the 'webui' optional dependency group:\n"
        "    pip install 'keeper-manifest-webui'\n"
        "or\n"
        "    pip install fastapi uvicorn"
    ) from exc

_STATIC_DIR = Path(__file__).resolve().parent / "static"

# Per-endpoint default timeouts (seconds). The most likely operator complaint
# is "my plan times out", so plan/diff/apply get a longer ceiling than the
# previous 120 s blanket. ``KEEPER_MANIFEST_WEBUI_TIMEOUT_*`` env overrides everything.
_DEFAULT_TIMEOUTS: dict[str, int] = {
    "doctor": 30,
    "orient": 15,
    "validate": 240,
    "plan": 600,
    "diff": 600,
    "apply": 1800,
    "import": 1800,
    "report": 600,
    "history": 600,
    "scan": 30,
    "discover": 600,
    "export": 600,
    "adopt": 1800,
    "pull": 600,
    "blast-radius": 120,
    "graph": 60,
}
_WEBUI_MANIFEST_MAX_BYTES = 1_048_576
_WEBUI_COMMAND_JSON_MAX_BYTES = 10 * 1024 * 1024
_WEBUI_COMMAND_JSON_MAX_DEPTH = 64
_RATE_LIMIT_WINDOW = 60
_RATE_LIMIT_MAX_REQUESTS = 120
_RATE_LIMIT_PRE_AUTH_MAX = 20
_APPLY_ACK_TEXT = "I understand"


def _load_providers_config() -> dict[str, dict[str, Any]]:
    return load_providers_config(Path(__file__).parent)


_PROVIDERS_CONFIG = _load_providers_config()
_ALLOWED_PROVIDERS = frozenset(_PROVIDERS_CONFIG.keys())
_rate_store: dict[str, list[float]] = defaultdict(list)
_rate_lock = Lock()
# Serializes _run_keeper_manifest_inprocess's process-global os.chdir() so
# concurrent thread-pool-dispatched requests can't race each other's cwd
# mid-invoke (FastAPI dispatches blocking endpoints to a thread pool).
_INPROCESS_CHDIR_LOCK = Lock()


class InvalidProviderError(ValueError):
    """Raised when a WebUI request names an unsupported CLI provider."""


def _validate_provider(provider: str) -> str:
    if provider not in _ALLOWED_PROVIDERS:
        raise InvalidProviderError(
            f"Invalid provider {provider!r}. Allowed values: {sorted(_ALLOWED_PROVIDERS)}"
        )
    return provider


def _webui_manifest_max_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_WEBUI_MANIFEST_MAX_BYTES", _WEBUI_MANIFEST_MAX_BYTES)


def _webui_command_json_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_BYTES", _WEBUI_COMMAND_JSON_MAX_BYTES
    )


def _webui_command_json_max_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_DEPTH", _WEBUI_COMMAND_JSON_MAX_DEPTH
    )


def _webui_version() -> str:
    try:
        return importlib.metadata.version("keeper-manifest-webui")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0-dev"


def _timeout_for(kind: str) -> int:
    override = os.environ.get(f"KEEPER_MANIFEST_WEBUI_TIMEOUT_{kind.upper()}")
    if override:
        try:
            return int(override)
        except ValueError:
            logging.getLogger(__name__).warning(
                "ignoring invalid timeout override %r for %s", override, kind
            )
    return _DEFAULT_TIMEOUTS.get(kind, 120)


def _reset_rate_limit_store() -> None:
    with _rate_lock:
        _rate_store.clear()


def _check_rate_limit(
    client_ip: str,
    *,
    pre_auth: bool = False,
    window: int = _RATE_LIMIT_WINDOW,
    max_requests: int = _RATE_LIMIT_MAX_REQUESTS,
    pre_auth_max: int = _RATE_LIMIT_PRE_AUTH_MAX,
) -> bool:
    """Return True if request is allowed, False if rate-limited."""
    now = time.monotonic()
    limit = pre_auth_max if pre_auth else max_requests
    with _rate_lock:
        times = _rate_store.get(client_ip, [])
        cutoff = now - window
        pruned = [t for t in times if t > cutoff]
        if pruned:
            _rate_store[client_ip] = pruned
        elif client_ip in _rate_store:
            del _rate_store[client_ip]
        if len(_rate_store.get(client_ip, [])) >= limit:
            return False
        _rate_store.setdefault(client_ip, []).append(now)
    return True


# ---------------------------------------------------------------------------
# Workspace + path resolution
# ---------------------------------------------------------------------------


def _workspace_default() -> str:
    raw = os.environ.get("KEEPER_MANIFEST_WORKSPACE") or os.environ.get(
        "KEEPER_MANIFEST_WEBUI_WORKSPACE"
    )
    if raw:
        return raw
    starts = [Path(__file__).resolve()]
    try:
        starts.insert(0, Path.cwd())
    except OSError:
        pass
    for start in starts:
        for candidate in (start, *start.parents):
            if (candidate / "examples").is_dir() and (candidate / "keeper_manifest").is_dir():
                return str(candidate)
    try:
        return os.getcwd()
    except OSError:
        return str(Path.home())


def _resolve_workspace() -> Path:
    return Path(_workspace_default()).expanduser().resolve()


def _resolve_manifest(rel_path: str, *, must_exist: bool = True) -> Path:
    if not rel_path:
        raise HTTPException(status_code=400, detail="manifest path required")
    candidate = _resolve_workspace_dir(
        rel_path,
        must_exist=must_exist,
        escape_detail=f"manifest path escapes workspace: {rel_path}",
        missing_detail=f"manifest not found: {rel_path}",
        not_file_detail=f"not a file: {rel_path}",
    )
    if candidate.suffix.lower() not in {".yaml", ".yml", ".json"}:
        raise HTTPException(
            status_code=400,
            detail="only .yaml / .yml / .json paths are addressable",
        )
    return candidate


def _resolve_workspace_dir(
    rel: str,
    *,
    must_exist: bool = True,
    escape_detail: str = "path must be within workspace",
    missing_detail: str | None = None,
    not_file_detail: str | None = None,
) -> Path:
    workspace = _resolve_workspace()
    candidate = (workspace / rel).resolve()
    try:
        candidate.relative_to(workspace)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=escape_detail) from exc
    if must_exist and not candidate.exists():
        raise HTTPException(status_code=404, detail=missing_detail or f"path not found: {rel}")
    if must_exist and not_file_detail is not None and not candidate.is_file():
        raise HTTPException(status_code=400, detail=not_file_detail)
    return candidate


# ---------------------------------------------------------------------------
# CLI invocation helpers
# ---------------------------------------------------------------------------


def _keeper_manifest_executable() -> list[str]:
    cli = shutil.which("keeper-manifest")
    if cli:
        return [cli]
    return [sys.executable, "-m", "keeper_manifest"]


def _inprocess_enabled() -> bool:
    """Opt-in Click in-process path (skips subprocess interpreter startup)."""
    return os.environ.get("KEEPER_MANIFEST_WEBUI_INPROCESS", "").strip() == "1"


def _webui_command_output_max_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_WEBUI_COMMAND_OUTPUT_MAX_BYTES", 5 * 1024 * 1024)


def _run_cli_subprocess_bounded(
    cmd: list[str],
    *,
    timeout: int,
    cwd: Path | None,
    env: dict[str, str],
) -> tuple[int, str, str]:
    """Run a CLI child while spooling output to disk and reading only a cap."""
    with (
        tempfile.TemporaryFile(mode="w+b") as stdout_file,
        tempfile.TemporaryFile(mode="w+b") as stderr_file,
    ):
        proc = subprocess.run(
            cmd,
            stdout=stdout_file,
            stderr=stderr_file,
            text=False,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            check=False,
            env=env,
        )
        if proc.stdout is not None or proc.stderr is not None:
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        else:
            limit = _webui_command_output_max_bytes()
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read(limit + 1).decode("utf-8", errors="replace")
            stderr = stderr_file.read(limit + 1).decode("utf-8", errors="replace")
    limit = _webui_command_output_max_bytes()
    suffix = "\n... [output truncated by WebUI byte limit] ..."
    return (
        proc.returncode,
        stdout[:limit] + (suffix if len(stdout) > limit else ""),
        stderr[:limit] + (suffix if len(stderr) > limit else ""),
    )


def _run_keeper_manifest_inprocess(
    translated_args: list[str],
    *,
    parse_json: bool,
    cwd: Path | None,
    env: dict[str, str],
) -> CommandResult:
    """Invoke ``keeper_manifest.cli`` via Click CliRunner (same process).

    Streaming ``/api/run`` stays on subprocess; this path is for blocking
    endpoints when ``KEEPER_MANIFEST_WEBUI_INPROCESS=1``.
    """
    from click.testing import CliRunner
    from keeper_manifest.cli.main import cli as km_cli

    runner = CliRunner()
    started = time.monotonic()
    # os.chdir() is process-global; FastAPI dispatches blocking endpoints to a
    # thread pool, so concurrent in-process invocations could otherwise race
    # each other's cwd mid-invoke. Serialize with a lock rather than trying
    # to thread an explicit cwd through the CLI.
    with _INPROCESS_CHDIR_LOCK:
        old_cwd = os.getcwd()
        try:
            if cwd is not None:
                os.chdir(str(cwd))
            else:
                os.chdir(str(_resolve_workspace()))
            # Click overlays ``env`` for the invoke; avoid mutating process-global environ.
            result = runner.invoke(
                km_cli,
                translated_args,
                catch_exceptions=True,
                env=env,
            )
        finally:
            os.chdir(old_cwd)
    duration_ms = int((time.monotonic() - started) * 1000)
    stdout = result.stdout or ""
    stderr = ""
    # Click Testing ≥8 may put stderr on the Result; fall back gracefully.
    stderr_attr = getattr(result, "stderr", None)
    if isinstance(stderr_attr, str):
        stderr = stderr_attr
    if result.exception is not None and result.exit_code == 1 and not stdout and not stderr:
        stderr = f"{type(result.exception).__name__}: {result.exception}"
    data = _maybe_parse_json(stdout) if parse_json else None
    return CommandResult(
        command=_redact_argv(["keeper-manifest-inprocess", *translated_args]),
        exit_code=int(result.exit_code if result.exit_code is not None else 1),
        stdout=stdout,
        stderr=stderr,
        data=data,
        duration_ms=duration_ms,
    )


def _run_keeper_manifest(
    args: list[str],
    *,
    parse_json: bool = False,
    cwd: Path | None = None,
    timeout: int = 120,
    extra_env: dict[str, str] | None = None,
) -> CommandResult:
    provider = provider_from_args(args)
    env = provider_environment(provider, _PROVIDERS_CONFIG, base_env=os.environ)

    if extra_env:
        env.update(extra_env)

    translated_args = translate_provider_args(args)

    if _inprocess_enabled():
        try:
            return _run_keeper_manifest_inprocess(
                translated_args,
                parse_json=parse_json,
                cwd=cwd,
                env=env,
            )
        except Exception as exc:
            # Fall through to subprocess if Click path cannot start.
            logger = __import__("logging").getLogger(__name__)
            logger.debug("in-process CLI failed; falling back to subprocess", exc_info=exc)

    cmd = [*_keeper_manifest_executable(), *translated_args]
    started = time.monotonic()
    try:
        returncode, stdout, stderr = _run_cli_subprocess_bounded(
            cmd, timeout=timeout, cwd=cwd, env=env
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"keeper-manifest CLI not found: {exc}. Install with `pip install -e .`.",
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(
            status_code=504,
            detail=(
                f"keeper-manifest command timed out after {timeout}s: {' '.join(_redact_argv(cmd))}. "
                f"Override with KEEPER_MANIFEST_WEBUI_TIMEOUT_<KIND> env var."
            ),
        ) from exc

    duration_ms = int((time.monotonic() - started) * 1000)
    data = _maybe_parse_json(stdout) if parse_json else None
    return CommandResult(
        command=_redact_argv(cmd),
        exit_code=returncode,
        stdout=stdout,
        stderr=stderr,
        data=data,
        duration_ms=duration_ms,
    )


def _maybe_parse_json(text: str) -> Any | None:
    if not text.strip():
        return None
    try:
        return json_loads_limited(
            text,
            max_bytes=_webui_command_json_max_bytes(),
            max_depth=_webui_command_json_max_depth(),
            label="webui command stdout",
            byte_limit_name="KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_DEPTH",
        )
    except (json.JSONDecodeError, ResourceLimitError):
        for opener in ("{", "["):
            idx = text.find(opener)
            if idx >= 0:
                try:
                    return json_loads_limited(
                        text[idx:],
                        max_bytes=_webui_command_json_max_bytes(),
                        max_depth=_webui_command_json_max_depth(),
                        label="webui command stdout",
                        byte_limit_name="KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_BYTES",
                        depth_limit_name="KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_DEPTH",
                    )
                except (json.JSONDecodeError, ResourceLimitError):
                    continue
    return None


def _provider_args(provider: str, folder_uid: str | None) -> list[str]:
    args = ["--provider", _validate_provider(provider)]
    if folder_uid:
        args += ["--folder-uid", folder_uid]
    return args


# ---------------------------------------------------------------------------
# Plan cache (shared between /api/plan and /api/diff)
# ---------------------------------------------------------------------------
#
# The plan and diff CLI subcommands compute the same Plan object and only
# differ in renderer. On large tenants that plan is expensive (network +
# capability discovery). We cache the *raw subprocess result* keyed by the
# inputs that semantically determine it. Cache TTL is short on purpose: the
# tenant could change underneath us at any time, so reusing a 60-second-old
# plan is as stale as we want to risk.
#
# This is opportunistic only: /api/diff still falls back to running ``keeper-manifest
# diff`` if no fresh plan is cached, so users who hit diff first get correct
# (if slower) results.

_PLAN_TTL_SECONDS = 60.0


@dataclass
class _CachedPlan:
    timestamp: float
    result: CommandResult


_plan_cache: dict[str, _CachedPlan] = {}
_plan_cache_lock = Lock()


def _plan_cache_key(req: RunRequest, manifest: Path) -> str:
    raw = "|".join(
        [
            str(manifest),
            req.provider,
            req.folder_uid or "",
            "delete" if req.allow_delete else "no-delete",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _cache_get(key: str) -> CommandResult | None:
    with _plan_cache_lock:
        entry = _plan_cache.get(key)
        if entry is None:
            return None
        if (time.monotonic() - entry.timestamp) > _PLAN_TTL_SECONDS:
            _plan_cache.pop(key, None)
            return None
        cached = entry.result.model_copy()
    cached.cached = True
    return cached


def _cache_put(key: str, result: CommandResult) -> None:
    now = time.monotonic()
    with _plan_cache_lock:
        stale_keys = [
            cache_key
            for cache_key, entry in _plan_cache.items()
            if (now - entry.timestamp) > _PLAN_TTL_SECONDS
        ]
        for stale_key in stale_keys:
            _plan_cache.pop(stale_key, None)
        _plan_cache[key] = _CachedPlan(timestamp=now, result=result)
        while len(_plan_cache) > 128:
            oldest_key = min(_plan_cache.items(), key=lambda item: item[1].timestamp)[0]
            _plan_cache.pop(oldest_key, None)


# ---------------------------------------------------------------------------
# Streaming subprocess registry (shared with stream.py)
# ---------------------------------------------------------------------------


@dataclass
class _StreamingRun:
    run_id: str
    process: subprocess.Popen[str]
    started: float
    queue: asyncio.Queue[str | None] = field(default_factory=asyncio.Queue)
    cancelled: bool = False


_runs: dict[str, _StreamingRun] = {}


def _registry_get(run_id: str) -> _StreamingRun | None:
    return _runs.get(run_id)


def _registry_put(run: _StreamingRun) -> None:
    _runs[run.run_id] = run


def _registry_pop(run_id: str) -> None:
    _runs.pop(run_id, None)


# ---------------------------------------------------------------------------
# Auth dependency
# ---------------------------------------------------------------------------


def _require_token(authorization: str | None = Header(default=None)) -> None:
    expected = os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN")
    if not expected:
        return
    if not authorization:
        raise HTTPException(status_code=401, detail="missing bearer token")
    lower = authorization.lower()
    if not (lower.startswith("bearer ") or lower.startswith("basic ")):
        raise HTTPException(status_code=401, detail="missing bearer token")
    if not _has_valid_bearer(authorization):
        raise HTTPException(status_code=401, detail="invalid bearer token")


def _has_valid_bearer(authorization: str | None) -> bool:
    expected = os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN")
    if not expected:
        return True
    if not authorization:
        return False
    lower = authorization.lower()
    if lower.startswith("bearer "):
        token = authorization.split(None, 1)[1].strip()
        return _consteq(token, expected)
    # Accept HTTP Basic too so Keeper PAM `pamRemoteBrowser` records can autofill
    # auth via their `httpCredentialsUid` login record. RBI sends the
    # credentials as `Authorization: Basic base64(login:password)`; we treat the
    # password portion as the bearer (the username is informational and not
    # validated). This keeps the master bearer behind the gateway - the
    # reviewer's vault never needs the raw token.
    if lower.startswith("basic "):
        import base64

        try:
            decoded = base64.b64decode(
                authorization.split(None, 1)[1].strip(), validate=True
            ).decode("utf-8")
        except Exception:
            return False
        if ":" not in decoded:
            return False
        _username, _, password = decoded.partition(":")
        return _consteq(password, expected)
    return False


def _consteq(a: str, b: str) -> bool:
    # hmac.compare_digest is constant-time in both length and content,
    # avoiding the early-exit length oracle that the previous manual
    # implementation exposed (timing ratio ~10x on length mismatch).
    return hmac.compare_digest(a.encode(), b.encode())


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


# --- Host-header / DNS-rebinding allow-list -----------------------------------
#
# A loopback-only bind is NOT a security boundary against malicious public web
# pages: an attacker page can resolve their own domain to 127.0.0.1 (DNS
# rebinding) and then issue same-origin XHRs against http://127.0.0.1:<port>/.
# The browser sends those with the Host header set to the attacker's domain,
# not to "127.0.0.1" / "localhost". Validating the Host header against a
# loopback allow-list closes that gap. When --insecure-bind is set, operators
# can extend the allow-list via KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST (comma-separated).
#
# The check is implemented as ASGI middleware (not a FastAPI Depends) so it
# runs before route resolution and applies to /static, /, and /api/* alike.

_LOOPBACK_HOSTS_BASE: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _host_allowlist_from_env() -> frozenset[str]:
    extra = os.environ.get("KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST", "").strip()
    if not extra:
        return frozenset()
    return frozenset(h.strip().lower() for h in extra.split(",") if h.strip())


def _host_allowed(host_header: str | None, port: int | None = None) -> bool:
    if not host_header:
        # No Host header is itself suspicious for HTTP/1.1 clients; reject.
        return False
    raw = host_header.strip().lower()
    # Strip optional port for the comparison; host header is "host[:port]".
    bare = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
    if raw.startswith("[") and "]" in raw:
        bare = raw.split("]", 1)[0] + "]"
    if bare in _LOOPBACK_HOSTS_BASE or raw in _LOOPBACK_HOSTS_BASE:
        return True
    extra = _host_allowlist_from_env()
    if bare in extra or raw in extra:
        return True
    return False


def _origin_allowed(origin: str | None) -> bool:
    if not origin:
        return True
    try:
        parsed = urllib.parse.urlparse(origin)
    except ValueError:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = parsed.hostname or ""
    if not host:
        return False
    raw_host = host.lower()
    bracketed_host = f"[{raw_host}]" if ":" in raw_host else raw_host
    if raw_host in _LOOPBACK_HOSTS_BASE or bracketed_host in _LOOPBACK_HOSTS_BASE:
        return True
    extra = _host_allowlist_from_env()
    if raw_host in extra or bracketed_host in extra:
        return True
    cors_raw = os.environ.get("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", "").strip()
    if cors_raw:
        allowed_origins = {o.strip().lower() for o in cors_raw.split(",") if o.strip()}
        if origin.strip().lower() in allowed_origins:
            return True
    return False


def create_app(
    *,
    rate_limit_window: int = _RATE_LIMIT_WINDOW,
    rate_limit_max_requests: int = _RATE_LIMIT_MAX_REQUESTS,
    rate_limit_pre_auth_max: int = _RATE_LIMIT_PRE_AUTH_MAX,
) -> FastAPI:
    _reset_rate_limit_store()
    app = FastAPI(
        title="Keeper Manifest web UI",
        version=_webui_version(),
        description=(
            "Keeper-inspired browser front-end for the keeper-manifest "
            "CLI. Mirrors the validate/plan/diff/apply/import/report flows."
        ),
    )

    @app.exception_handler(InvalidProviderError)
    async def _invalid_provider_handler(request: Any, exc: InvalidProviderError) -> JSONResponse:
        return JSONResponse({"error": "invalid provider"}, status_code=400)

    @app.middleware("http")
    async def _host_header_guard(request: Any, call_next: Any) -> Any:
        if not _host_allowed(request.headers.get("host")):
            return JSONResponse(
                {
                    "detail": (
                        "Host header not in allow-list - request refused as a "
                        "DNS-rebinding mitigation. Loopback hosts (127.0.0.1, "
                        "localhost, ::1) are always allowed; extend with "
                        "KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST=foo.example,bar.example "
                        "when fronting the UI with a reverse proxy."
                    )
                },
                status_code=421,
            )
        if request.method.upper() not in {"GET", "HEAD", "OPTIONS"} and not _origin_allowed(
            request.headers.get("origin")
        ):
            return JSONResponse(
                {"detail": "cross-origin state-changing requests are forbidden"},
                status_code=403,
            )
        client_ip = request.client.host if request.client else "unknown"
        pre_auth = not _has_valid_bearer(request.headers.get("authorization"))
        if not _check_rate_limit(
            client_ip,
            pre_auth=pre_auth,
            window=rate_limit_window,
            max_requests=rate_limit_max_requests,
            pre_auth_max=rate_limit_pre_auth_max,
        ):
            return Response(
                content='{"error":"rate limited"}',
                status_code=429,
                headers={
                    "Retry-After": str(rate_limit_window),
                    "Content-Type": "application/json",
                },
            )
        response = await call_next(request)
        # P2-9: inject hardening headers on every response so reverse-proxy
        # operators get them even when no proxy layer adds them.  setdefault
        # means a downstream proxy can still override any of these if needed.
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
        )
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    cors_raw = os.environ.get("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", "").strip()
    if cors_raw:
        origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
        # v0.2.2: dropped "Authorization" from allow_headers (advisor P2-8).
        # With allow_credentials=False the browser will never attach cookies,
        # but a misconfigured page could still set Authorization manually
        # and leak the master bearer to a CORS-allowed origin. Removing the
        # header from allow_headers makes CORS-allowed cross-origin XHRs
        # use only the in-page session - the master bearer stays loopback.
        # If you actually need cross-origin authenticated calls, run with
        # KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH=1 to opt back in (and document why).
        cors_allow_headers = ["Content-Type"]
        if os.environ.get("KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH", "").strip() == "1":
            cors_allow_headers.append("Authorization")
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT"],
            allow_headers=cors_allow_headers,
        )

    auth = [Depends(_require_token)]

    import keeper_manifest_webui.routers.assistant as _assistant_routes
    import keeper_manifest_webui.routers.cli as _cli_routes
    import keeper_manifest_webui.routers.lifecycle as _lifecycle_routes
    import keeper_manifest_webui.routers.manifests as _manifest_routes
    import keeper_manifest_webui.routers.metadata as _metadata_routes
    import keeper_manifest_webui.routers.migrate as _migrate_routes
    import keeper_manifest_webui.routers.ops as _ops_routes
    import keeper_manifest_webui.routers.static as _static_routes

    _metadata_routes.register_metadata_routes(app, auth)
    _assistant_routes.register_assistant_routes(app, auth)
    _manifest_routes.register_manifest_routes(app, auth)
    _lifecycle_routes.register_lifecycle_routes(app, auth)
    _migrate_routes.register_migrate_routes(app, auth)
    _ops_routes.register_ops_routes(app, auth)
    _cli_routes.register_cli_routes(app, auth)

    # ----- Streaming + cancellation (see stream.py) ---------------------------
    from keeper_manifest_webui import stream as _stream

    _stream.register_streaming_routes(
        app,
        auth=auth,
        run_km_args=_km_streaming_args_for,
        registry=_runs,
        timeout_for=_timeout_for,
    )

    _static_routes.register_static_routes(app)

    return app


# Streaming-mode argv builders per kind. Centralised here so both the
# blocking endpoints and the streaming endpoints route through identical
# argument construction logic.


def _km_streaming_args_for(kind: str, payload: dict[str, Any]) -> list[str]:
    req: ValidateRequest | RunRequest | ApplyRequest
    if kind == "validate":
        req = ValidateRequest(**payload)
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "validate",
            str(manifest),
            "--json",
        ]
        if req.online:
            args.append("--online")
        if req.emit_canonical:
            args.append("--emit-canonical")
        return args
    if kind == "plan":
        req = RunRequest(**payload)
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "plan",
            str(manifest),
            "--json",
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        return args
    if kind == "diff":
        # CLI `diff` is text-only; structured WebUI field-level view uses plan JSON.
        req = RunRequest(**payload)
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "plan",
            str(manifest),
            "--json",
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        return args
    if kind == "apply":
        req = ApplyRequest(**payload)
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "apply",
            str(manifest),
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        # See blocking apply() for the collapsed dry-run/ack invariant
        # (advisor P2-7).
        if not req.dry_run and req.ack == _APPLY_ACK_TEXT:
            args.append("--auto-approve")
        else:
            args.append("--dry-run")
        return args
    if kind == "import":
        req = ApplyRequest(**payload)
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "import",
            str(manifest),
        ]
        if not req.dry_run and req.ack == _APPLY_ACK_TEXT:
            args.append("--auto-approve")
        else:
            args.append("--dry-run")
        return args
    raise HTTPException(status_code=400, detail=f"unknown stream kind: {kind}")


# --- Lazy app factory + module-level shim -------------------------------------
#
# v0.2.2: previously `app = create_app()` ran at import time, which baked CORS
# configuration in from whatever KEEPER_MANIFEST_WEBUI_CORS_ORIGINS was at first import.
# Tests that monkeypatch CORS env after import would silently see the wrong
# binding (advisor P2-10). The fix:
#
# - `get_app()` lazily constructs the app on first call (memoised). Tests +
#   programmatic callers should prefer `get_app()` because it picks up env.
# - The module-level `app` symbol is preserved (for back-compat with the
#   `uvicorn keeper_manifest_webui.server:app` invocation + the `keeper-manifest webui` --reload flag),
#   but it is now a `_LazyApp` proxy that defers `create_app()` until the
#   first ASGI scope dispatch. This keeps env binding deferred until uvicorn
#   actually starts serving, which is after env-from-CLI parsing has run.

_cached_app: FastAPI | None = None


def get_app() -> FastAPI:
    global _cached_app
    if _cached_app is None:
        _cached_app = create_app()
    return _cached_app


def reset_app_cache() -> None:
    """Drop the cached app so the next get_app() call re-reads env vars.

    Used by tests that need to flip CORS env vars after import time."""
    global _cached_app
    _cached_app = None


class _LazyApp:
    """Tiny ASGI proxy: defer create_app() until the first request.

    Exists only so `uvicorn keeper_manifest_webui.server:app` keeps working without forcing
    every caller through `get_app()`. The proxy forwards ASGI scope dispatch
    to the cached real app, building it on demand."""

    def __getattr__(self, name: str) -> Any:
        return getattr(get_app(), name)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await get_app()(scope, receive, send)


app = _LazyApp()


def run(
    host: str = "127.0.0.1",
    port: int = 8765,
    reload: bool = False,
    insecure_bind: bool = False,
    token: str | None = None,
    workspace: str | Path | None = None,
) -> None:
    """Convenience entry point used by the ``keeper-manifest webui`` CLI command.

    Refuses to bind to a non-loopback host without ``insecure_bind=True``;
    the operator must opt in explicitly. When binding to a non-loopback host
    a ``token`` (or ``KEEPER_MANIFEST_WEBUI_TOKEN`` env var) is required."""

    if not _is_loopback(host) and not insecure_bind:
        raise SystemExit(
            "refusing to bind to non-loopback host "
            f"{host!r}: pass --insecure-bind explicitly. "
            "The web UI runs an authenticated session against your tenant; "
            "exposing it to a network requires a reverse proxy and bearer auth."
        )

    if not _is_loopback(host) and not (token or os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN")):
        raise SystemExit(
            "non-loopback bind requires a bearer token: pass --token <secret> "
            "or set KEEPER_MANIFEST_WEBUI_TOKEN."
        )

    if token:
        os.environ["KEEPER_MANIFEST_WEBUI_TOKEN"] = token

    writes_enabled = os.environ.get("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "").strip() == "1"
    if writes_enabled and not (token or os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN")):
        raise SystemExit(
            "KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1 requires KEEPER_MANIFEST_WEBUI_TOKEN "
            "(or pass --token)."
        )
    if workspace is not None:
        os.environ["KEEPER_MANIFEST_WORKSPACE"] = str(Path(workspace).expanduser().resolve())

    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "uvicorn is required to run the web UI. Install with:\n"
            "    pip install 'keeper-manifest-webui'"
        ) from exc

    uvicorn.run(
        "keeper_manifest_webui.server:app" if reload else app,
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


def _is_loopback(host: str) -> bool:
    return host in {"127.0.0.1", "::1", "localhost"}


if __name__ == "__main__":  # pragma: no cover
    run()


__all__ = [
    "CliExecuteRequest",
    "ManifestWriteRequest",
    "MigrateApplyRequest",
    "MigrateBridgeRequest",
    "MigrateInjectSdkRequest",
    "MigratePlanRequest",
    "MigrateScanRequest",
    "Query",
    "ReportRequest",
    "StaticFiles",
    "create_app",
    "read_text_limited",
    "run",
]
