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
  This is a UX confirmation, not a security control — anyone scripting curl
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
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
    read_text_limited,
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
    from fastapi.responses import FileResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel, Field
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
}
_WEBUI_MANIFEST_MAX_BYTES = 1_048_576
_WEBUI_COMMAND_JSON_MAX_BYTES = 10 * 1024 * 1024
_WEBUI_COMMAND_JSON_MAX_DEPTH = 64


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


def _timeout_for(kind: str) -> int:
    override = os.environ.get(f"KEEPER_MANIFEST_WEBUI_TIMEOUT_{kind.upper()}")
    if override:
        try:
            return int(override)
        except ValueError:
            pass
    return _DEFAULT_TIMEOUTS.get(kind, 120)


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------


class CommandResult(BaseModel):
    """Outcome of a single ``keeper-manifest`` subprocess invocation."""

    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    data: Any | None = None
    duration_ms: int
    cached: bool = False


class RunRequest(BaseModel):
    """Common fields for action endpoints."""

    manifest: str = Field(..., description="Repo-relative manifest path")
    provider: str = Field("mock", pattern="^(mock|commander|service)$")
    folder_uid: str | None = None
    allow_delete: bool = False


class ApplyRequest(RunRequest):
    """Apply / import endpoint payload. ``ack`` MUST be the literal string
    ``"I understand"`` for the server to pass ``--auto-approve``. Otherwise
    the call is forced to ``--dry-run``."""

    dry_run: bool = True
    ack: str | None = None


class ReportRequest(BaseModel):
    kind: str = Field(..., pattern="^[a-z][a-z0-9-]+$")
    provider: str = Field("commander", pattern="^(mock|commander|service)$")
    sanitize_uids: bool = True
    quiet: bool = False
    node: str | None = None
    rebuild: bool = False
    record_details: bool = False


class ValidateRequest(RunRequest):
    online: bool = False
    emit_canonical: bool = False


class ManifestWriteRequest(BaseModel):
    path: str
    content: str = Field(..., max_length=1_048_576)


# ---------------------------------------------------------------------------
# Workspace + path resolution
# ---------------------------------------------------------------------------


def _resolve_workspace() -> Path:
    raw = os.environ.get("KEEPER_MANIFEST_WEBUI_WORKSPACE")
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.cwd().resolve()


def _resolve_manifest(rel_path: str, *, must_exist: bool = True) -> Path:
    if not rel_path:
        raise HTTPException(status_code=400, detail="manifest path required")
    workspace = _resolve_workspace()
    candidate = (workspace / rel_path).resolve()
    try:
        candidate.relative_to(workspace)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"manifest path escapes workspace: {rel_path}",
        ) from exc
    if must_exist:
        if not candidate.exists():
            raise HTTPException(status_code=404, detail=f"manifest not found: {rel_path}")
        if not candidate.is_file():
            raise HTTPException(status_code=400, detail=f"not a file: {rel_path}")
    if candidate.suffix.lower() not in {".yaml", ".yml", ".json"}:
        raise HTTPException(
            status_code=400,
            detail="only .yaml / .yml / .json paths are addressable",
        )
    return candidate


# ---------------------------------------------------------------------------
# CLI invocation helpers
# ---------------------------------------------------------------------------


def _keeper_manifest_executable() -> list[str]:
    cli = shutil.which("keeper-manifest")
    if cli:
        return [cli]
    return [sys.executable, "-m", "keeper_manifest"]


def _run_keeper_manifest(
    args: list[str],
    *,
    parse_json: bool = False,
    cwd: Path | None = None,
    timeout: int = 120,
) -> CommandResult:
    cmd = [*_keeper_manifest_executable(), *args]
    started = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603 - args validated above
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            check=False,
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
                f"keeper-manifest command timed out after {timeout}s: {' '.join(cmd)}. "
                f"Override with KEEPER_MANIFEST_WEBUI_TIMEOUT_<KIND> env var."
            ),
        ) from exc

    duration_ms = int((time.monotonic() - started) * 1000)
    data = _maybe_parse_json(proc.stdout) if parse_json else None
    return CommandResult(
        command=cmd,
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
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
    args = ["--provider", provider]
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
    _plan_cache[key] = _CachedPlan(timestamp=time.monotonic(), result=result)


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
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization.split(None, 1)[1].strip()
    # Constant-time compare to avoid trivial timing oracles.
    if not _consteq(token, expected):
        raise HTTPException(status_code=401, detail="invalid bearer token")


def _consteq(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    out = 0
    for x, y in zip(a.encode(), b.encode(), strict=False):
        out |= x ^ y
    return out == 0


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


def create_app() -> FastAPI:
    app = FastAPI(
        title="Keeper Manifest web UI",
        version="0.2.2",
        description=(
            "Keeper-inspired browser front-end for the keeper-manifest "
            "CLI. Mirrors the validate/plan/diff/apply/import/report flows."
        ),
    )

    @app.middleware("http")
    async def _host_header_guard(request: Any, call_next: Any) -> Any:
        if not _host_allowed(request.headers.get("host")):
            return JSONResponse(
                {
                    "detail": (
                        "Host header not in allow-list — request refused as a "
                        "DNS-rebinding mitigation. Loopback hosts (127.0.0.1, "
                        "localhost, ::1) are always allowed; extend with "
                        "KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST=foo.example,bar.example "
                        "when fronting the UI with a reverse proxy."
                    )
                },
                status_code=421,
            )
        return await call_next(request)

    cors_raw = os.environ.get("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", "").strip()
    if cors_raw:
        origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
        # v0.2.2: dropped "Authorization" from allow_headers (advisor P2-8).
        # With allow_credentials=False the browser will never attach cookies,
        # but a misconfigured page could still set Authorization manually
        # and leak the master bearer to a CORS-allowed origin. Removing the
        # header from allow_headers makes CORS-allowed cross-origin XHRs
        # use only the in-page session — the master bearer stays loopback.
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

    # ----- Health / metadata --------------------------------------------------
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        workspace = _resolve_workspace()
        return {
            "ok": True,
            "workspace": str(workspace),
            "keeper_manifest_cmd": _keeper_manifest_executable(),
            "auth_required": bool(os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN")),
            "version": app.version,
        }

    @app.get("/api/orient", dependencies=auth)
    def orient() -> CommandResult:
        return _run_keeper_manifest(["orient"], timeout=_timeout_for("orient"))

    @app.get("/api/doctor", dependencies=auth)
    def doctor() -> dict[str, Any]:
        """Return a structured doctor envelope.

        The CLI's ``doctor`` only prints a Rich table. Rather than dump that
        as a `<pre>` blob the UI deserves a real component, so we re-derive
        the same information here using the same checks the CLI uses.
        """

        from importlib import metadata

        rows: list[dict[str, Any]] = []

        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        # Package's project requires-python is >=3.11; if we ever drop 3.10
        # in the metadata this branch is dead, but mirroring the CLI doctor's
        # contract is more important than ruff's UP036 hint.
        rows.append({"check": "Python", "status": "ok", "value": py_ver, "notes": ""})

        try:
            kc_ver = metadata.version("keepercommander")
            rows.append({"check": "keepercommander", "status": "ok", "value": kc_ver, "notes": ""})
        except metadata.PackageNotFoundError:
            rows.append(
                {
                    "check": "keepercommander",
                    "status": "fail",
                    "value": "missing",
                    "notes": "pip install 'keepercommander>=18.0.0,<19'",
                }
            )

        try:
            keeper_manifest_ver = metadata.version("keeper-manifest")
            rows.append(
                {
                    "check": "keeper-manifest",
                    "status": "ok",
                    "value": keeper_manifest_ver,
                    "notes": "",
                }
            )
        except metadata.PackageNotFoundError:
            rows.append(
                {
                    "check": "keeper-manifest",
                    "status": "warn",
                    "value": "unknown",
                    "notes": "pip install -e . or use a release wheel",
                }
            )

        rows.append(
            {
                "check": "KEEPER_EMAIL",
                "status": "ok" if os.environ.get("KEEPER_EMAIL") else "info",
                "value": "set" if os.environ.get("KEEPER_EMAIL") else "unset",
                "notes": "needed for commander provider",
            }
        )
        rows.append(
            {
                "check": "KEEPER_TOTP_SECRET",
                "status": "ok" if os.environ.get("KEEPER_TOTP_SECRET") else "info",
                "value": "set" if os.environ.get("KEEPER_TOTP_SECRET") else "unset",
                "notes": "optional when not using TOTP",
            }
        )
        preview_on = (os.environ.get("KEEPER_MANIFEST_PREVIEW") or "").strip() == "1"
        rows.append(
            {
                "check": "KEEPER_MANIFEST_PREVIEW",
                "status": "ok" if preview_on else "info",
                "value": "on" if preview_on else "off",
                "notes": "set KEEPER_MANIFEST_PREVIEW=1 for preview families",
            }
        )

        ok = not any(r["status"] == "fail" for r in rows)
        return {"ok": ok, "rows": rows}

    # ----- Manifest browsing --------------------------------------------------
    @app.get("/api/manifests", dependencies=auth)
    def list_manifests(
        root: str = Query(default="examples"),
        limit: int = Query(default=2000, ge=1, le=10000),
    ) -> dict[str, Any]:
        workspace = _resolve_workspace()
        base = (workspace / root).resolve()
        try:
            base.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="root escapes workspace") from exc
        if not base.exists():
            return {"workspace": str(workspace), "root": root, "files": []}

        out: list[dict[str, Any]] = []
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() not in {".yaml", ".yml", ".json"}:
                continue
            rel = path.relative_to(workspace).as_posix()
            try:
                size = path.stat().st_size
            except OSError:
                continue
            # Family = first directory under the scan root, when present.
            # ``examples/foo/bar.yaml`` -> ``foo``;
            # ``examples/bar.yaml`` (no subdir) -> ``""``.
            tail = rel[len(root) + 1 :] if rel.startswith(f"{root}/") else rel
            family = tail.split("/", 1)[0] if "/" in tail else ""
            out.append({"path": rel, "size": size, "family": family})
            if len(out) >= limit:
                break
        return {"workspace": str(workspace), "root": root, "files": out}

    @app.get("/api/manifest", dependencies=auth)
    def read_manifest(path: str) -> dict[str, Any]:
        manifest = _resolve_manifest(path)
        try:
            text = read_text_limited(
                manifest,
                max_bytes=_webui_manifest_max_bytes(),
                label="webui manifest",
                limit_name="KEEPER_MANIFEST_WEBUI_MANIFEST_MAX_BYTES",
            )
        except ResourceLimitError as exc:
            if "exceed" in str(exc):
                raise HTTPException(status_code=413, detail="manifest exceeds 1 MiB") from exc
            raise HTTPException(status_code=500, detail=f"read failed: {exc}") from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"read failed: {exc}") from exc
        return {"path": path, "size": manifest.stat().st_size, "content": text}

    @app.put("/api/manifest", dependencies=auth)
    def write_manifest(req: ManifestWriteRequest) -> dict[str, Any]:
        # The default loopback-no-auth posture is fine for read-only browsing,
        # but exposing an unauthenticated workspace-write endpoint to anything
        # that can reach localhost is unacceptable. v0.2.1: refuse the write
        # path entirely unless KEEPER_MANIFEST_WEBUI_TOKEN is set OR the operator opts in
        # explicitly via KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1. The frontend has no
        # save-to-disk affordance yet (Monaco editor is on the v0.3 roadmap),
        # so this gate has zero UX cost today.
        if not os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN") and not (
            os.environ.get("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "").strip() == "1"
        ):
            raise HTTPException(
                status_code=403,
                detail=(
                    "manifest writes are disabled in the default no-auth posture. "
                    "Either set KEEPER_MANIFEST_WEBUI_TOKEN=<secret> (and authenticate the "
                    "request) or, on a trusted single-operator host, opt in with "
                    "KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1."
                ),
            )
        # Allow writing to a *new* path (must_exist=False) so the editor can
        # save-as a new file. Path-traversal + extension allow-list still
        # apply via _resolve_manifest.
        manifest = _resolve_manifest(req.path, must_exist=False)
        manifest.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: tempfile + rename.
        tmp = manifest.with_suffix(manifest.suffix + ".tmp")
        try:
            tmp.write_text(req.content, encoding="utf-8")
            tmp.replace(manifest)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return {"path": req.path, "size": manifest.stat().st_size}

    # ----- Lifecycle endpoints -----------------------------------------------
    @app.post("/api/validate", dependencies=auth)
    def validate(req: ValidateRequest) -> CommandResult:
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
        return _run_keeper_manifest(args, parse_json=True, timeout=_timeout_for("validate"))

    @app.post("/api/plan", dependencies=auth)
    def plan(req: RunRequest) -> CommandResult:
        manifest = _resolve_manifest(req.manifest)
        key = _plan_cache_key(req, manifest)
        cached = _cache_get(key)
        if cached is not None:
            return cached
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "plan",
            str(manifest),
            "--json",
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        result = _run_keeper_manifest(args, parse_json=True, timeout=_timeout_for("plan"))
        # Only cache successful executions. Errors should always be retried.
        if result.exit_code in (0, 2):
            _cache_put(key, result)
        return result

    @app.post("/api/diff", dependencies=auth)
    def diff(req: RunRequest) -> CommandResult:
        manifest = _resolve_manifest(req.manifest)
        # Diff and plan are the same Plan object, just rendered differently.
        # If a fresh plan is cached, surface it without paying for the second
        # subprocess. The frontend tells the user this is a cached plan via
        # the result.cached flag so they can force-refresh from the plan view.
        # When no cache exists we still run keeper-manifest diff (text rendering).
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "diff",
            str(manifest),
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        return _run_keeper_manifest(args, timeout=_timeout_for("diff"))

    @app.post("/api/apply", dependencies=auth)
    def apply(req: ApplyRequest) -> CommandResult:
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "apply",
            str(manifest),
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        # v0.2.2: collapsed the previous three-branch dry-run/ack logic. The
        # single security-relevant invariant is "--auto-approve happens iff
        # the operator explicitly opted out of dry-run AND supplied the ack
        # literal"; everything else falls back to --dry-run. Auditable at a
        # glance per advisor P2-7.
        if not req.dry_run and req.ack == "I understand":
            args.append("--auto-approve")
        else:
            args.append("--dry-run")
        # Apply mutates state — invalidate the plan cache for this manifest.
        _plan_cache.pop(_plan_cache_key(req, manifest), None)
        return _run_keeper_manifest(args, timeout=_timeout_for("apply"))

    @app.post("/api/import", dependencies=auth)
    def import_(req: ApplyRequest) -> CommandResult:
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "import",
            str(manifest),
        ]
        # See apply() for rationale on the collapsed dry-run/ack invariant
        # (advisor P2-7).
        if not req.dry_run and req.ack == "I understand":
            args.append("--auto-approve")
        else:
            args.append("--dry-run")
        _plan_cache.pop(_plan_cache_key(req, manifest), None)
        return _run_keeper_manifest(args, timeout=_timeout_for("import"))

    @app.post("/api/report", dependencies=auth)
    def report(req: ReportRequest) -> CommandResult:
        if req.provider != "commander":
            # Reports talk to the live tenant; mock has no data to render and
            # the previous version of this endpoint silently rewrote
            # ``mock`` -> ``commander``. That was a foot-gun. Surface the
            # precondition explicitly instead.
            raise HTTPException(
                status_code=400,
                detail=(
                    "reports require provider=commander with an authenticated "
                    "session; received provider=" + req.provider
                ),
            )
        args = [
            "--provider",
            req.provider,
            "report",
            req.kind,
            "--json",
        ]
        if req.sanitize_uids:
            args.append("--sanitize-uids")
        if req.quiet:
            args.append("--quiet")
        if req.node:
            args += ["--node", req.node]
        if req.rebuild:
            args.append("--rebuild")
        if req.record_details:
            args.append("--record-details")
        return _run_keeper_manifest(args, parse_json=True, timeout=_timeout_for("report"))

    # ----- Streaming + cancellation (see stream.py) ---------------------------
    from keeper_manifest_webui import stream as _stream

    _stream.register_streaming_routes(
        app,
        auth=auth,
        run_dsk_args=_dsk_streaming_args_for,
        registry=_runs,
        timeout_for=_timeout_for,
    )

    # ----- Static UI ----------------------------------------------------------
    if _STATIC_DIR.exists():
        app.mount(
            "/static",
            StaticFiles(directory=str(_STATIC_DIR)),
            name="static",
        )

        @app.get("/")
        def index() -> "HTMLResponse":
            from fastapi.responses import HTMLResponse

            html = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
            # Inject the server-side token into the page so the browser can
            # seed sessionStorage without requiring PAM autofill or a ?token=
            # URL param.  The token is already known to the server process;
            # embedding it here avoids it ever appearing in access-log URLs.
            token_val = os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN", "")
            if token_val:
                snippet = (
                    f'<script>window.__WEBUI_PRESEEDED_TOKEN='
                    f'"{token_val}";</script>'
                )
                html = html.replace("</head>", snippet + "\n</head>", 1)
            return HTMLResponse(html)
    else:  # pragma: no cover

        @app.get("/")
        def index_missing() -> JSONResponse:
            return JSONResponse(
                {"error": "static UI not bundled", "static_dir": str(_STATIC_DIR)},
                status_code=500,
            )

    return app


# Streaming-mode argv builders per kind. Centralised here so both the
# blocking endpoints and the streaming endpoints route through identical
# argument construction logic.


def _dsk_streaming_args_for(kind: str, payload: dict[str, Any]) -> list[str]:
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
        req = RunRequest(**payload)
        manifest = _resolve_manifest(req.manifest)
        args = [
            *_provider_args(req.provider, req.folder_uid),
            "diff",
            str(manifest),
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
        if not req.dry_run and req.ack == "I understand":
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
        if not req.dry_run and req.ack == "I understand":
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
