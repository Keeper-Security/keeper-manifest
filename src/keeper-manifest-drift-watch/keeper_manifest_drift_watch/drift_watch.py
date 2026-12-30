"""
PAM drift remediation daemon - "Dependabot for PAM".

Polls the live Keeper tenant, compares to git-tracked manifests,
detects drift, and opens GitHub PRs with fix proposals.

Private preview - gated behind KEEPER_MANIFEST_PREVIEW=drift-watch.
No PAM vendor has shipped this. Keeper Manifest is first.
"""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.metadata
import json
import logging
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable
from keeper_manifest.core.git_config import repo_git_config_overrides
from keeper_manifest.core.safe_text import (
    markdown_code_fence,
    safe_shell_command_hint,
    safe_text,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _GitResult:
    returncode: int
    stdout: str
    stderr: str


def _exec_and_capture(
    cmd: list[str],
    *,
    cwd: str | None,
    env: dict[str, str],
    timeout: float,
) -> _GitResult:
    """Execute *cmd* via ``core.boundaries.exec.UserCommandExec`` and capture text output."""
    resolved = km_exec.UserCommandExec.resolve_and_audit(cmd, cwd=cwd)
    with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
        proc = km_exec.UserCommandExec.run(
            resolved,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out_f.fileno(),
            stderr=err_f.fileno(),
            timeout=timeout,
        )
        if proc.stdout is not None or proc.stderr is not None:
            raw_out = proc.stdout
            raw_err = proc.stderr
            out_s = (
                raw_out[: _MAX_PLAN_STDOUT_BYTES + 1].decode("utf-8", errors="replace")
                if isinstance(raw_out, bytes)
                else str(raw_out or "")[: _MAX_PLAN_STDOUT_BYTES + 1]
            )
            err_s = (
                raw_err[: _MAX_PLAN_STDOUT_BYTES + 1].decode("utf-8", errors="replace")
                if isinstance(raw_err, bytes)
                else str(raw_err or "")[: _MAX_PLAN_STDOUT_BYTES + 1]
            )
            return _GitResult(returncode=proc.returncode, stdout=out_s, stderr=err_s)
        out_f.seek(0)
        err_f.seek(0)
        return _GitResult(
            returncode=proc.returncode,
            stdout=out_f.read(_MAX_PLAN_STDOUT_BYTES + 1).decode("utf-8", errors="replace"),
            stderr=err_f.read(_MAX_PLAN_STDOUT_BYTES + 1).decode("utf-8", errors="replace"),
        )


PLAN_RESULT_SCHEMA = "keeper-plan-result.v1"
DRIFT_WATCH_STATE_SCHEMA = "keeper-drift-watch-state.v1"
_KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS = 120
_GIT_STEP_TIMEOUT_SECONDS = 60
_GH_PR_TIMEOUT_SECONDS = 60
_MAX_HTTP_RESPONSE_BYTES = 1_048_576
_MAX_STATE_BYTES = 1_048_576
_MAX_PLAN_STDOUT_BYTES = 16 * 1024 * 1024
_DEFAULT_DEDUP_TTL_SECONDS = 86_400
_SUMMARY_KEYS: frozenset[str] = frozenset({"create", "update", "delete", "conflict", "noop"})
_ALLOWED_CHANGE_KINDS: frozenset[str] = frozenset(
    {"create", "update", "delete", "conflict", "noop", "skip"}
)
_DRIFT_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b((?:password|secret|token|client[_-]?key|private[_-]?key|"
    r"api[_-]?key|basic[_-]?credentials)[\"']?\s*[:=]\s*[\"']?)([^,\"'\s)}\];&]+)([\"']?)"
)
_URL_USERINFO_RE = re.compile(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)")


def _scrub_drift_text(
    value: object,
    *,
    extra_secrets: tuple[str | None, ...] = (),
) -> str:
    """Scrub credentials, tokens, and URL userinfo from daemon error/log text."""
    raw = value if isinstance(value, str) else str(value)
    if not raw:
        return ""
    try:
        from keeper_manifest.core.redact import redact  # noqa: PLC0415

        redacted_val = redact(raw)
        cleaned = redacted_val if isinstance(redacted_val, str) else str(redacted_val)
    except Exception:  # noqa: BLE001
        cleaned = raw
    cleaned = _URL_USERINFO_RE.sub(r"\1<redacted>\3", cleaned)
    cleaned = _DRIFT_SECRET_ASSIGNMENT_RE.sub(
        lambda m: f"{m.group(1)}<redacted>{m.group(3)}",
        cleaned,
    )
    candidates: list[str] = [
        os.environ.get("KEEPER_PASSWORD") or "",
        os.environ.get("KEEPER_TOTP_SECRET") or "",
        os.environ.get("GITHUB_TOKEN") or "",
        os.environ.get("GH_TOKEN") or "",
        *(s or "" for s in extra_secrets),
    ]
    for secret in candidates:
        if secret:
            cleaned = cleaned.replace(secret, "<redacted>")
    return cleaned


def _sanitize_git_slug(raw: str) -> str:
    """Sanitize a filename stem into a safe git branch ref slug."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", raw)
    while ".." in slug:
        slug = slug.replace("..", "-")
    slug = re.sub(r"-{2,}", "-", slug).strip(".-")
    if slug.endswith(".lock"):
        slug = slug[: -len(".lock")].strip(".-")
    return slug or "manifest"


@dataclass
class DriftResult:
    manifest_path: str
    has_drift: bool
    plan_summary: dict = field(default_factory=dict)
    error: str | None = None
    plan_fingerprint: str | None = None


def _parse_dedup_ttl(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError("dedup_ttl_seconds must be a non-negative integer, not bool")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip() != "":
        parsed = int(value.strip())
    else:
        raise ValueError("dedup_ttl_seconds must be a non-negative integer")
    if parsed < 0:
        raise ValueError("dedup_ttl_seconds must be >= 0")
    return parsed


@dataclass(init=False)
class WatchConfig:
    manifest_paths: list[str]
    poll_interval_seconds: int = 300  # 5 minutes default
    github_repo: str | None = None  # "owner/repo" for PR creation
    github_token: str | None = None
    pr_base_branch: str = "main"
    dry_run: bool = False
    # Slack integration
    slack_webhook_url: str | None = None  # Incoming webhook URL
    slack_channel: str | None = None  # Override channel (optional)
    # ServiceNow integration
    servicenow_instance: str | None = None  # e.g. "dev12345.service-now.com"
    servicenow_basic_credentials: str | None = None  # must be 'user:password' for HTTP Basic auth
    servicenow_table: str = "incident"  # Target table
    repo_dir: str | None = None
    git_poll: bool = False
    auto_apply: bool = False
    require_clean_git: bool = True
    state_file: str | None = None
    dedup_ttl_seconds: int = _DEFAULT_DEDUP_TTL_SECONDS
    once: bool = False

    def __init__(
        self,
        manifest_paths: list[str],
        poll_interval_seconds: int = 300,
        github_repo: str | None = None,
        github_token: str | None = None,
        pr_base_branch: str = "main",
        dry_run: bool = False,
        slack_webhook_url: str | None = None,
        slack_channel: str | None = None,
        servicenow_instance: str | None = None,
        servicenow_basic_credentials: str | None = None,
        servicenow_api_key: str | None = None,
        servicenow_table: str = "incident",
        repo_dir: str | None = None,
        git_poll: bool = False,
        auto_apply: bool = False,
        require_clean_git: bool = True,
        state_file: str | None = None,
        dedup_ttl_seconds: int | None = None,
        once: bool = False,
        **_: object,
    ) -> None:
        if servicenow_basic_credentials is None and servicenow_api_key is not None:
            servicenow_basic_credentials = servicenow_api_key
        if state_file is None:
            env_state = os.environ.get("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE")
            state_file = env_state if env_state else None
        if dedup_ttl_seconds is None:
            env_ttl = os.environ.get("KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS")
            resolved_ttl = (
                _parse_dedup_ttl(env_ttl)
                if env_ttl is not None and env_ttl.strip() != ""
                else _DEFAULT_DEDUP_TTL_SECONDS
            )
        else:
            resolved_ttl = _parse_dedup_ttl(dedup_ttl_seconds)

        self.manifest_paths = manifest_paths
        self.poll_interval_seconds = poll_interval_seconds
        self.github_repo = github_repo
        self.github_token = github_token
        self.pr_base_branch = pr_base_branch
        self.dry_run = dry_run
        self.slack_webhook_url = slack_webhook_url
        self.slack_channel = slack_channel
        self.servicenow_instance = servicenow_instance
        self.servicenow_basic_credentials = servicenow_basic_credentials
        self.servicenow_table = servicenow_table
        self.repo_dir = repo_dir
        self.git_poll = bool(git_poll)
        self.auto_apply = bool(auto_apply)
        self.require_clean_git = bool(require_clean_git)
        self.state_file = state_file
        self.dedup_ttl_seconds = resolved_ttl
        self.once = bool(once)

    @property
    def servicenow_api_key(self) -> str | None:
        return self.servicenow_basic_credentials

    @servicenow_api_key.setter
    def servicenow_api_key(self, value: str | None) -> None:
        self.servicenow_basic_credentials = value


def _check_json_depth(value: Any, *, max_depth: int = 32) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting exceeds maximum depth {max_depth}")
        if isinstance(current, dict):
            for child in current.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
        elif isinstance(current, list):
            for child in current:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))


def _canonical_manifest_scope(manifest_path: str, repo_dir: str | None) -> tuple[str, str]:
    repo_scope = str(Path(repo_dir).resolve()) if repo_dir else ""
    p = Path(manifest_path)
    if repo_dir and not p.is_absolute():
        manifest_scope = str((Path(repo_dir) / p).resolve())
    else:
        manifest_scope = str(p.resolve())
    return repo_scope, manifest_scope


def _scrub_warning_value(value: Any) -> Any:
    if isinstance(value, str):
        return _scrub_drift_text(value)
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise ValueError("plan warning object keys must be strings")
        return {_scrub_drift_text(k): _scrub_warning_value(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [_scrub_warning_value(item) for item in value]
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("plan warning float must be finite")
        return value
    raise ValueError("unsupported value in plan warning")


def _validate_plan_envelope(
    data: object,
    *,
    returncode: int,
    manifest_path: str,
    repo_dir: str | None = None,
) -> tuple[dict[str, int], str]:
    """Validate canonical v1 or strict legacy 5-key plan JSON and compute SHA-256 fingerprint."""
    if not isinstance(data, dict):
        raise ValueError("plan output must be a JSON object")
    _check_json_depth(data, max_depth=32)

    keys = set(data.keys())
    v1_keys = {"schema", "manifest_name", "summary", "warnings", "order", "changes"}
    legacy_keys = {"manifest_name", "summary", "warnings", "order", "changes"}
    if "schema" in data:
        if data.get("schema") != PLAN_RESULT_SCHEMA:
            raise ValueError(f"unsupported plan schema: {data.get('schema')!r}")
        if keys != v1_keys:
            raise ValueError("unexpected or missing keys in keeper-plan-result.v1 envelope")
    elif keys != legacy_keys:
        raise ValueError("unrecognized legacy plan JSON envelope")

    manifest_name = data.get("manifest_name")
    if not isinstance(manifest_name, str) or not manifest_name.strip():
        raise ValueError("plan manifest_name must be a non-empty string")

    warnings = data.get("warnings")
    if not isinstance(warnings, list):
        raise ValueError("plan warnings must be a list")
    normalized_warnings: list[str] = []
    for warning_item in warnings:
        if isinstance(warning_item, str):
            normalized_warnings.append(_scrub_drift_text(warning_item))
        elif isinstance(warning_item, dict) and all(isinstance(k, str) for k in warning_item):
            normalized_warnings.append(
                json.dumps(
                    _scrub_warning_value(warning_item),
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        else:
            raise ValueError("plan warnings entries must be strings or JSON objects")

    order = data.get("order")
    if not isinstance(order, list) or not all(
        isinstance(item, str) and bool(item.strip()) for item in order
    ):
        raise ValueError("plan order must be a list of non-empty strings")

    raw_summary = data.get("summary")
    allowed_summary_sets = (_SUMMARY_KEYS, _SUMMARY_KEYS | {"skip"})
    if not isinstance(raw_summary, dict) or set(raw_summary.keys()) not in allowed_summary_sets:
        raise ValueError("plan summary must contain exact keys create/update/delete/conflict/noop")

    summary: dict[str, int] = {}
    for key, count in raw_summary.items():
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError(f"plan summary[{key!r}] must be a non-negative integer")
        summary[key] = count

    changes = data.get("changes")
    if not isinstance(changes, list):
        raise ValueError("plan changes must be a list of change objects")

    allowed_row_keys = {
        "kind",
        "uid_ref",
        "resource_type",
        "title",
        "keeper_uid",
        "before",
        "after",
        "reason",
        "explanation",
    }
    row_counts = {k: 0 for k in _SUMMARY_KEYS}
    normalized_rows: list[dict[str, Any]] = []
    for row in changes:
        if not isinstance(row, dict):
            raise ValueError("each plan change entry must be a JSON object")
        if set(row.keys()) - allowed_row_keys:
            raise ValueError("unexpected field in plan change entry")
        kind = row.get("kind")
        if not isinstance(kind, str) or kind not in _ALLOWED_CHANGE_KINDS:
            raise ValueError(f"invalid change kind: {kind!r}")
        uid_ref = row.get("uid_ref")
        if not isinstance(uid_ref, str) or not uid_ref.strip():
            raise ValueError("change uid_ref must be a non-empty string")
        resource_type = row.get("resource_type")
        if not isinstance(resource_type, str) or not resource_type.strip():
            raise ValueError("change resource_type must be a non-empty string")
        for opt_str_key in ("title", "keeper_uid", "reason"):
            opt_val = row.get(opt_str_key)
            if opt_val is not None and not isinstance(opt_val, str):
                raise ValueError(f"change {opt_str_key} must be a string or null")
        for opt_dict_key in ("before", "after"):
            opt_d = row.get(opt_dict_key)
            if opt_d is not None and not isinstance(opt_d, dict):
                raise ValueError(f"change {opt_dict_key} must be an object or null")

        if kind in row_counts:
            row_counts[kind] += 1
        normalized_rows.append(
            {
                "kind": kind,
                "uid_ref": _scrub_drift_text(uid_ref),
                "resource_type": resource_type,
                "title": _scrub_drift_text(row["title"]) if row.get("title") is not None else None,
                "keeper_uid": (
                    _scrub_drift_text(row["keeper_uid"])
                    if row.get("keeper_uid") is not None
                    else None
                ),
                "before": row.get("before"),
                "after": row.get("after"),
                "reason": (
                    _scrub_drift_text(row["reason"]) if row.get("reason") is not None else None
                ),
            }
        )

    for key in _SUMMARY_KEYS:
        if row_counts[key] != summary[key]:
            raise ValueError(
                f"plan summary[{key!r}]={summary[key]} does not match {row_counts[key]} change rows"
            )

    if summary["conflict"] != 0:
        raise ValueError("plan envelope contains conflicts under non-conflict exit code")

    mutating_total = summary["create"] + summary["update"] + summary["delete"]
    if returncode == 0 and mutating_total != 0:
        raise ValueError("plan exit 0 inconsistent with non-zero mutating changes")
    if returncode == 2 and mutating_total == 0:
        raise ValueError("plan exit 2 inconsistent with zero mutating changes")

    repo_scope, manifest_scope = _canonical_manifest_scope(manifest_path, repo_dir)
    normalized_rows.sort(
        key=lambda r: (
            str(r["kind"]),
            str(r["resource_type"]),
            str(r["uid_ref"]),
            str(r.get("keeper_uid") or ""),
        )
    )
    fingerprint_doc = {
        "schema": PLAN_RESULT_SCHEMA,
        "repo_scope": repo_scope,
        "manifest_scope": manifest_scope,
        "manifest_name": _scrub_drift_text(manifest_name),
        "summary": summary,
        "order": [_scrub_drift_text(x) for x in order],
        "warnings": sorted(normalized_warnings),
        "changes": normalized_rows,
    }
    canonical_bytes = json.dumps(
        fingerprint_doc,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return summary, hashlib.sha256(canonical_bytes).hexdigest()


def _validate_manifest_path_arg(manifest_path: str) -> str:
    """Reject empty, control/invisible-char, or dash-like manifest paths before CLI invocation."""
    import unicodedata

    if not isinstance(manifest_path, str) or not manifest_path.strip():
        raise ValueError("manifest_path must be a non-empty string")
    if any(
        ord(ch) < 32
        or ord(ch) == 127
        or unicodedata.category(ch) == "Cf"
        or (unicodedata.category(ch).startswith("Z") and ch != " ")
        for ch in manifest_path
    ):
        raise ValueError("manifest_path contains invalid control characters")
    stripped = manifest_path.lstrip()
    folded = unicodedata.normalize("NFKC", stripped)
    unicode_dashes = {
        "\u2010",
        "\u2011",
        "\u2012",
        "\u2013",
        "\u2014",
        "\u2015",
        "\u2212",
        "\ufe58",
        "\ufe63",
        "\uff0d",
    }
    if (
        stripped.startswith("-")
        or stripped[0] in unicode_dashes
        or (folded and (folded[0] == "-" or folded[0] in unicode_dashes))
    ):
        raise ValueError(f"manifest_path must not start with '-': {manifest_path!r}")
    return manifest_path


_GIT_CREDENTIAL_ENV_VARS: frozenset[str] = frozenset({"GITHUB_TOKEN", "GH_TOKEN"})
_GIT_GH_ALLOWED_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "SYSTEMROOT",
        "WINDIR",
        "PATHEXT",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GH_CONFIG_DIR",
        "GH_HOST",
    }
)


def _repo_git_config_overrides(cwd: str | None = None) -> list[str]:
    """Return ``-c`` overrides neutralizing repo-local fsmonitor, filter, diff, and remote hooks."""
    return repo_git_config_overrides(
        cwd,
        include_diffs=True,
        include_remotes=True,
        include_git_dir_env=False,
    )


def _minimal_git_gh_env(
    env: dict[str, str] | None = None, *, allow_tokens: bool = False
) -> dict[str, str]:
    """Build a minimal allowlisted env for git/gh so Keeper/ServiceNow secrets never leak."""
    source = os.environ if env is None else env
    allowed = (
        _GIT_GH_ALLOWED_ENV_VARS | _GIT_CREDENTIAL_ENV_VARS
        if allow_tokens
        else _GIT_GH_ALLOWED_ENV_VARS
    )
    filtered = {k: v for k, v in source.items() if k in allowed or k.upper() in allowed}
    filtered["GIT_CONFIG_NOSYSTEM"] = "1"
    filtered["GIT_CONFIG_GLOBAL"] = os.devnull
    return filtered


@contextmanager
def _safe_git_hooks_dir() -> Iterator[str]:
    """Yield an empty ``0700`` directory suitable for ``-c core.hooksPath=...``."""
    with km_fs.private_temp_root(prefix="km-git-hooks-") as hooks_root:
        yield str(hooks_root.path)


def _safe_git_argv(
    git_args: list[str] | tuple[str, ...],
    *,
    empty_hooks_dir: str,
    cwd: str | None = None,
) -> list[str]:
    """Prepend pager, hooks, fsmonitor, SSH, and repo-local config safety flags to git."""
    return [
        "git",
        "--no-pager",
        "-c",
        f"core.hooksPath={empty_hooks_dir}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "credential.helper=",
        "-c",
        "core.sshCommand=ssh",
        "-c",
        "core.pager=cat",
        "-c",
        "diff.external=",
        "-c",
        "core.editor=false",
        *_repo_git_config_overrides(cwd),
        "-c",
        "diff.ignoreSubmodules=none",
        *git_args,
    ]


def _run_safe_git(
    git_args: list[str] | tuple[str, ...],
    *,
    empty_hooks_dir: str,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    allow_tokens: bool = False,
    timeout: float = _GIT_STEP_TIMEOUT_SECONDS,
) -> _GitResult:
    """Run ``git`` with hooks and fsmonitor disabled and scoped credential env."""
    child_env = _minimal_git_gh_env(env, allow_tokens=allow_tokens)
    git_bin = resolve_safe_keeper_executable("git", cwd=cwd)
    cmd = [git_bin, *_safe_git_argv(git_args, empty_hooks_dir=empty_hooks_dir, cwd=cwd)[1:]]
    return _exec_and_capture(cmd, cwd=cwd, env=child_env, timeout=timeout)


def _validate_git_branch_name(
    branch_name: str,
    *,
    repo_dir: str | None = None,
    env: dict[str, str] | None = None,
    empty_hooks_dir: str | None = None,
) -> bool:
    """Return True iff *branch_name* is safe and accepted by ``git check-ref-format --branch``."""
    if not isinstance(branch_name, str) or not branch_name.strip():
        return False
    if branch_name.startswith("-") or any(ord(ch) <= 32 or ord(ch) == 127 for ch in branch_name):
        return False
    hooks_ctx = nullcontext(empty_hooks_dir) if empty_hooks_dir else _safe_git_hooks_dir()
    try:
        with hooks_ctx as hooks_dir:
            result = _run_safe_git(
                ["check-ref-format", "--branch", branch_name],
                empty_hooks_dir=hooks_dir,
                cwd=repo_dir,
                env=env,
                allow_tokens=False,
            )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False


_PLAN_SAFE_ENV_EXACT: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "TERM",
        "VIRTUAL_ENV",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
    }
)
_PLAN_SAFE_ENV_PREFIXES: tuple[str, ...] = ("LC_", "SSL_CERT_", "KEEPER_", "KSM_")
_PLAN_STRIP_ENV_PREFIXES: tuple[str, ...] = (
    "KEEPER_MANIFEST_GITHUB_",
    "KEEPER_MANIFEST_SLACK_",
    "KEEPER_MANIFEST_SERVICENOW_",
)


def _plan_subprocess_env() -> dict[str, str]:
    """Return a minimal env for ``keeper-manifest plan`` without daemon notification secrets."""
    return {
        key: value
        for key, value in os.environ.items()
        if not any(key.upper().startswith(p) for p in _PLAN_STRIP_ENV_PREFIXES)
        and (
            key.upper() in _PLAN_SAFE_ENV_EXACT
            or any(key.upper().startswith(p) for p in _PLAN_SAFE_ENV_PREFIXES)
        )
    }


def _git_working_tree_is_clean(cwd: str | None = None) -> bool:
    """Return True iff git working tree has no uncommitted changes (fail closed on errors)."""
    try:
        with _safe_git_hooks_dir() as hooks_dir:
            result = _run_safe_git(
                ["status", "--porcelain", "--ignore-submodules=none"],
                empty_hooks_dir=hooks_dir,
                cwd=cwd,
                allow_tokens=False,
            )
        return result.returncode == 0 and result.stdout.strip() == ""
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False


def _resolve_plan_command(repo_dir: str | None) -> list[str]:
    """Resolve the matching ``keeper-manifest`` command for ``plan --json``.

    Prefer the sibling ``keeper-manifest`` next to the active interpreter so
    unrelated/stale PATH binaries cannot hijack the envelope version; if that
    sibling is rejected (for example inside a temp-root test venv) or absent,
    invoke the active interpreter with ``-P -m keeper_manifest.cli`` instead of
    falling back to a different PATH installation.
    """
    if os.environ.get("PATH"):
        try:
            # Fail closed when PATH resolves an untrusted (temp/cwd/writable) binary.
            resolve_safe_keeper_executable("keeper-manifest", cwd=repo_dir)
        except FileNotFoundError as exc:
            if "not found on PATH" not in str(exc):
                raise
    if sys.executable:
        sibling_dir = str(Path(sys.executable).parent)
        try:
            km_bin = resolve_safe_keeper_executable(
                "keeper-manifest",
                cwd=repo_dir,
                search_path=sibling_dir,
            )
            return [km_bin]
        except (FileNotFoundError, ValueError):
            try:
                importlib.metadata.distribution("keeper-manifest")
                return [sys.executable, "-P", "-m", "keeper_manifest.cli"]
            except importlib.metadata.PackageNotFoundError:
                pass
            repo_abs = os.path.abspath(repo_dir) if repo_dir else ""
            cwd_abs = os.getcwd()
            safe_search_paths = [
                p
                for p in sys.path
                if p not in ("", ".")
                and os.path.abspath(p) != cwd_abs
                and (not repo_abs or os.path.abspath(p) != repo_abs)
            ]
            if (
                importlib.machinery.PathFinder.find_spec("keeper_manifest", safe_search_paths)
                is not None
            ):
                return [sys.executable, "-P", "-m", "keeper_manifest.cli"]
    km_bin = resolve_safe_keeper_executable("keeper-manifest", cwd=repo_dir)
    return [km_bin]


def _run_keeper_manifest_plan(manifest_path: str, *, repo_dir: str | None = None) -> DriftResult:
    """Run keeper-manifest plan --json and return structured result."""
    try:
        safe_manifest_path = _validate_manifest_path_arg(manifest_path)
        cmd = [*_resolve_plan_command(repo_dir), "plan", safe_manifest_path, "--json"]
        proc = _exec_and_capture(
            cmd,
            cwd=repo_dir,
            env=_plan_subprocess_env(),
            timeout=_KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS,
        )
        stdout_raw = proc.stdout
        stderr_raw = proc.stderr
        if proc.returncode not in (0, 2):
            safe_err = _scrub_drift_text(stderr_raw[:200])
            return DriftResult(
                manifest_path=manifest_path,
                has_drift=False,
                error=f"keeper-manifest plan failed (exit {proc.returncode}): {safe_err}",
            )
        if len(stdout_raw.encode("utf-8")) > _MAX_PLAN_STDOUT_BYTES:
            raise ValueError("keeper-manifest plan output exceeded maximum byte limit")
        data = json.loads(stdout_raw)
        summary, plan_fp = _validate_plan_envelope(
            data,
            returncode=proc.returncode,
            manifest_path=manifest_path,
            repo_dir=repo_dir,
        )
        has_drift = proc.returncode == 2
        return DriftResult(
            manifest_path=manifest_path,
            has_drift=has_drift,
            plan_summary=summary,
            plan_fingerprint=plan_fp,
        )
    except subprocess.TimeoutExpired:
        return DriftResult(
            manifest_path=manifest_path,
            has_drift=False,
            error=f"keeper-manifest plan timed out after {_KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS}s",
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return DriftResult(
            manifest_path=manifest_path,
            has_drift=False,
            error=_scrub_drift_text(exc),
        )


def _format_pr_body(drift: DriftResult) -> str:
    """Format a GitHub PR body for a drift fix proposal."""
    summary = drift.plan_summary
    safe_manifest_md = safe_text(drift.manifest_path, mode="markdown")
    plan_cmd = safe_shell_command_hint(
        [
            "keeper-manifest",
            "plan",
            drift.manifest_path,
            "--out",
            "plan.json",
            "--json",
        ],
        surface="plain",
        path_indices=frozenset({2}),
        shell="posix",  # nosec B604 -- quoting dialect only, not subprocess shell
    )
    apply_cmd = safe_shell_command_hint(
        [
            "keeper-manifest",
            "apply",
            drift.manifest_path,
            "--plan",
            "plan.json",
            "--expected-plan-sha256",
            "<plan_sha256>",
            "--auto-approve",
        ],
        surface="plain",
        path_indices=frozenset({2}),
        shell="posix",  # nosec B604 -- quoting dialect only, not subprocess shell
    )
    local_apply_lines = (
        ["Or locally:", markdown_code_fence(f"{plan_cmd}\n{apply_cmd}", lang="bash")]
        if plan_cmd is not None and apply_cmd is not None
        else [
            "Or locally: run `keeper-manifest plan <manifest> --out plan.json --json` and then "
            "`keeper-manifest apply <manifest> --plan plan.json --expected-plan-sha256 "
            "<plan_sha256> --auto-approve` manually against the "
            "manifest path above (command omitted because the path contains characters that "
            "cannot be quoted safely for a single-line shell command)."
        ]
    )
    lines = [
        "## 🔄 Keeper Manifest Drift Detected - Auto-generated Fix Proposal",
        "",
        f"**Manifest:** `{safe_manifest_md}`",
        "",
        "### Plan summary",
        "",
        "| Change | Count |",
        "|--------|-------|",
        f"| Create | {summary.get('create', 0)} |",
        f"| Update | {summary.get('update', 0)} |",
        f"| Delete | {summary.get('delete', 0)} |",
        f"| Conflict | {summary.get('conflict', 0)} |",
        f"| No-op | {summary.get('noop', 0)} |",
        "",
        "### Review checklist",
        "",
        "- [ ] Reviewed the plan summary above",
        "- [ ] Confirmed no unintended deletes",
        "- [ ] No conflicts present",
        "",
        "### To apply",
        "",
        "Merge this PR - the `keeper-manifest-apply-on-merge` workflow will run `keeper-manifest plan --out plan.json --json` followed by `keeper-manifest apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve`.",
        "",
        *local_apply_lines,
        "",
        "_Generated by Keeper Manifest drift-watch daemon. Do not modify this PR directly._",
    ]
    return "\n".join(lines)


_ALLOWED_HTTP_SCHEMES: frozenset[str] = frozenset({"https"})
_LOCALHOST_WEBHOOK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


def _is_loopback_webhook_host(host: str) -> bool:
    return host.lower() in _LOCALHOST_WEBHOOK_HOSTS


def _require_http_url(url: str, *, label: str) -> str:
    """Validate an outbound webhook URL via ``core.boundaries.net.require_safe_url``."""
    import urllib.parse as _up

    from keeper_manifest.core.boundaries.net import _is_localhost, require_safe_url

    host = _up.urlsplit(url).hostname or ""
    is_localhost = _is_localhost(host) and _is_loopback_webhook_host(host)
    return require_safe_url(
        url,
        allow_http=is_localhost,
        allow_localhost=is_localhost,
        allow_private_targets=False,
        context=label,
    )


def _notify_slack(drift: DriftResult, config: WatchConfig) -> bool:
    """Post a drift alert to Slack via incoming webhook. Returns True on delivery."""
    slack_url = getattr(config, "slack_webhook_url", None)
    if not slack_url:
        return False
    import json as _json
    import urllib.parse as _up
    import urllib.request

    try:
        webhook = _require_http_url(slack_url, label="slack_webhook_url")
    except ValueError as exc:
        logger.warning(
            "Slack notification skipped: %s",
            _scrub_drift_text(exc, extra_secrets=(slack_url,)),
        )
        return False
    parsed_webhook = _up.urlparse(webhook)
    is_local_http = parsed_webhook.scheme.lower() == "http" and _is_loopback_webhook_host(
        parsed_webhook.hostname or ""
    )
    summary = drift.plan_summary
    safe_manifest = safe_text(drift.manifest_path, mode="markdown")
    text = (
        f":rotating_light: *PAM Drift Detected*\n"
        f"Manifest: `{safe_manifest}`\n"
        f"Create: {summary.get('create', 0)} | "
        f"Update: {summary.get('update', 0)} | "
        f"Delete: {summary.get('delete', 0)} | "
        f"Conflict: {summary.get('conflict', 0)}"
    )
    payload: dict[str, str] = {"text": text}
    slack_chan = getattr(config, "slack_channel", None)
    if slack_chan:
        payload["channel"] = slack_chan
    try:
        from keeper_manifest.core.boundaries.net import safe_urlopen

        req = urllib.request.Request(
            webhook,
            data=_json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        # Use the shared guard rather than bare `urlopen`: the ServiceNow sibling
        # below already does. Bare `urlopen` follows 30x redirects, so a hijacked
        # or typo'd webhook host could steer this POST at an internal address
        # (including IMDS) from a daemon whose environment holds KEEPER_* and
        # GITHUB_TOKEN. `safe_urlopen` refuses redirects and re-checks the target.
        with safe_urlopen(req, timeout=10, allow_http=is_local_http, allow_localhost=is_local_http):
            pass
        logger.info("Slack drift alert sent for %s", safe_manifest)
        return True
    except Exception as exc:
        logger.warning(
            "Slack notification failed: %s",
            _scrub_drift_text(exc, extra_secrets=(slack_url,)),
        )
        return False


def _notify_servicenow(drift: DriftResult, config: WatchConfig) -> str | None:
    """Open a ServiceNow incident for a detected PAM drift."""
    sn_creds = getattr(config, "servicenow_basic_credentials", None) or getattr(
        config, "servicenow_api_key", None
    )
    if not getattr(config, "servicenow_instance", None) or not sn_creds:
        return None
    import base64 as _b64
    import json as _json
    import urllib.parse as _up
    import urllib.request

    instance_value = config.servicenow_instance.strip()  # type: ignore[union-attr]
    parsed = _up.urlparse(
        instance_value if "://" in instance_value else f"https://{instance_value}"
    )
    hostname = parsed.hostname or ""
    if (
        parsed.scheme.lower() not in _ALLOWED_HTTP_SCHEMES
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        logger.warning("ServiceNow notify skipped: invalid servicenow_instance")
        return None
    formatted_host = (
        f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    )
    try:
        port = parsed.port
    except ValueError:
        logger.warning("ServiceNow notify skipped: invalid servicenow_instance port")
        return None
    instance_host = f"{formatted_host}:{port}" if port is not None else formatted_host
    summary = drift.plan_summary
    safe_manifest = safe_text(drift.manifest_path, mode="plain")
    description = (
        f"PAM drift detected in manifest: {safe_manifest}\n"
        f"Changes: create={summary.get('create', 0)}, "
        f"update={summary.get('update', 0)}, "
        f"delete={summary.get('delete', 0)}, "
        f"conflict={summary.get('conflict', 0)}\n"
        f"Action: Review and apply Keeper Manifest manifest to remediate."
    )
    payload = {
        "short_description": f"PAM drift detected: {safe_manifest}",
        "description": description,
        "urgency": "2",
        "impact": "2",
        "category": "Security",
        "subcategory": "Privileged Access",
    }
    safe_table = _up.quote(getattr(config, "servicenow_table", "incident"), safe="")
    url = f"https://{instance_host}/api/now/table/{safe_table}"
    # API key as Basic auth header (ServiceNow pattern: user:password)
    auth = _b64.b64encode(sn_creds.encode()).decode()
    try:
        req = urllib.request.Request(
            url,
            data=_json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Basic {auth}",
                "Accept": "application/json",
            },
            method="POST",
        )
        from keeper_manifest.core.boundaries.net import safe_urlopen

        with safe_urlopen(req, timeout=15, max_response_bytes=_MAX_HTTP_RESPONSE_BYTES + 1) as resp:
            raw = resp.read(_MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_HTTP_RESPONSE_BYTES:
                raise ValueError("ServiceNow response exceeded 1048576 bytes")
            result = _json.loads(raw)
            ticket = result.get("result", {}).get("number", "unknown")
            logger.info(
                "ServiceNow incident %s created for drift in %s",
                safe_text(ticket, mode="log"),
                safe_manifest,
            )
            return ticket
    except Exception as exc:
        logger.warning(
            "ServiceNow notification failed: %s",
            _scrub_drift_text(exc, extra_secrets=(sn_creds,)),
        )
        return None


def _create_and_push_branch(
    branch_name: str,
    manifest_path: str,
    env: dict,
    base_branch: str,
    *,
    repo_dir: str | None = None,
) -> bool:
    """Create local branch, empty drift-marker commit, push to origin, then restore base branch."""
    manifest_stem = safe_text(Path(manifest_path).stem, mode="plain", allow_newlines=False)
    commit_msg = f"chore(drift-watch): drift detected in {manifest_stem}"
    merged_env = _minimal_git_gh_env(allow_tokens=True)
    merged_env.update(
        {k: v for k, v in env.items() if k in _GIT_GH_ALLOWED_ENV_VARS | _GIT_CREDENTIAL_ENV_VARS}
    )
    extra_git_secrets = (
        str(merged_env.get("GITHUB_TOKEN") or "") or None,
        str(merged_env.get("GH_TOKEN") or "") or None,
    )
    checked_out_branch = False
    git_steps: tuple[tuple[list[str], bool], ...] = (
        (["checkout", "-b", branch_name], False),
        (["commit", "--no-verify", "--allow-empty", "-m", commit_msg], False),
        (["push", "--no-verify", "origin", branch_name], True),
    )
    try:
        with _safe_git_hooks_dir() as hooks_dir:
            if not _validate_git_branch_name(
                branch_name,
                repo_dir=repo_dir,
                env=merged_env,
                empty_hooks_dir=hooks_dir,
            ):
                logger.error(
                    "git step refused: invalid branch_name %r", _scrub_drift_text(branch_name)
                )
                return False
            if not _validate_git_branch_name(
                base_branch,
                repo_dir=repo_dir,
                env=merged_env,
                empty_hooks_dir=hooks_dir,
            ):
                logger.error(
                    "git step refused: invalid base_branch %r", _scrub_drift_text(base_branch)
                )
                return False
            staged = _run_safe_git(
                ["diff", "--cached", "--ignore-submodules=none", "--name-only"],
                empty_hooks_dir=hooks_dir,
                cwd=repo_dir,
                env=merged_env,
                allow_tokens=False,
            )
            if staged.returncode != 0:
                detail = _scrub_drift_text(
                    (staged.stderr or staged.stdout or "").strip(),
                    extra_secrets=extra_git_secrets,
                )
                logger.error(
                    "git step failed (%s): %s",
                    ["git", "diff", "--cached", "--ignore-submodules=none", "--name-only"],
                    safe_text(detail[:500], mode="log"),
                )
                return False
            if staged.stdout:
                logger.error(
                    "git step refused: staged index files present; refusing to commit or push"
                )
                return False
            try:
                for step_args, allow_tokens in git_steps:
                    result = _run_safe_git(
                        step_args,
                        empty_hooks_dir=hooks_dir,
                        cwd=repo_dir,
                        env=merged_env,
                        allow_tokens=allow_tokens,
                    )
                    if step_args[:2] == ["checkout", "-b"] and result.returncode == 0:
                        checked_out_branch = True
                    if result.returncode != 0:
                        detail = _scrub_drift_text(
                            (result.stderr or result.stdout or "").strip(),
                            extra_secrets=extra_git_secrets,
                        )
                        logger.error(
                            "git step failed (%s): %s",
                            ["git", *step_args],
                            safe_text(detail[:500], mode="log"),
                        )
                        return False
                    if step_args[0] == "push":
                        restore = _run_safe_git(
                            ["checkout", base_branch],
                            empty_hooks_dir=hooks_dir,
                            cwd=repo_dir,
                            env=merged_env,
                            allow_tokens=False,
                        )
                        checked_out_branch = restore.returncode != 0
                        if restore.returncode != 0:
                            detail = _scrub_drift_text(
                                (restore.stderr or restore.stdout or "").strip(),
                                extra_secrets=extra_git_secrets,
                            )
                            logger.error(
                                "git step failed (%s): %s",
                                ["git", "checkout", base_branch],
                                safe_text(detail[:500], mode="log"),
                            )
                            return False
                return True
            except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
                logger.error(
                    "git step failed: %s",
                    _scrub_drift_text(exc, extra_secrets=extra_git_secrets),
                )
                return False
            finally:
                if checked_out_branch:
                    try:
                        restore = _run_safe_git(
                            ["checkout", base_branch],
                            empty_hooks_dir=hooks_dir,
                            cwd=repo_dir,
                            env=merged_env,
                            allow_tokens=False,
                        )
                        if restore.returncode != 0:
                            detail = _scrub_drift_text(
                                (restore.stderr or restore.stdout or "").strip(),
                                extra_secrets=extra_git_secrets,
                            )
                            logger.error(
                                "git step failed (%s): %s",
                                ["git", "checkout", base_branch],
                                safe_text(detail[:500], mode="log"),
                            )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        logger.error(
                            "git checkout restore failed (%s): %s",
                            base_branch,
                            safe_text(
                                _scrub_drift_text(exc, extra_secrets=extra_git_secrets), mode="log"
                            ),
                        )
    except OSError as exc:
        logger.error(
            "git step failed: %s",
            _scrub_drift_text(exc, extra_secrets=extra_git_secrets),
        )
        return False


def _open_github_pr(
    drift: DriftResult,
    config: WatchConfig,
    branch_name: str,
) -> str | None:
    """Open a GitHub PR for a drift fix using GitHub API via gh CLI."""
    github_repo = getattr(config, "github_repo", None)
    github_token = getattr(config, "github_token", None)
    pr_base_branch = getattr(config, "pr_base_branch", "main")
    repo_dir = getattr(config, "repo_dir", None)
    if not github_repo or not github_token:
        logger.warning("GitHub repo/token not configured - skipping PR creation")
        return None
    if str(github_repo).startswith("-"):
        logger.error(
            "Invalid GitHub repo argument (leading '-'): %s",
            safe_text(_scrub_drift_text(github_repo), mode="log"),
        )
        return None

    env = _minimal_git_gh_env(allow_tokens=True)
    env["GITHUB_TOKEN"] = github_token

    pr_body = _format_pr_body(drift)
    manifest_name = safe_text(Path(drift.manifest_path).stem, mode="plain")

    if not _create_and_push_branch(
        branch_name,
        drift.manifest_path,
        env,
        pr_base_branch,
        repo_dir=repo_dir,
    ):
        return None

    try:
        gh_bin = resolve_safe_keeper_executable("gh", cwd=repo_dir)
        gh_cmd = [
            gh_bin,
            "pr",
            "create",
            "--repo",
            github_repo,
            "--base",
            pr_base_branch,
            "--head",
            branch_name,
            "--title",
            f"fix(drift): PAM drift detected in {manifest_name}",
            "--body",
            pr_body,
            "--label",
            "drift-remediation",
        ]
        proc = _exec_and_capture(gh_cmd, cwd=repo_dir, env=env, timeout=_GH_PR_TIMEOUT_SECONDS)
        pr_stdout = proc.stdout
        pr_stderr = proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.error(
            "Failed to open PR: %s",
            _scrub_drift_text(exc, extra_secrets=(github_token,)),
        )
        return None
    if proc.returncode == 0:
        pr_url = pr_stdout.strip()
        logger.info("Opened drift PR: %s", safe_text(pr_url, mode="log"))
        return pr_url
    logger.error(
        "Failed to open PR: %s",
        safe_text(
            _scrub_drift_text(pr_stderr[:200], extra_secrets=(github_token,)),
            mode="log",
        ),
    )
    return None


@dataclass(frozen=True)
class _StateLoadError:
    reason: str
    can_overwrite: bool


def _utc_iso_now() -> str:
    return datetime.now(UTC).isoformat()


def _config_secret_tuple(config: Any) -> tuple[str | None, ...]:
    return (
        getattr(config, "github_token", None),
        getattr(config, "servicenow_basic_credentials", None),
        getattr(config, "servicenow_api_key", None),
        getattr(config, "slack_webhook_url", None),
    )


def _resolve_state_file_path(config: Any) -> Path:
    explicit = getattr(config, "state_file", None) or os.environ.get(
        "KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE"
    )
    if isinstance(explicit, str) and explicit.strip():
        return Path(explicit.strip())

    state_dir_env = os.environ.get("KEEPER_MANIFEST_DRIFT_WATCH_STATE_DIR")
    xdg_state_env = os.environ.get("XDG_STATE_HOME")
    if state_dir_env and state_dir_env.strip():
        base_dir = Path(state_dir_env.strip())
    elif xdg_state_env and xdg_state_env.strip():
        base_dir = Path(xdg_state_env.strip()) / "keeper-manifest" / "drift-watch"
    else:
        base_dir = Path.home() / ".keeper" / "drift-watch"

    repo_dir = getattr(config, "repo_dir", None)
    manifest_paths = list(getattr(config, "manifest_paths", []) or [])
    resolved_manifests = sorted(
        _canonical_manifest_scope(str(m), repo_dir)[1] for m in manifest_paths
    )
    scope_payload = json.dumps(
        {
            "repo_dir": str(Path(repo_dir).resolve()) if repo_dir else "",
            "github_repo": getattr(config, "github_repo", None) or "",
            "manifests": resolved_manifests,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(scope_payload).hexdigest()[:24]
    return base_dir / f"state-{digest}.json"


def _empty_watch_state(*, healthy: bool = True, error: str | None = None) -> dict[str, Any]:
    now_iso = _utc_iso_now()
    return {
        "schema": DRIFT_WATCH_STATE_SCHEMA,
        "healthy": healthy,
        "status": "clean" if healthy else "error",
        "updated_at": now_iso,
        "last_attempt_at": now_iso,
        "last_success_at": None,
        "last_error": error[:500] if error else None,
        "manifests": {},
    }


def _load_watch_state(
    state_path: Path,
    *,
    extra_secrets: tuple[str | None, ...] = (),
) -> tuple[dict[str, Any], _StateLoadError | None]:
    try:
        lst = os.lstat(state_path)
    except FileNotFoundError:
        return _empty_watch_state(healthy=True), None
    except OSError as exc:
        reason = _scrub_drift_text(exc, extra_secrets=extra_secrets)[:500]
        logger.error("Failed to stat drift-watch state file: %s", reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=False
        )

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        reason = "refusing symlink or non-regular drift-watch state file"
        logger.error("%s: %s", reason, _scrub_drift_text(state_path, extra_secrets=extra_secrets))
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=False
        )

    if lst.st_nlink != 1:
        reason = "refusing non-regular or hardlinked drift-watch state file"
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=False
        )
    if lst.st_size > _MAX_STATE_BYTES:
        reason = f"drift-watch state file exceeds {_MAX_STATE_BYTES} bytes"
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=False
        )

    try:
        with km_fs.WorkspaceRoot(state_path.parent, label="drift-watch state") as ws:
            raw_bytes = km_fs.read_bytes(
                ws,
                state_path.name,
                max_bytes=_MAX_STATE_BYTES,
                label="drift-watch state",
            )
    except km_fs.ResourceLimitError:
        reason = f"drift-watch state file exceeds {_MAX_STATE_BYTES} bytes"
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=False
        )
    except (OSError, ValueError) as exc:
        reason = _scrub_drift_text(exc, extra_secrets=extra_secrets)[:500]
        logger.error("Failed to read drift-watch state file: %s", reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=False
        )

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
        _check_json_depth(parsed, max_depth=32)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        reason = (
            "corrupt drift-watch state JSON: "
            f"{safe_text(_scrub_drift_text(exc, extra_secrets=extra_secrets)[:300], mode='log')}"
        )
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=True
        )

    if not isinstance(parsed, dict):
        reason = "corrupt drift-watch state: root must be JSON object"
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=True
        )
    if parsed.get("schema") != DRIFT_WATCH_STATE_SCHEMA:
        reason = (
            "unsupported drift-watch state schema: "
            f"{safe_text(_scrub_drift_text(parsed.get('schema'), extra_secrets=extra_secrets)[:120], mode='log')}"
        )
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=True
        )
    healthy_val = parsed.get("healthy")
    raw_manifests = parsed.get("manifests", {})
    if not isinstance(healthy_val, bool) or not isinstance(raw_manifests, dict):
        reason = "malformed drift-watch state fields"
        logger.error(reason)
        return _empty_watch_state(healthy=False, error=reason), _StateLoadError(
            reason=reason, can_overwrite=True
        )

    normalized_manifests: dict[str, dict[str, Any]] = {}
    for mf_key, mf_val in raw_manifests.items():
        if not isinstance(mf_key, str) or not isinstance(mf_val, dict):
            continue
        active_fp = mf_val.get("active_fingerprint")
        raw_deliv = mf_val.get("deliveries", {})
        clean_deliv: dict[str, dict[str, Any]] = {}
        if isinstance(raw_deliv, dict):
            for ch_name, ch_val in raw_deliv.items():
                if not isinstance(ch_name, str) or not isinstance(ch_val, dict):
                    continue
                fp_val = ch_val.get("fingerprint")
                ts_val = ch_val.get("delivered_at")
                if (
                    isinstance(fp_val, str)
                    and fp_val
                    and isinstance(ts_val, (int, float))
                    and not isinstance(ts_val, bool)
                ):
                    clean_deliv[ch_name] = {
                        "fingerprint": fp_val,
                        "delivered_at": float(ts_val),
                    }
        normalized_manifests[mf_key] = {
            "active_fingerprint": active_fp if isinstance(active_fp, str) and active_fp else None,
            "deliveries": clean_deliv,
        }

    last_success = parsed.get("last_success_at")
    last_attempt = parsed.get("last_attempt_at")
    last_err = parsed.get("last_error")
    status_val = parsed.get("status")
    return (
        {
            "schema": DRIFT_WATCH_STATE_SCHEMA,
            "healthy": healthy_val,
            "status": status_val
            if isinstance(status_val, str)
            else ("clean" if healthy_val else "error"),
            "updated_at": _utc_iso_now(),
            "last_attempt_at": last_attempt if isinstance(last_attempt, str) else None,
            "last_success_at": last_success if isinstance(last_success, str) else None,
            "last_error": (
                _scrub_drift_text(last_err, extra_secrets=extra_secrets)[:500]
                if isinstance(last_err, str) and last_err
                else None
            ),
            "manifests": normalized_manifests,
        },
        None,
    )


def _save_watch_state(
    state_path: Path,
    state_doc: dict[str, Any],
    *,
    extra_secrets: tuple[str | None, ...] = (),
) -> bool:
    try:
        lst = os.lstat(state_path)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            logger.error(
                "Refusing to overwrite symlink or non-regular state file: %s",
                _scrub_drift_text(state_path, extra_secrets=extra_secrets),
            )
            return False
    except FileNotFoundError:
        pass
    except OSError as exc:
        logger.error(
            "Failed to inspect state path %s: %s",
            _scrub_drift_text(state_path, extra_secrets=extra_secrets),
            _scrub_drift_text(exc, extra_secrets=extra_secrets),
        )
        return False

    state_doc["schema"] = DRIFT_WATCH_STATE_SCHEMA
    state_doc["updated_at"] = _utc_iso_now()
    if state_doc.get("last_error"):
        state_doc["last_error"] = _scrub_drift_text(
            state_doc["last_error"], extra_secrets=extra_secrets
        )[:500]
    serialized = json.dumps(state_doc, indent=2, sort_keys=True).encode("utf-8")
    if len(serialized) > _MAX_STATE_BYTES:
        logger.error(
            "Serialized drift-watch state exceeds %d bytes; refusing write", _MAX_STATE_BYTES
        )
        return False

    try:
        from keeper_manifest.core.path_guard import (  # noqa: PLC0415
            _SUPPORTS_DIR_FD,
            write_text_atomic_dirfd,
            write_text_atomic_fallback,
        )

        if (
            _SUPPORTS_DIR_FD
            and bool(getattr(os, "O_DIRECTORY", 0))
            and bool(getattr(os, "O_NOFOLLOW", 0))
        ):
            try:
                write_text_atomic_dirfd(
                    state_path,
                    serialized.decode("utf-8"),
                    label="drift-watch state",
                    mode=0o600,
                )
            except ValueError as exc:
                safe_exc = _scrub_drift_text(exc, extra_secrets=extra_secrets)
                logger.error("Refusing drift-watch state write: %s", safe_exc)
                if os.name != "nt" and "group/world-writable" in str(exc):
                    logger.error(
                        "Hint: tighten state directory permissions (e.g. 'chmod 0700 ~/.keeper' "
                        "or set 'umask 0022') or pass --state-file in a 0700 directory."
                    )
                return False
            return True

        try:
            write_text_atomic_fallback(
                state_path,
                serialized.decode("utf-8"),
                mode=0o600,
                label="drift-watch state",
            )
        except ValueError as exc:
            logger.error(
                "Refusing drift-watch state write: %s",
                _scrub_drift_text(exc, extra_secrets=extra_secrets),
            )
            return False
        return True
    except OSError as exc:
        logger.error(
            "Failed to persist drift-watch state: %s",
            _scrub_drift_text(exc, extra_secrets=extra_secrets),
        )
        return False


def _fallback_drift_fingerprint(manifest_scope: str, summary: dict[str, Any]) -> str:
    raw = json.dumps(
        {"manifest_scope": manifest_scope, "summary": summary},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_channel_delivered(
    manifest_entry: dict[str, Any],
    channel: str,
    fingerprint: str,
    *,
    now_epoch: float,
    ttl_seconds: int,
) -> bool:
    if ttl_seconds <= 0:
        return False
    deliveries = manifest_entry.get("deliveries")
    if not isinstance(deliveries, dict):
        return False
    record = deliveries.get(channel)
    if not isinstance(record, dict):
        return False
    if record.get("fingerprint") != fingerprint:
        return False
    delivered_at = record.get("delivered_at")
    if not isinstance(delivered_at, (int, float)) or isinstance(delivered_at, bool):
        return False
    return (now_epoch - float(delivered_at)) < float(ttl_seconds)


def watch_loop(config: WatchConfig) -> None:
    """
    Main drift-watch loop.
    Polls manifests every poll_interval_seconds, persists 0600 health/dedup state,
    and dispatches per-destination alerts/PRs on new drift.
    """
    if getattr(config, "auto_apply", False):
        raise NotImplementedError(
            "drift-watch --auto-apply is not implemented in watch_loop yet; refusing to run"
        )
    if getattr(config, "git_poll", False):
        raise NotImplementedError(
            "drift-watch --git-poll is not implemented in watch_loop yet; refusing to run"
        )

    logger.info(
        "drift-watch starting: %d manifests, interval=%ds",
        len(config.manifest_paths),
        config.poll_interval_seconds,
    )
    current_interval = float(config.poll_interval_seconds)
    repo_dir = getattr(config, "repo_dir", None)
    dedup_ttl = int(getattr(config, "dedup_ttl_seconds", _DEFAULT_DEDUP_TTL_SECONDS))
    extra_secrets = _config_secret_tuple(config)
    require_clean_git = bool(getattr(config, "require_clean_git", True)) and not bool(
        getattr(config, "dry_run", False)
    )

    while True:
        drift_detected_in_loop = False
        error_in_loop = False
        state_path = _resolve_state_file_path(config)
        state_doc, load_err = _load_watch_state(state_path, extra_secrets=extra_secrets)

        if require_clean_git and not _git_working_tree_is_clean(cwd=repo_dir):
            error_in_loop = True
            logger.error(
                "drift-watch tick skipped: git working tree is dirty (--require-clean-git)"
            )
            if load_err is None:
                state_doc["healthy"] = False
                state_doc["status"] = "error"
                state_doc["last_error"] = "git working tree is dirty"
                _save_watch_state(state_path, state_doc, extra_secrets=extra_secrets)
        elif load_err is not None:
            error_in_loop = True
            if load_err.can_overwrite:
                unhealthy_doc = _empty_watch_state(healthy=False, error=load_err.reason)
                _save_watch_state(state_path, unhealthy_doc, extra_secrets=extra_secrets)
        else:
            now_iso = _utc_iso_now()
            state_doc["last_attempt_at"] = now_iso
            manifests_map: dict[str, dict[str, Any]] = state_doc.setdefault("manifests", {})

            for manifest_path in config.manifest_paths:
                _, manifest_scope = _canonical_manifest_scope(manifest_path, repo_dir)
                try:
                    drift = _run_keeper_manifest_plan(manifest_path, repo_dir=repo_dir)
                    if drift.error:
                        error_in_loop = True
                        safe_plan_err = _scrub_drift_text(drift.error, extra_secrets=extra_secrets)
                        logger.error("Plan error for %s: %s", manifest_path, safe_plan_err)
                        state_doc["healthy"] = False
                        state_doc["status"] = "error"
                        state_doc["last_error"] = safe_plan_err[:500]
                        if not _save_watch_state(
                            state_path, state_doc, extra_secrets=extra_secrets
                        ):
                            error_in_loop = True
                        continue

                    if not drift.has_drift:
                        logger.debug("No drift: %s", manifest_path)
                        manifests_map[manifest_scope] = {
                            "active_fingerprint": None,
                            "deliveries": {},
                        }
                        continue

                    drift_detected_in_loop = True
                    logger.warning(
                        "DRIFT DETECTED: %s - create=%d update=%d delete=%d",
                        manifest_path,
                        drift.plan_summary.get("create", 0),
                        drift.plan_summary.get("update", 0),
                        drift.plan_summary.get("delete", 0),
                    )
                    fp = drift.plan_fingerprint or _fallback_drift_fingerprint(
                        manifest_scope, drift.plan_summary
                    )
                    mf_entry = manifests_map.setdefault(
                        manifest_scope,
                        {"active_fingerprint": None, "deliveries": {}},
                    )
                    if mf_entry.get("active_fingerprint") != fp:
                        mf_entry["active_fingerprint"] = fp
                        mf_entry["deliveries"] = {}

                    # Commit pre-delivery health check to verify writable 0600 state before side effects.
                    state_doc["healthy"] = not error_in_loop
                    state_doc["status"] = "error" if error_in_loop else "drift"
                    if not _save_watch_state(state_path, state_doc, extra_secrets=extra_secrets):
                        error_in_loop = True
                        continue

                    now_epoch = time.time()
                    deliveries = mf_entry.setdefault("deliveries", {})

                    if getattr(config, "dry_run", False):
                        logger.info("dry_run=True - skipping Slack, ServiceNow, and PR creation")
                        continue

                    if not _is_channel_delivered(
                        mf_entry, "slack", fp, now_epoch=now_epoch, ttl_seconds=dedup_ttl
                    ):
                        slack_ok = _notify_slack(drift, config)
                        if slack_ok and getattr(config, "slack_webhook_url", None):
                            deliveries["slack"] = {
                                "fingerprint": fp,
                                "delivered_at": time.time(),
                            }
                            _save_watch_state(state_path, state_doc, extra_secrets=extra_secrets)

                    if not _is_channel_delivered(
                        mf_entry, "servicenow", fp, now_epoch=now_epoch, ttl_seconds=dedup_ttl
                    ):
                        sn_ticket = _notify_servicenow(drift, config)
                        if sn_ticket is not None and getattr(config, "servicenow_instance", None):
                            deliveries["servicenow"] = {
                                "fingerprint": fp,
                                "delivered_at": time.time(),
                            }
                            _save_watch_state(state_path, state_doc, extra_secrets=extra_secrets)

                    if getattr(config, "github_repo", None):
                        if not _is_channel_delivered(
                            mf_entry, "github_pr", fp, now_epoch=now_epoch, ttl_seconds=dedup_ttl
                        ):
                            branch_slug = _sanitize_git_slug(Path(manifest_path).stem)
                            branch = f"drift-fix/{branch_slug}-{int(time.time())}"
                            pr_url = _open_github_pr(drift, config, branch)
                            if pr_url:
                                deliveries["github_pr"] = {
                                    "fingerprint": fp,
                                    "delivered_at": time.time(),
                                }
                                _save_watch_state(
                                    state_path, state_doc, extra_secrets=extra_secrets
                                )
                except Exception as exc:
                    error_in_loop = True
                    safe_exc = _scrub_drift_text(exc, extra_secrets=extra_secrets)
                    logger.error("Unexpected error watching %s: %s", manifest_path, safe_exc)
                    state_doc["healthy"] = False
                    state_doc["status"] = "error"
                    state_doc["last_error"] = safe_exc[:500]
                    _save_watch_state(state_path, state_doc, extra_secrets=extra_secrets)

            if not error_in_loop:
                done_iso = _utc_iso_now()
                state_doc["healthy"] = True
                state_doc["status"] = "drift" if drift_detected_in_loop else "clean"
                state_doc["last_success_at"] = done_iso
                state_doc["last_error"] = None
                if not _save_watch_state(state_path, state_doc, extra_secrets=extra_secrets):
                    error_in_loop = True

        if error_in_loop:
            if current_interval != config.poll_interval_seconds:
                current_interval = float(config.poll_interval_seconds)
        elif drift_detected_in_loop:
            if current_interval != config.poll_interval_seconds:
                logger.info(
                    "Drift detected. Resetting polling interval from %.1fs back to base %ds.",
                    current_interval,
                    config.poll_interval_seconds,
                )
                current_interval = float(config.poll_interval_seconds)
        else:
            old_interval = current_interval
            max_interval = min(config.poll_interval_seconds * 10, 3600)
            if current_interval < max_interval:
                current_interval = min(current_interval * 1.5, float(max_interval))
                logger.info(
                    "No drift detected. Backing off polling interval from %.1fs to %.1fs.",
                    old_interval,
                    current_interval,
                )
            else:
                logger.debug(
                    "No drift detected. Polling interval is already at max cap %.1fs.",
                    current_interval,
                )

        if getattr(config, "once", False):
            break

        time.sleep(current_interval)
