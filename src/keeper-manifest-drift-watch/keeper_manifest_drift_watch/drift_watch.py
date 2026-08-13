"""
PAM drift remediation daemon - "Dependabot for PAM".

Polls the live Keeper tenant, compares to git-tracked manifests,
detects drift, and opens GitHub PRs with fix proposals.

Private preview - gated behind KEEPER_MANIFEST_PREVIEW=drift-watch.
No PAM vendor has shipped this. Keeper Manifest is first.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

_KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS = 120
_GIT_STEP_TIMEOUT_SECONDS = 60
_GH_PR_TIMEOUT_SECONDS = 60
_MAX_HTTP_RESPONSE_BYTES = 1_048_576


@dataclass
class DriftResult:
    manifest_path: str
    has_drift: bool
    plan_summary: dict = field(default_factory=dict)
    error: str | None = None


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
        **_: object,
    ) -> None:
        if servicenow_basic_credentials is None and servicenow_api_key is not None:
            servicenow_basic_credentials = servicenow_api_key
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

    @property
    def servicenow_api_key(self) -> str | None:
        return self.servicenow_basic_credentials

    @servicenow_api_key.setter
    def servicenow_api_key(self, value: str | None) -> None:
        self.servicenow_basic_credentials = value


def _run_keeper_manifest_plan(manifest_path: str, *, repo_dir: str | None = None) -> DriftResult:
    """Run keeper-manifest plan --json and return structured result."""
    try:
        run_kwargs: dict[str, object] = {
            "capture_output": True,
            "text": True,
            "env": os.environ.copy(),
            "timeout": _KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS,
        }
        if repo_dir:
            run_kwargs["cwd"] = repo_dir
        result = subprocess.run(
            ["keeper-manifest", "plan", manifest_path, "--json"],
            **run_kwargs,
            check=False,
        )
        if result.returncode not in (0, 2):
            return DriftResult(
                manifest_path=manifest_path,
                has_drift=False,
                error=f"keeper-manifest plan failed (exit {result.returncode}): {result.stderr[:200]}",
            )
        data = json.loads(result.stdout)
        summary = data.get("summary", {})
        has_drift = result.returncode == 2  # exit 2 = changes present
        return DriftResult(
            manifest_path=manifest_path,
            has_drift=has_drift,
            plan_summary=summary,
        )
    except subprocess.TimeoutExpired:
        return DriftResult(
            manifest_path=manifest_path,
            has_drift=False,
            error=f"keeper-manifest plan timed out after {_KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS}s",
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return DriftResult(
            manifest_path=manifest_path,
            has_drift=False,
            error=str(exc),
        )


def _format_pr_body(drift: DriftResult) -> str:
    """Format a GitHub PR body for a drift fix proposal."""
    summary = drift.plan_summary
    lines = [
        "## 🔄 Keeper Manifest Drift Detected - Auto-generated Fix Proposal",
        "",
        f"**Manifest:** `{drift.manifest_path}`",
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
        "Merge this PR - the `keeper-manifest-apply-on-merge` workflow will run `keeper-manifest apply --auto-approve`.",
        "",
        "Or locally:",
        "```bash",
        f"keeper-manifest apply {drift.manifest_path} --auto-approve",
        "```",
        "",
        "_Generated by Keeper Manifest drift-watch daemon. Do not modify this PR directly._",
    ]
    return "\n".join(lines)


_ALLOWED_HTTP_SCHEMES: frozenset[str] = frozenset({"https"})


def _require_http_url(url: str, *, label: str) -> str:
    """Reject non-http(s) URLs to prevent file:// / gopher:// SSRF abuse."""
    import urllib.parse as _up

    parsed = _up.urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    allow_http = scheme == "http" and hostname in {"localhost", "127.0.0.1", "::1"}
    if (scheme not in _ALLOWED_HTTP_SCHEMES and not allow_http) or not parsed.netloc:
        raise ValueError(
            f"{label} must be an https:// URL with a host; http:// is only allowed for localhost; got {url!r}"
        )
    return url


def _notify_slack(drift: DriftResult, config: WatchConfig) -> None:
    """Post a drift alert to Slack via incoming webhook."""
    if not config.slack_webhook_url:
        return
    import json as _json
    import urllib.request

    try:
        webhook = _require_http_url(config.slack_webhook_url, label="slack_webhook_url")
    except ValueError as exc:
        logger.warning("Slack notification skipped: %s", exc)
        return
    summary = drift.plan_summary
    text = (
        f":rotating_light: *PAM Drift Detected*\n"
        f"Manifest: `{drift.manifest_path}`\n"
        f"Create: {summary.get('create', 0)} | "
        f"Update: {summary.get('update', 0)} | "
        f"Delete: {summary.get('delete', 0)} | "
        f"Conflict: {summary.get('conflict', 0)}"
    )
    payload: dict[str, str] = {"text": text}
    if config.slack_channel:
        payload["channel"] = config.slack_channel
    try:
        from keeper_manifest.core.url_guard import safe_urlopen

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
        with safe_urlopen(req, timeout=10):
            pass
        logger.info("Slack drift alert sent for %s", drift.manifest_path)
    except Exception as exc:
        logger.warning("Slack notification failed: %s", exc)


def _notify_servicenow(drift: DriftResult, config: WatchConfig) -> str | None:
    """Open a ServiceNow incident for a detected PAM drift."""
    if not config.servicenow_instance or not config.servicenow_basic_credentials:
        return None
    import base64 as _b64
    import json as _json
    import urllib.parse as _up
    import urllib.request

    instance_value = config.servicenow_instance.strip()
    parsed = _up.urlparse(
        instance_value if "://" in instance_value else f"https://{instance_value}"
    )
    if parsed.scheme.lower() not in _ALLOWED_HTTP_SCHEMES or not parsed.netloc:
        logger.warning("ServiceNow notify skipped: invalid servicenow_instance %r", instance_value)
        return None
    instance_host = parsed.netloc
    summary = drift.plan_summary
    description = (
        f"PAM drift detected in manifest: {drift.manifest_path}\n"
        f"Changes: create={summary.get('create', 0)}, "
        f"update={summary.get('update', 0)}, "
        f"delete={summary.get('delete', 0)}, "
        f"conflict={summary.get('conflict', 0)}\n"
        f"Action: Review and apply Keeper Manifest manifest to remediate."
    )
    payload = {
        "short_description": f"PAM drift detected: {drift.manifest_path}",
        "description": description,
        "urgency": "2",
        "impact": "2",
        "category": "Security",
        "subcategory": "Privileged Access",
    }
    safe_table = _up.quote(config.servicenow_table, safe="")
    url = f"https://{instance_host}/api/now/table/{safe_table}"
    # API key as Basic auth header (ServiceNow pattern: user:password)
    auth = _b64.b64encode(config.servicenow_basic_credentials.encode()).decode()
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
        from keeper_manifest.core.url_guard import safe_urlopen

        with safe_urlopen(req, timeout=15) as resp:
            raw = resp.read(_MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_HTTP_RESPONSE_BYTES:
                raise ValueError("ServiceNow response exceeded 1048576 bytes")
            result = _json.loads(raw)
            ticket = result.get("result", {}).get("number", "unknown")
            logger.info(
                "ServiceNow incident %s created for drift in %s",
                ticket,
                drift.manifest_path,
            )
            return ticket
    except Exception as exc:
        logger.warning("ServiceNow notification failed: %s", exc)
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
    manifest_stem = Path(manifest_path).stem
    commit_msg = f"chore(drift-watch): drift detected in {manifest_stem}"
    merged_env = os.environ.copy()
    merged_env.update(env)
    checked_out_branch = False
    git_steps = (
        ["git", "checkout", "-b", branch_name],
        ["git", "commit", "--allow-empty", "-m", commit_msg],
        ["git", "push", "origin", branch_name],
    )
    run_common: dict[str, object] = {
        "capture_output": True,
        "text": True,
        "env": merged_env,
        "timeout": _GIT_STEP_TIMEOUT_SECONDS,
    }
    if repo_dir:
        run_common["cwd"] = repo_dir
    try:
        for argv in git_steps:
            result = subprocess.run(argv, **run_common, check=False)
            if argv[:3] == ["git", "checkout", "-b"] and result.returncode == 0:
                checked_out_branch = True
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "").strip()
                logger.error("git step failed (%s): %s", argv, detail[:500])
                return False
            if argv[:2] == ["git", "push"]:
                restore = subprocess.run(
                    ["git", "checkout", base_branch],
                    **run_common,
                    check=False,
                )
                checked_out_branch = restore.returncode != 0
                if restore.returncode != 0:
                    detail = (restore.stderr or restore.stdout or "").strip()
                    logger.error(
                        "git step failed (%s): %s", ["git", "checkout", base_branch], detail[:500]
                    )
                    return False
        return True
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.error("git step failed: %s", exc)
        return False
    finally:
        if checked_out_branch:
            try:
                restore = subprocess.run(
                    ["git", "checkout", base_branch],
                    **run_common,
                    check=False,
                )
                if restore.returncode != 0:
                    detail = (restore.stderr or restore.stdout or "").strip()
                    logger.error(
                        "git step failed (%s): %s", ["git", "checkout", base_branch], detail[:500]
                    )
            except (OSError, subprocess.TimeoutExpired) as exc:
                logger.error("git checkout restore failed (%s): %s", base_branch, exc)


def _open_github_pr(
    drift: DriftResult,
    config: WatchConfig,
    branch_name: str,
) -> str | None:
    """Open a GitHub PR for a drift fix using GitHub API via gh CLI."""
    if not config.github_repo or not config.github_token:
        logger.warning("GitHub repo/token not configured - skipping PR creation")
        return None

    env = os.environ.copy()
    env["GITHUB_TOKEN"] = config.github_token

    pr_body = _format_pr_body(drift)
    manifest_name = Path(drift.manifest_path).stem

    if not _create_and_push_branch(
        branch_name,
        drift.manifest_path,
        env,
        config.pr_base_branch,
        repo_dir=config.repo_dir,
    ):
        return None

    try:
        gh_kwargs: dict[str, object] = {
            "capture_output": True,
            "text": True,
            "env": env,
            "timeout": _GH_PR_TIMEOUT_SECONDS,
        }
        if config.repo_dir:
            gh_kwargs["cwd"] = config.repo_dir
        result = subprocess.run(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                config.github_repo,
                "--base",
                config.pr_base_branch,
                "--head",
                branch_name,
                "--title",
                f"fix(drift): PAM drift detected in {manifest_name}",
                "--body",
                pr_body,
                "--label",
                "drift-remediation",
            ],
            **gh_kwargs,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.error("Failed to open PR: %s", exc)
        return None
    if result.returncode == 0:
        pr_url = result.stdout.strip()
        logger.info("Opened drift PR: %s", pr_url)
        return pr_url
    logger.error("Failed to open PR: %s", result.stderr[:200])
    return None


def watch_loop(config: WatchConfig) -> None:
    """
    Main drift-watch loop.
    Polls manifests every poll_interval_seconds, opens PRs on drift.
    """
    logger.info(
        "drift-watch starting: %d manifests, interval=%ds",
        len(config.manifest_paths),
        config.poll_interval_seconds,
    )
    current_interval = float(config.poll_interval_seconds)
    while True:
        drift_detected_in_loop = False
        for manifest_path in config.manifest_paths:
            try:
                drift = _run_keeper_manifest_plan(manifest_path, repo_dir=config.repo_dir)
                if drift.error:
                    logger.error("Plan error for %s: %s", manifest_path, drift.error)
                    continue
                if not drift.has_drift:
                    logger.debug("No drift: %s", manifest_path)
                    continue
                drift_detected_in_loop = True
                logger.warning(
                    "DRIFT DETECTED: %s - create=%d update=%d delete=%d",
                    manifest_path,
                    drift.plan_summary.get("create", 0),
                    drift.plan_summary.get("update", 0),
                    drift.plan_summary.get("delete", 0),
                )
                # Notify integrations on drift
                _notify_slack(drift, config)
                _notify_servicenow(drift, config)
                if not config.dry_run and config.github_repo:
                    branch = f"drift-fix/{Path(manifest_path).stem}-{int(time.time())}"
                    _open_github_pr(drift, config, branch)
                else:
                    logger.info("dry_run=True - skipping PR creation")
            except Exception:
                logger.exception("Unexpected error watching %s", manifest_path)

        if drift_detected_in_loop:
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

        time.sleep(current_interval)
