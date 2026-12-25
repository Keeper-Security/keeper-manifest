"""CLI command: keeper-manifest drift-watch - autonomous PAM drift detection daemon.

Preview gate (env contract):
    ``KEEPER_MANIFEST_PREVIEW`` is read as a string; the command runs only when this value
    contains the substring ``drift-watch`` (see ``_PREVIEW_KEY``). Examples that
    **enable**: ``KEEPER_MANIFEST_PREVIEW=drift-watch``, ``KEEPER_MANIFEST_PREVIEW=foo,drift-watch``.
    Values that **do not** enable: unset, ``KEEPER_MANIFEST_PREVIEW=1``, or any string without
    ``drift-watch``. Generic preview flags alone are insufficient.

GitOps auto-apply (``--auto-apply``):
    When drift is detected, automatically run
    ``keeper-manifest apply --provider commander <manifest>`` for each drifted manifest.
    Gated behind ``--require-clean-git``: if the git working tree is dirty the apply
    is refused and an error is raised instead - this prevents half-applied states when
    local edits are in-flight.

    ``--dry-run`` suppresses the auto-apply regardless of ``--auto-apply``.
"""

from __future__ import annotations

import inspect
import logging
import os
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any, TypedDict

import click

_PREVIEW_KEY = "drift-watch"
_PREVIEW_GATE_ERROR = (
    "drift-watch is preview-gated; set KEEPER_MANIFEST_PREVIEW=drift-watch to enable"
)
_DIRTY_TREE_ERROR = (
    "--auto-apply refused: git working tree is dirty. "
    "Commit or stash your changes, or remove --require-clean-git to bypass."
)


class _WatchConfigKwargs(TypedDict):
    manifest_paths: list[str]
    poll_interval_seconds: int
    github_repo: str | None
    github_token: str | None
    pr_base_branch: str
    dry_run: bool
    slack_webhook_url: str | None
    slack_channel: str | None
    servicenow_instance: str | None
    servicenow_api_key: str | None
    git_poll: bool
    auto_apply: bool
    require_clean_git: bool
    state_file: str | None
    dedup_ttl_seconds: int


def _preview_enabled(value: str | None) -> bool:
    return _PREVIEW_KEY in (value or "")


def _logging_level(verbose: bool) -> int:
    return logging.DEBUG if verbose else logging.INFO


_GIT_CREDENTIAL_ENV_VARS: frozenset[str] = frozenset({"GITHUB_TOKEN", "GH_TOKEN"})


def _git_working_tree_is_clean(cwd: str | None = None) -> bool:
    """Return True iff the git working tree has no uncommitted changes.

    Returns False when git status cannot be determined. Auto-apply must never
    proceed on an unverifiable working tree.
    """
    try:
        child_env = {
            k: v for k, v in os.environ.items() if k.upper() not in _GIT_CREDENTIAL_ENV_VARS
        }
        with tempfile.TemporaryDirectory(prefix="km-git-hooks-") as hooks_dir:
            os.chmod(hooks_dir, 0o700)
            result = subprocess.run(
                [
                    "git",
                    "--no-pager",
                    "-c",
                    f"core.hooksPath={hooks_dir}",
                    "-c",
                    "core.fsmonitor=false",
                    "status",
                    "--porcelain",
                ],
                capture_output=True,
                text=True,
                env=child_env,
                timeout=10,
                cwd=cwd,
                check=False,
            )
        if result.returncode != 0:
            return False
        return result.stdout.strip() == ""
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return False


def _watch_config_kwargs(
    *,
    manifest_paths: tuple[str, ...],
    interval: int,
    github_repo: str | None,
    github_token: str | None,
    pr_base: str,
    dry_run: bool,
    slack_webhook: str | None,
    slack_channel: str | None,
    servicenow_instance: str | None,
    servicenow_api_key: str | None,
    git_poll: bool = False,
    auto_apply: bool = False,
    require_clean_git: bool = False,
    state_file: str | None = None,
    dedup_ttl_seconds: int = 86400,
) -> _WatchConfigKwargs:
    return {
        "manifest_paths": list(manifest_paths),
        "poll_interval_seconds": interval,
        "github_repo": github_repo,
        "github_token": github_token,
        "pr_base_branch": pr_base,
        "dry_run": dry_run,
        "slack_webhook_url": slack_webhook,
        "slack_channel": slack_channel,
        "servicenow_instance": servicenow_instance,
        "servicenow_api_key": servicenow_api_key,
        "git_poll": git_poll,
        "auto_apply": auto_apply,
        "require_clean_git": require_clean_git,
        "state_file": state_file,
        "dedup_ttl_seconds": dedup_ttl_seconds,
    }


def _load_drift_watch() -> tuple[type[Any], Callable[[Any], None]]:
    """Load the sibling drift-watch daemon entry points."""
    import sys

    module_name = "keeper_manifest_drift_watch.drift_watch"
    if module_name in sys.modules and sys.modules[module_name] is None:
        raise ImportError(module_name)
    drift_watch_pkg: Any = None
    try:
        import keeper_manifest_drift_watch as _drift_watch_pkg

        drift_watch_pkg = _drift_watch_pkg
    except ImportError:
        drift_watch_pkg = None
    if drift_watch_pkg is not None and module_name not in sys.modules:
        existing = getattr(drift_watch_pkg, "drift_watch", None)
        if existing is not None:
            sys.modules[module_name] = existing
    from keeper_manifest_drift_watch.drift_watch import WatchConfig, watch_loop

    return WatchConfig, watch_loop


@click.command("drift-watch")
@click.argument("manifest_paths", nargs=-1, required=True)
@click.option(
    "--interval",
    default=300,
    show_default=True,
    type=click.IntRange(min=10),
    help="Poll interval in seconds (≥ 10s; lower values would saturate the API)",
)
@click.option(
    "--github-repo",
    default=None,
    envvar="KEEPER_MANIFEST_GITHUB_REPO",
    help="owner/repo for PR creation",
)
@click.option(
    "--github-token", default=None, envvar="GITHUB_TOKEN", help="GitHub token (envvar preferred)"
)
@click.option("--pr-base", default="main", show_default=True, help="Base branch for drift PRs")
@click.option(
    "--dry-run/--no-dry-run", default=False, show_default=True, help="Disable PR creation"
)
@click.option(
    "--slack-webhook",
    default=None,
    envvar="KEEPER_MANIFEST_SLACK_WEBHOOK",
    help="Slack incoming webhook URL for drift alerts",
)
@click.option(
    "--slack-channel",
    default=None,
    help="Slack channel override (e.g. #pam-alerts)",
)
@click.option(
    "--servicenow-instance",
    default=None,
    envvar="KEEPER_MANIFEST_SERVICENOW_INSTANCE",
    help="ServiceNow instance (e.g. dev12345.service-now.com)",
)
@click.option(
    "--servicenow-api-key",
    default=None,
    envvar="KEEPER_MANIFEST_SERVICENOW_API_KEY",
    help="ServiceNow API key (format: user:password)",
)
@click.option(
    "--git-poll/--no-git-poll",
    default=False,
    show_default=True,
    help=(
        "Re-trigger a drift check immediately on manifest file change instead of "
        "waiting for the next --interval tick. Uses filesystem event polling "
        "(watchdog if installed, otherwise stat-based fallback). "
        "Useful for local GitOps loops where manifests are edited frequently."
    ),
)
@click.option(
    "--auto-apply/--no-auto-apply",
    default=False,
    show_default=True,
    help=(
        "GitOps auto-apply: when drift is detected, automatically run "
        "``keeper-manifest apply --provider commander`` for each drifted manifest. "
        "Suppressed when --dry-run is active. "
        "Combine with --require-clean-git to guard against dirty working trees."
    ),
)
@click.option(
    "--require-clean-git/--no-require-clean-git",
    default=False,
    show_default=True,
    help=(
        "Refuse to auto-apply when the git working tree has uncommitted changes. "
        "Has no effect unless --auto-apply is also set."
    ),
)
@click.option(
    "--state-file",
    default=None,
    envvar="KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE",
    help=(
        "Path to the 0600 JSON health and delivery-deduplication state file "
        "(schema keeper-drift-watch-state.v1)."
    ),
)
@click.option(
    "--dedup-ttl-seconds",
    default=86400,
    show_default=True,
    type=click.IntRange(min=0),
    envvar="KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS",
    help="Per-destination notification deduplication window in seconds.",
)
@click.option("--verbose", "-v", is_flag=True, default=False)
def drift_watch_cmd(
    manifest_paths: tuple[str, ...],
    interval: int,
    github_repo: str | None,
    github_token: str | None,
    pr_base: str,
    dry_run: bool,
    slack_webhook: str | None,
    slack_channel: str | None,
    servicenow_instance: str | None,
    servicenow_api_key: str | None,
    git_poll: bool,
    auto_apply: bool,
    require_clean_git: bool,
    state_file: str | None,
    dedup_ttl_seconds: int,
    verbose: bool,
) -> None:
    """
    Autonomous PAM drift detection daemon.

    Polls MANIFEST_PATHS against the live Keeper tenant and opens GitHub PRs
    when drift is detected. Like Dependabot - but for PAM configuration.

    \b
    Preview gate: ``KEEPER_MANIFEST_PREVIEW`` must contain the substring ``drift-watch`` (not
    merely ``KEEPER_MANIFEST_PREVIEW=1``). See module docstring.
    """
    if not _preview_enabled(os.environ.get("KEEPER_MANIFEST_PREVIEW", "")):
        raise click.ClickException(_PREVIEW_GATE_ERROR)

    if auto_apply and require_clean_git and not dry_run:
        if not _git_working_tree_is_clean():
            raise click.ClickException(_DIRTY_TREE_ERROR)

    if auto_apply:
        raise click.ClickException(
            "--auto-apply is not implemented in drift-watch watch_loop yet; refusing to run"
        )
    if git_poll:
        raise click.ClickException(
            "--git-poll is not implemented in drift-watch watch_loop yet; refusing to run"
        )

    logging.basicConfig(
        level=_logging_level(verbose),
        format="%(asctime)s %(levelname)s %(message)s",
    )

    try:
        WatchConfig, watch_loop = _load_drift_watch()
    except ImportError as exc:
        raise click.ClickException(
            f"drift-watch daemon module is not available: {exc}\n"
            "The daemon ships in the sibling distribution. Install it with:\n"
            "    pip install keeper-manifest-drift-watch"
        ) from exc

    config_kwargs = _watch_config_kwargs(
        manifest_paths=manifest_paths,
        interval=interval,
        github_repo=github_repo,
        github_token=github_token,
        pr_base=pr_base,
        dry_run=dry_run,
        slack_webhook=slack_webhook,
        slack_channel=slack_channel,
        servicenow_instance=servicenow_instance,
        servicenow_api_key=servicenow_api_key,
        git_poll=git_poll,
        auto_apply=auto_apply,
        require_clean_git=require_clean_git,
        state_file=state_file,
        dedup_ttl_seconds=dedup_ttl_seconds,
    )
    config_data: dict[str, Any] = dict(config_kwargs)
    # Match WatchConfig's declared signature instead of blindly popping keys on
    # TypeError, so unrelated constructor errors fail loudly and safety flags
    # are never silently dropped.
    _optional_keys = (
        "state_file",
        "dedup_ttl_seconds",
        "auto_apply",
        "require_clean_git",
        "git_poll",
    )
    sig = inspect.signature(WatchConfig)
    accepts_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    if not accepts_var_kw:
        unsupported = [
            key for key in _optional_keys if key in config_data and key not in sig.parameters
        ]
        if "require_clean_git" in unsupported and auto_apply and require_clean_git and not dry_run:
            raise click.ClickException(
                "installed keeper-manifest-drift-watch does not support require_clean_git; "
                "refusing --auto-apply without clean-tree enforcement"
            )
        for key in unsupported:
            config_data.pop(key, None)
    cfg = WatchConfig(**config_data)
    watch_loop(cfg)
