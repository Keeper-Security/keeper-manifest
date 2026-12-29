"""Preview-gated drift-watch shim API."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click

from keeper_manifest.shim._runtime import _as_path, _capture_direct, _validate_shim_arg
from keeper_manifest.shim._types import ShimCommandResult

DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS = 300
_DRIFT_WATCH_PREVIEW_KEY = "drift-watch"
_DRIFT_WATCH_PREVIEW_ERROR = (
    "drift-watch is preview-gated; set KEEPER_MANIFEST_PREVIEW=drift-watch to enable"
)


@dataclass(frozen=True)
class _DriftWatchOptions:
    manifest_paths: tuple[str, ...]
    interval: int
    github_repo: str | None
    github_token: str | None
    pr_base: str
    dry_run: bool
    slack_webhook: str | None
    slack_channel: str | None
    servicenow_instance: str | None
    servicenow_api_key: str | None
    verbose: bool


@dataclass
class WatchConfig:
    manifest_paths: list[str]
    poll_interval_seconds: int = DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS
    github_repo: str | None = None
    github_token: str | None = None
    pr_base_branch: str = "main"
    dry_run: bool = False
    slack_webhook_url: str | None = None
    slack_channel: str | None = None
    servicenow_instance: str | None = None
    servicenow_api_key: str | None = None
    on_drift: Callable[[WatchConfig], None] | None = None


def _build_watch_config(options: _DriftWatchOptions) -> WatchConfig:
    return WatchConfig(
        manifest_paths=list(options.manifest_paths),
        poll_interval_seconds=options.interval,
        github_repo=options.github_repo,
        github_token=options.github_token,
        pr_base_branch=options.pr_base,
        dry_run=options.dry_run,
        slack_webhook_url=options.slack_webhook,
        slack_channel=options.slack_channel,
        servicenow_instance=options.servicenow_instance,
        servicenow_api_key=options.servicenow_api_key,
    )


def _install_watch_callback(
    config: WatchConfig,
    on_drift: Callable[[WatchConfig], None] | None,
) -> None:
    if on_drift is not None:
        config.on_drift = on_drift


def _build_watch_argv(options: _DriftWatchOptions) -> list[str]:
    safe_manifests = [
        _validate_shim_arg(path, label="drift-watch manifest_path")
        for path in options.manifest_paths
    ]
    safe_pr_base = _validate_shim_arg(options.pr_base, label="drift-watch pr_base")
    args = [
        "drift-watch",
        *safe_manifests,
        "--interval",
        str(options.interval),
        "--pr-base",
        safe_pr_base,
        "--dry-run" if options.dry_run else "--no-dry-run",
    ]
    for flag, value in _watch_option_pairs(options):
        if value is not None:
            args.extend([flag, _validate_shim_arg(value, label=f"drift-watch {flag}")])
    if options.verbose:
        args.append("--verbose")
    return args


def _watch_option_pairs(options: _DriftWatchOptions) -> tuple[tuple[str, str | None], ...]:
    return (
        ("--github-repo", options.github_repo),
        ("--github-token", options.github_token),
        ("--slack-webhook", options.slack_webhook),
        ("--slack-channel", options.slack_channel),
        ("--servicenow-instance", options.servicenow_instance),
        ("--servicenow-api-key", options.servicenow_api_key),
    )


def _build_drift_options(
    manifest_paths: Sequence[str | Path],
    *,
    interval: int,
    github_repo: str | None,
    github_token: str | None,
    pr_base: str,
    dry_run: bool,
    slack_webhook: str | None,
    slack_channel: str | None,
    servicenow_instance: str | None,
    servicenow_api_key: str | None,
    verbose: bool,
) -> _DriftWatchOptions:
    manifest_arg = tuple(str(_as_path(path)) for path in manifest_paths)
    return _DriftWatchOptions(
        manifest_arg,
        interval,
        github_repo,
        github_token,
        pr_base,
        dry_run,
        slack_webhook,
        slack_channel,
        servicenow_instance,
        servicenow_api_key,
        verbose,
    )


def _build_drift_options_from_params(params: dict[str, Any]) -> _DriftWatchOptions:
    return _build_drift_options(
        params["manifest_paths"],
        interval=params["interval"],
        github_repo=params["github_repo"],
        github_token=params["github_token"],
        pr_base=params["pr_base"],
        dry_run=params["dry_run"],
        slack_webhook=params["slack_webhook"],
        slack_channel=params["slack_channel"],
        servicenow_instance=params["servicenow_instance"],
        servicenow_api_key=params["servicenow_api_key"],
        verbose=params["verbose"],
    )


def _run_drift_watch(config: WatchConfig, *, verbose: bool) -> None:
    if _DRIFT_WATCH_PREVIEW_KEY not in os.environ.get("KEEPER_MANIFEST_PREVIEW", ""):
        raise click.ClickException(_DRIFT_WATCH_PREVIEW_ERROR)
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        from keeper_manifest_drift_watch.drift_watch import watch_loop
    except ImportError as exc:
        raise click.ClickException(
            f"drift-watch daemon unavailable: {exc}\n"
            "Install the sibling distribution: pip install keeper-manifest-drift-watch"
        ) from exc
    watch_loop(config)  # type: ignore[arg-type]


def _stream_drift_events(options: _DriftWatchOptions) -> ShimCommandResult:
    config = _build_watch_config(options)
    _install_watch_callback(config, None)
    return _capture_direct(
        _build_watch_argv(options),
        lambda: _run_drift_watch(config, verbose=options.verbose),
    )


def drift_watch(
    manifest_paths: Sequence[str | Path],
    *,
    interval: int = DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS,
    github_repo: str | None = None,
    github_token: str | None = None,
    pr_base: str = "main",
    dry_run: bool = False,
    slack_webhook: str | None = None,
    slack_channel: str | None = None,
    servicenow_instance: str | None = None,
    servicenow_api_key: str | None = None,
    verbose: bool = False,
) -> ShimCommandResult:
    return _stream_drift_events(_build_drift_options_from_params(locals()))
