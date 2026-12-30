"""Standalone CLI entrypoint for ``keeper-manifest-drift-watch``."""

from __future__ import annotations

import argparse
import importlib.metadata
import logging
import os

from keeper_manifest_drift_watch.drift_watch import WatchConfig, watch_loop

_PREVIEW_KEY = "drift-watch"
_PREVIEW_GATE_ERROR = (
    "drift-watch is preview-gated; set KEEPER_MANIFEST_PREVIEW=drift-watch to enable"
)


def _package_version() -> str:
    try:
        return importlib.metadata.version("keeper-manifest-drift-watch")
    except importlib.metadata.PackageNotFoundError:
        return "1.2.0"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keeper-manifest-drift-watch",
        description="Autonomous PAM drift detection daemon for Keeper Manifest.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "manifest_paths",
        nargs="+",
        help="One or more manifest file paths to watch.",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=300,
        help="Poll interval in seconds (>= 10; default: 300).",
    )
    parser.add_argument(
        "--github-repo",
        default=os.environ.get("KEEPER_MANIFEST_GITHUB_REPO") or None,
        help="owner/repo for PR creation.",
    )
    parser.add_argument(
        "--github-token",
        default=os.environ.get("GITHUB_TOKEN") or None,
        help="GitHub token (GITHUB_TOKEN envvar preferred).",
    )
    parser.add_argument(
        "--pr-base",
        default="main",
        help="Base branch for drift PRs (default: main).",
    )
    parser.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Disable all outbound drift actions (Slack, ServiceNow, and PR creation).",
    )
    parser.add_argument(
        "--slack-webhook",
        default=os.environ.get("KEEPER_MANIFEST_SLACK_WEBHOOK") or None,
        help="Slack incoming webhook URL for drift alerts.",
    )
    parser.add_argument(
        "--slack-channel",
        default=None,
        help="Slack channel override (e.g. #pam-alerts).",
    )
    parser.add_argument(
        "--servicenow-instance",
        default=os.environ.get("KEEPER_MANIFEST_SERVICENOW_INSTANCE") or None,
        help="ServiceNow instance (e.g. dev12345.service-now.com).",
    )
    parser.add_argument(
        "--servicenow-api-key",
        default=os.environ.get("KEEPER_MANIFEST_SERVICENOW_API_KEY") or None,
        help="ServiceNow API key (format: user:password).",
    )
    parser.add_argument(
        "--require-clean-git",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require a clean git working tree when --dry-run is not set.",
    )
    parser.add_argument(
        "--state-file",
        default=os.environ.get("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE") or None,
        help="Path to the 0600 JSON health and dedup state file.",
    )
    raw_dedup_ttl = os.environ.get("KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS")
    if raw_dedup_ttl:
        try:
            dedup_ttl_default = int(raw_dedup_ttl)
        except ValueError:
            parser.error(
                f"KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS must be an integer, got {raw_dedup_ttl!r}"
            )
    else:
        dedup_ttl_default = 86400
    parser.add_argument(
        "--dedup-ttl-seconds",
        type=int,
        default=dedup_ttl_default,
        help="Per-destination notification deduplication window in seconds.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        default=False,
        help="Run a single drift evaluation pass and exit cleanly instead of looping.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", default=False)
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_package_version()}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.interval < 10:
        parser.error("--interval must be >= 10 seconds")
    if args.dedup_ttl_seconds < 0:
        parser.error("--dedup-ttl-seconds must be >= 0")
    preview_tokens = {
        t.strip() for t in os.environ.get("KEEPER_MANIFEST_PREVIEW", "").split(",") if t.strip()
    }
    if _PREVIEW_KEY not in preview_tokens:
        parser.error(_PREVIEW_GATE_ERROR)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    cfg = WatchConfig(
        manifest_paths=list(args.manifest_paths),
        poll_interval_seconds=args.interval,
        github_repo=args.github_repo,
        github_token=args.github_token,
        pr_base_branch=args.pr_base,
        dry_run=args.dry_run,
        slack_webhook_url=args.slack_webhook,
        slack_channel=args.slack_channel,
        servicenow_instance=args.servicenow_instance,
        servicenow_api_key=args.servicenow_api_key,
        require_clean_git=args.require_clean_git,
        state_file=args.state_file,
        dedup_ttl_seconds=args.dedup_ttl_seconds,
        once=args.once,
    )
    watch_loop(cfg)
    return 0
