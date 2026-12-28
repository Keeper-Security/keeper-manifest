"""Slack approval gate integration.

Posts approval request to Slack, polls for response, returns True/False.
Uses Slack Web API via the shared IP-pinned ``safe_urlopen`` guard.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from keeper_manifest.core.boundaries.net import safe_urlopen
from keeper_manifest.core.resource_limits import ResourceLimitError, json_loads_limited

log = logging.getLogger(__name__)

# Slack approval checks are operator-facing gates; short HTTP timeouts prevent
# applies from hanging on API stalls, while polling remains intentionally slower.
SLACK_API_TIMEOUT_SECONDS = 10
SLACK_POLL_INTERVAL_SECONDS = 15
DEFAULT_SLACK_TIMEOUT_MINUTES = 30
_MAX_SLACK_RESPONSE_BYTES = 1024 * 1024
_MAX_SLACK_JSON_DEPTH = 32


class SlackGateError(Exception):
    """Raised when Slack gate cannot be completed."""


def _escape_slack_mrkdwn(value: str) -> str:
    from keeper_manifest.core.safe_text import safe_text  # noqa: PLC0415

    return (
        safe_text(value, mode="plain", allow_newlines=False)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "'")
        .replace("·", ".")
    )


def _escape_slack_mrkdwn_note(value: str) -> str:
    """Escape free-form text rendered outside backtick code spans in Slack mrkdwn."""
    return (
        _escape_slack_mrkdwn(value)
        .replace("*", "\u2217")
        .replace("_", "\uff3f")
        .replace("~", "\u223c")
    )


def _slack_json_request(
    req: urllib.request.Request,
    *,
    label: str,
) -> tuple[dict[str, Any], Any]:
    """Execute a Slack Web API request through ``safe_urlopen`` with bounded JSON parsing."""
    try:
        with safe_urlopen(
            req,
            timeout=SLACK_API_TIMEOUT_SECONDS,
            allow_http=False,
            allow_localhost=False,
            allow_private_targets=False,
            max_response_bytes=_MAX_SLACK_RESPONSE_BYTES + 1,
        ) as resp:
            raw = resp.read(_MAX_SLACK_RESPONSE_BYTES + 1)
            headers = getattr(resp, "headers", {})
    except urllib.error.HTTPError as exc:
        raise SlackGateError(f"{label} HTTP {exc.code}") from exc
    except (OSError, ValueError) as exc:
        raise SlackGateError(f"{label} request failed: {type(exc).__name__}") from exc

    try:
        data = json_loads_limited(
            raw,
            max_bytes=_MAX_SLACK_RESPONSE_BYTES,
            max_depth=_MAX_SLACK_JSON_DEPTH,
            label=label,
            byte_limit_name="SLACK_MAX_RESPONSE_BYTES",
            depth_limit_name="SLACK_MAX_JSON_DEPTH",
        )
    except (json.JSONDecodeError, ResourceLimitError) as exc:
        raise SlackGateError(f"{label} returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SlackGateError(f"{label} returned non-object JSON payload")
    return data, headers


def _post_approval_request(
    channel: str,
    manifest_name: str,
    gate_name: str,
    bot_token: str,
    message_template: str | None = None,
) -> str:
    """Post approval request to Slack, return thread timestamp (ts)."""
    endpoint = "https://slack.com/api/chat.postMessage"
    safe_manifest = _escape_slack_mrkdwn(manifest_name)
    safe_gate = _escape_slack_mrkdwn(gate_name)
    if message_template:
        safe_note = _escape_slack_mrkdwn_note(message_template)
        text = (
            f":lock: *Keeper Manifest apply approval needed*\n"
            f"Manifest: `{safe_manifest}` · Gate: `{safe_gate}`\n"
            f"Note: {safe_note}\n"
            f"Reply :white_check_mark: to approve, :x: to reject."
        )
    else:
        text = (
            f":lock: *Keeper Manifest apply approval needed*\n"
            f"Manifest: `{safe_manifest}` · Gate: `{safe_gate}`\n"
            f"Reply :white_check_mark: to approve, :x: to reject."
        )
    req = urllib.request.Request(
        endpoint,
        data=json.dumps({"channel": channel, "text": text, "mrkdwn": True}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {bot_token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    data, _headers = _slack_json_request(req, label="Slack chat.postMessage")
    if not data.get("ok"):
        raise SlackGateError(f"Slack post failed: {data.get('error', 'unknown')}")
    return str(data["ts"])


def _poll_reactions(
    channel: str,
    message_ts: str,
    bot_token: str,
    timeout_minutes: int,
    on_timeout: str,
    approver_ids: set[str] | None = None,
    quorum: int = 1,
) -> bool:
    """Poll Slack message reactions. Returns True=approved, False=rejected."""
    query = urllib.parse.urlencode({"channel": channel, "timestamp": message_ts})
    endpoint = f"https://slack.com/api/reactions.get?{query}"
    deadline = time.time() + timeout_minutes * 60
    while time.time() < deadline:
        req = urllib.request.Request(
            endpoint,
            headers={"Authorization": f"Bearer {bot_token}"},
            method="GET",
        )
        data, headers = _slack_json_request(req, label="Slack reactions.get")
        if data.get("ok"):
            reactions = data.get("message", {}).get("reactions", [])
            approvals = 0
            rejected = False
            for reaction in reactions:
                users = {str(user) for user in reaction.get("users", [])}
                if approver_ids is not None:
                    users &= approver_ids
                if reaction.get("name") == "white_check_mark":
                    approvals += (
                        len(users) if approver_ids is not None else int(reaction.get("count", 0))
                    )
                if reaction.get("name") == "x" and (
                    users or (approver_ids is None and int(reaction.get("count", 0)) > 0)
                ):
                    rejected = True
            if rejected:
                return False
            if approvals >= max(1, quorum):
                return True
        else:
            error = str(data.get("error") or "unknown")
            if error == "ratelimited":
                retry_after_raw = headers.get("Retry-After", SLACK_POLL_INTERVAL_SECONDS)
                try:
                    retry_after = float(retry_after_raw)
                except (TypeError, ValueError):
                    retry_after = float(SLACK_POLL_INTERVAL_SECONDS)
                time.sleep(min(max(1.0, retry_after), 60.0))
                continue
            raise SlackGateError(f"Slack reactions.get failed: {error}")
        time.sleep(SLACK_POLL_INTERVAL_SECONDS)

    # Timeout reached: always fail closed (never auto-approve on timeout).
    if on_timeout == "auto_approve":
        log.warning(
            "Slack gate timed out after %dm - auto_approve is disabled; failing closed",
            timeout_minutes,
        )
        raise SlackGateError(
            f"Slack gate timed out after {timeout_minutes}m - auto-approve disabled, apply blocked"
        )
    if on_timeout == "auto_reject":
        log.warning("Slack gate timeout - auto-rejecting per policy")
        return False
    raise SlackGateError(f"Slack gate timed out after {timeout_minutes}m - apply blocked")


def check_slack_gate(
    gate_name: str,
    manifest_name: str,
    channel: str,
    timeout_minutes: int = DEFAULT_SLACK_TIMEOUT_MINUTES,
    on_timeout: str = "block",
    message_template: str | None = None,
    require_explicit_approval_opt_in: bool = False,
) -> None:
    """Check Slack approval gate. Raises SlackGateError if not approved."""
    if (
        isinstance(timeout_minutes, bool)
        or not isinstance(timeout_minutes, int)
        or timeout_minutes < 1
    ):
        raise SlackGateError("timeout_minutes must be an integer >= 1")
    if on_timeout not in {"block", "auto_approve", "auto_reject"}:
        raise SlackGateError(f"unsupported on_timeout policy: {on_timeout!r}")
    if on_timeout == "auto_approve" and require_explicit_approval_opt_in is not True:
        raise SlackGateError(
            "on_timeout='auto_approve' requires require_explicit_approval_opt_in=True"
        )

    bot_token = os.environ.get("SLACK_BOT_TOKEN", "")
    if not bot_token:
        raise SlackGateError("SLACK_BOT_TOKEN not set - slack gate cannot proceed")

    raw_approvers = os.environ.get("SLACK_APPROVER_IDS", "")
    if not raw_approvers.strip():
        raise SlackGateError("SLACK_APPROVER_IDS not set - refusing unauthorised Slack approval")
    try:
        quorum = max(1, int(os.environ.get("SLACK_APPROVAL_QUORUM", "1")))
    except ValueError as exc:
        raise SlackGateError("SLACK_APPROVAL_QUORUM must be an integer") from exc
    approver_ids = {item.strip() for item in raw_approvers.split(",") if item.strip()}
    if not approver_ids:
        raise SlackGateError("SLACK_APPROVER_IDS contains no valid approver IDs")
    ts = _post_approval_request(channel, manifest_name, gate_name, bot_token, message_template)
    approved = _poll_reactions(
        channel, ts, bot_token, timeout_minutes, on_timeout, approver_ids, quorum
    )
    if not approved:
        raise SlackGateError(f"Slack gate '{gate_name}' rejected - apply blocked")
