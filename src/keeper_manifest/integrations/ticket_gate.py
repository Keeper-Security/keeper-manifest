"""Ticket gate - verifies a change ticket is approved before keeper-manifest apply.

Supported systems:
  - Jira: checks issue status via REST API
  - ServiceNow: checks change_request state via REST API

Environment variables:
  JIRA_BASE_URL, JIRA_TOKEN - Jira Cloud token (email:api_token base64 or Bearer)
  SNOW_INSTANCE, SNOW_TOKEN - ServiceNow instance + Bearer token
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol

from keeper_manifest.core.boundaries.net import _is_localhost, safe_urlopen
from keeper_manifest.core.boundaries.net import require_safe_url as _require_safe_url

# Hardening: prevent SSRF / scheme-abuse via JIRA_BASE_URL / SNOW_INSTANCE,
# AND block cloud IMDS endpoints (169.254.169.254 etc.).
_MAX_TICKET_RESPONSE_BYTES = 1_048_576
# Human approval systems should fail fast enough to avoid blocking apply
# workflows indefinitely, while still allowing normal SaaS latency.
TICKET_GATE_REQUEST_TIMEOUT_SECONDS = 10
_JIRA_TICKET_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[0-9]+$")


def _require_http_url(url: str, *, env_var: str) -> str:
    parsed_ticket = urllib.parse.urlparse(url)
    is_loopback_ticket = _is_localhost(parsed_ticket.hostname or "")
    try:
        _require_safe_url(
            url,
            context=env_var,
            allow_http=is_loopback_ticket,
            allow_localhost=True,
            allow_private_targets=True,
        )
    except ValueError as exc:
        raise TicketGateError(str(exc)) from exc
    return url


class TicketGateError(Exception):
    """Raised when ticket gate check fails or ticket is not approved."""


class _ReadableResponse(Protocol):
    def read(self, size: int = -1) -> bytes: ...


def _read_json_response(resp: _ReadableResponse, *, label: str) -> dict:
    raw = resp.read(_MAX_TICKET_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_TICKET_RESPONSE_BYTES:
        raise TicketGateError(f"{label} response exceeded {_MAX_TICKET_RESPONSE_BYTES} bytes")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise TicketGateError(f"{label} response must be a JSON object")
    return data


def _jira_check(ticket_id: str, required_status: str = "Approved") -> bool:
    """Return True if Jira issue is in required_status."""
    if not isinstance(ticket_id, str) or not _JIRA_TICKET_ID_RE.fullmatch(ticket_id):
        raise TicketGateError(f"Jira: invalid ticket_id {ticket_id!r}")
    base_url = os.environ.get("JIRA_BASE_URL", "").rstrip("/")
    token = os.environ.get("JIRA_TOKEN", "")
    if not base_url or not token:
        raise TicketGateError("JIRA_BASE_URL and JIRA_TOKEN required for Jira ticket gate")
    base_url = _require_http_url(base_url, env_var="JIRA_BASE_URL")
    url = f"{base_url}/rest/api/3/issue/{urllib.parse.quote(ticket_id, safe='')}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    req = urllib.request.Request(url, headers=headers)
    try:
        with safe_urlopen(
            req,
            timeout=TICKET_GATE_REQUEST_TIMEOUT_SECONDS,
            allow_http=True,
            allow_localhost=True,
            allow_private_targets=True,
            max_response_bytes=_MAX_TICKET_RESPONSE_BYTES + 1,
        ) as resp:
            data = _read_json_response(resp, label="Jira")
        status = str(data.get("fields", {}).get("status", {}).get("name", ""))
        return status.lower() == required_status.lower()
    except urllib.error.HTTPError as exc:
        raise TicketGateError(f"Jira API error for {ticket_id}: {exc.code}") from exc
    except (urllib.error.URLError, ValueError) as exc:
        raise TicketGateError(f"Jira API error for {ticket_id}: {exc}") from exc


def _servicenow_check(ticket_id: str, required_state: str = "approved") -> bool:
    """Return True if ServiceNow change_request is in required_state."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ticket_id):
        raise TicketGateError(f"ServiceNow: invalid ticket_id {ticket_id!r}")
    instance = os.environ.get("SNOW_INSTANCE", "").rstrip("/")
    token = os.environ.get("SNOW_TOKEN", "")
    if not instance or not token:
        raise TicketGateError("SNOW_INSTANCE and SNOW_TOKEN required for ServiceNow ticket gate")
    instance = _require_http_url(instance, env_var="SNOW_INSTANCE")
    safe_ticket = urllib.parse.quote(ticket_id, safe="")
    url = (
        f"{instance}/api/now/table/change_request"
        f"?sysparm_query=number={safe_ticket}&sysparm_fields=number,state,approval"
    )
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    req = urllib.request.Request(url, headers=headers)
    try:
        with safe_urlopen(
            req,
            timeout=TICKET_GATE_REQUEST_TIMEOUT_SECONDS,
            allow_http=True,
            allow_localhost=True,
            allow_private_targets=True,
            max_response_bytes=_MAX_TICKET_RESPONSE_BYTES + 1,
        ) as resp:
            data = _read_json_response(resp, label="ServiceNow")
        records = data.get("result", [])
        if not records:
            raise TicketGateError(f"ServiceNow: ticket {ticket_id} not found")
        if len(records) != 1 or str(records[0].get("number", "")) != ticket_id:
            raise TicketGateError(f"ServiceNow: expected single exact match for ticket {ticket_id}")
        approval = str(records[0].get("approval", ""))
        return approval.lower() == required_state.lower()
    except urllib.error.HTTPError as exc:
        raise TicketGateError(f"ServiceNow API error for {ticket_id}: {exc.code}") from exc
    except (urllib.error.URLError, ValueError) as exc:
        raise TicketGateError(f"ServiceNow API error for {ticket_id}: {exc}") from exc


def check_ticket(ticket_id: str, system: str = "jira", required_status: str = "Approved") -> None:
    """Verify ticket is approved. Raises TicketGateError if not.

    Args:
        ticket_id: e.g. "CHG0012345" or "INFRA-789"
        system: "jira" or "servicenow"
        required_status: status/approval string to match (case-insensitive)
    """
    if system == "jira":
        ok = _jira_check(ticket_id, required_status)
    elif system == "servicenow":
        ok = _servicenow_check(ticket_id, required_status)
    else:
        raise TicketGateError(f"Unknown ticket system: {system!r} (use 'jira' or 'servicenow')")

    if not ok:
        raise TicketGateError(
            f"Ticket {ticket_id} ({system}) is not in '{required_status}' state - "
            "apply blocked by ticket gate."
        )
