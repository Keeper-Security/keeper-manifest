"""Personal-vault to shared-folder promotion candidate analyzer.

Given audit events, vault records, and shared-folder metadata, scores each
personal-vault record by four independent signals:

  Signal 1 (+1.0) — accessed by ≥ 2 distinct users in the lookback window
                     per audit log.
  Signal 2 (+1.0) — title or URL matches shared-asset naming patterns (env-
                     service tokens, "prod"/"team"/"infra" keywords, domain
                     URL titles).
  Signal 3 (+1.0) — record lives in personal vault root (no shared-folder
                     link or the linked UID is not a known shared folder).
  Signal 4 (+1.0) — record type or URL matches rotation-policy.v1 supported
                     targets but has no rotation policy configured.

Scores range from 0.0 to 4.0.  Callers filter by ``min_score`` and receive a
list of :class:`Candidate` objects sorted by descending score then title.

No provider calls are made here — all inputs are plain Python dicts matching
the Commander JSON shapes emitted by ``list-records``, ``shared-folder-list``,
and ``get-audit-report``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

# ---------------------------------------------------------------------------
# Key name aliases (Commander emits both camelCase and snake_case variants)
# ---------------------------------------------------------------------------

_AUDIT_UID_KEYS = ("record_uid", "recordUid", "uid")
_AUDIT_USER_KEYS = (
    "username",
    "userName",
    "user_name",
    "email",
    "accountEmail",
    "account_email",
)
_AUDIT_TS_KEYS = (
    "created",
    "created_time",
    "createdTime",
    "timestamp",
    "time",
    "event_date",
    "eventDate",
)
_AUDIT_TYPE_KEYS = ("audit_event_type", "auditEventType", "event_type", "eventType", "type")

_REC_UID_KEYS = ("record_uid", "recordUid", "uid")
_REC_TITLE_KEYS = ("title", "name")
_REC_TYPE_KEYS = ("type", "record_type", "recordType")
_REC_SF_KEYS = (
    "shared_folder_uid",
    "sharedFolderUid",
    "shared_folderUid",
    "sf_uid",
    "sharedFolder",
)
_REC_URL_KEYS = ("url", "login_url", "loginUrl", "website")
_REC_ROTATION_KEYS = (
    "rotation_policy",
    "rotationPolicy",
    "rotation_settings",
    "rotationSettings",
    "rotation_schedule",
    "rotationSchedule",
    "record_rotation",
    "recordRotation",
    "pam_rotation",
    "pamRotation",
)
_REC_ROTATION_ENABLED_KEYS = ("rotation_enabled", "rotationEnabled")

_SF_UID_KEYS = ("shared_folder_uid", "sharedFolderUid", "uid", "folder_uid", "folderUid")

# ---------------------------------------------------------------------------
# Signal 2 — shared-asset naming patterns
# ---------------------------------------------------------------------------

_SHARED_TITLE_WORDS: frozenset[str] = frozenset(
    {
        "prod",
        "production",
        "shared",
        "share",
        "team",
        "infra",
        "infrastructure",
        "common",
        "global",
        "ops",
        "devops",
        "platform",
        "sre",
        "staging",
        "stage",
        "stg",
        "uat",
        "qa",
        "preprod",
    }
)
# env-service pattern: two hyphen/dash-separated tokens (e.g. "prod-db", "us-east-rds")
_ENV_SERVICE_RE = re.compile(r"^[a-z][a-z0-9]*[-_][a-z][a-z0-9_-]*$", re.IGNORECASE)
_URL_IN_TITLE_RE = re.compile(r"https?://|www\.", re.IGNORECASE)
_DOMAIN_IN_TITLE_RE = re.compile(r"\.[a-z]{2,6}(?:/|$)", re.IGNORECASE)
_SPLITTER_RE = re.compile(r"[\s_\-./]+")

# ---------------------------------------------------------------------------
# Signal 4 — rotation-policy.v1 eligible record types
# ---------------------------------------------------------------------------

_ROTATION_TARGET_TYPES: frozenset[str] = frozenset(
    {
        "login",
        "sshKeys",
        "ssh_keys",
        "serverCredentials",
        "server_credentials",
        "databaseCredentials",
        "database_credentials",
        "pamUser",
        "pam_user",
        "serverPassword",
        "server_password",
        "awsCredentials",
        "aws_credentials",
        "azureCredentials",
        "azure_credentials",
        "gcpCredentials",
        "gcp_credentials",
        "apiCredentials",
        "api_credentials",
    }
)
_ROTATION_TARGET_URL_RE = re.compile(
    r"(ssh://|rdp://|mysql://|postgres(?:ql)?://|oracle://|mssql://|jdbc:|ldap://)",
    re.IGNORECASE,
)

# Audit event types that indicate a user interacted with the record content
_RELEVANT_AUDIT_TYPES: frozenset[str | None] = frozenset(
    {
        "open_record",
        "openRecord",
        "view_record",
        "viewRecord",
        "record_view",
        "recordView",
        "get_record",
        "getRecord",
        "copy_password",
        "copyPassword",
        "fill_record",
        "fillRecord",
        "copy_field",
        "copyField",
        None,
        "",  # unknown type → include conservatively
    }
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


@dataclass
class Candidate:
    """Personal-vault record that exhibits shared-secret behaviour."""

    record_uid: str
    title: str
    record_type: str
    score: float
    signals: list[str]
    distinct_accessor_count: int
    in_personal_root: bool
    has_rotation_signal: bool
    record_url: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "record_uid": self.record_uid,
            "title": self.title,
            "record_type": self.record_type,
            "score": self.score,
            "signals": self.signals,
            "distinct_accessor_count": self.distinct_accessor_count,
            "in_personal_root": self.in_personal_root,
            "has_rotation_signal": self.has_rotation_signal,
            "record_url": self.record_url,
        }


def analyze(
    *,
    audit_events: list[dict[str, Any]],
    records: list[dict[str, Any]],
    shared_folders: list[dict[str, Any]],
    days: int = 30,
    min_score: float = 2.0,
    now: datetime | None = None,
) -> list[Candidate]:
    """Score personal-vault records for shared-secret promotion candidacy.

    Args:
        audit_events: Raw Commander audit-log rows (camelCase or snake_case).
        records: Raw Commander ``list-records`` rows.
        shared_folders: Raw Commander ``shared-folder-list`` rows.
        days: Lookback window (days) for the multi-user-access signal.
        min_score: Include only candidates with ``score >= min_score``.
        now: Override UTC now (useful in tests).

    Returns:
        Candidates sorted by descending score, then alphabetically by title.
    """
    effective_now = _coerce_utc(now) if now is not None else datetime.now(UTC)
    cutoff = effective_now - timedelta(days=days)

    known_sf_uids = _build_sf_uid_set(shared_folders)
    access_map = _build_access_map(audit_events, cutoff=cutoff)

    candidates: list[Candidate] = []
    for record in records:
        uid = _first_str(record, _REC_UID_KEYS)
        if not uid:
            continue

        title = _first_str(record, _REC_TITLE_KEYS)
        rtype = _first_str(record, _REC_TYPE_KEYS)
        url = _first_str(record, _REC_URL_KEYS)

        signals: list[str] = []
        score = 0.0

        # --- Signal 1: accessed by ≥ 2 distinct users in lookback window ----
        distinct_users = access_map.get(uid, frozenset())
        if len(distinct_users) >= 2:
            signals.append("multi_user_access")
            score += 1.0

        # --- Signal 2: title / URL matches shared-asset naming patterns -----
        if _matches_shared_asset(title, url):
            signals.append("shared_asset_name")
            score += 1.0

        # --- Signal 3: in personal vault root (no shared-folder link) -------
        sf_uid = _first_str(record, _REC_SF_KEYS)
        in_personal_root = not sf_uid or sf_uid not in known_sf_uids
        if in_personal_root:
            signals.append("personal_root")
            score += 1.0

        # --- Signal 4: rotation target without rotation policy ---------------
        has_rotation_signal = _is_rotation_target(rtype, url) and not _has_rotation(record)
        if has_rotation_signal:
            signals.append("unprotected_rotation_target")
            score += 1.0

        if score >= min_score:
            candidates.append(
                Candidate(
                    record_uid=uid,
                    title=title,
                    record_type=rtype,
                    score=score,
                    signals=signals,
                    distinct_accessor_count=len(distinct_users),
                    in_personal_root=in_personal_root,
                    has_rotation_signal=has_rotation_signal,
                    record_url=url,
                )
            )

    candidates.sort(key=lambda c: (-c.score, c.title.casefold()))
    return candidates


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _build_sf_uid_set(shared_folders: list[dict[str, Any]]) -> frozenset[str]:
    uids: set[str] = set()
    for sf in shared_folders:
        uid = _first_str(sf, _SF_UID_KEYS)
        if uid:
            uids.add(uid)
    return frozenset(uids)


def _build_access_map(
    audit_events: list[dict[str, Any]],
    *,
    cutoff: datetime,
) -> dict[str, frozenset[str]]:
    """Build uid → frozenset[username] for events after *cutoff*."""
    mutable: dict[str, set[str]] = {}
    for event in audit_events:
        uid = _first_str(event, _AUDIT_UID_KEYS)
        if not uid:
            continue
        ts = _parse_event_ts(event)
        if ts is None or ts < cutoff:
            continue
        etype: str | None = event.get(_AUDIT_TYPE_KEYS[0]) or event.get(_AUDIT_TYPE_KEYS[1])
        # fall back through all type key variants
        for k in _AUDIT_TYPE_KEYS:
            v = event.get(k)
            if v is not None:
                etype = str(v)
                break
        if etype not in _RELEVANT_AUDIT_TYPES:
            continue
        username = _first_str(event, _AUDIT_USER_KEYS)
        if not username:
            continue
        mutable.setdefault(uid, set()).add(username.casefold())
    return {uid: frozenset(users) for uid, users in mutable.items()}


def _matches_shared_asset(title: str, url: str) -> bool:
    """Return True when naming patterns suggest a shared / infrastructure asset."""
    t = title.strip().casefold()
    words = _SPLITTER_RE.split(t)
    if any(w in _SHARED_TITLE_WORDS for w in words if w):
        return True
    # env-service pattern (but not personal-sounding names)
    if _ENV_SERVICE_RE.match(t) and not t.startswith(("my", "personal", "private")):
        return True
    # URL-style title
    if _URL_IN_TITLE_RE.search(title):
        return True
    if _DOMAIN_IN_TITLE_RE.search(title):
        return True
    # URL field hints
    if url:
        ul = url.casefold()
        # Match hostnames like prod.example.com, internal-prod.corp, etc.
        if any(
            tok in ul
            for tok in ("production", "/prod/", ".prod.", "//prod.", "-prod.", "shared", "/team/")
        ):
            return True
    return False


def _is_rotation_target(rtype: str, url: str) -> bool:
    if rtype in _ROTATION_TARGET_TYPES:
        return True
    if url and _ROTATION_TARGET_URL_RE.search(url):
        return True
    return False


def _has_rotation(record: dict[str, Any]) -> bool:
    for key in _REC_ROTATION_ENABLED_KEYS:
        val = record.get(key)
        if val is not None and val not in (False, 0, "false", "0", "no", "off", "", None):
            return True
    for key in _REC_ROTATION_KEYS:
        val = record.get(key)
        if val is not None and val not in (False, 0, "", "false", "none", "null", "no", "off"):
            return True
    return False


def _first_str(obj: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = obj.get(key)
        if val is not None and val != "":
            return str(val).strip()
    return ""


def _parse_event_ts(event: dict[str, Any]) -> datetime | None:
    for key in _AUDIT_TS_KEYS:
        val = event.get(key)
        if val is None:
            continue
        if isinstance(val, (int, float)):
            ts = float(val)
            if ts > 10_000_000_000:
                ts /= 1000
            try:
                return datetime.fromtimestamp(ts, tz=UTC)
            except (OSError, OverflowError, ValueError):
                continue
        if isinstance(val, str):
            s = val.strip()
            if s.isdigit():
                return _parse_event_ts({key: int(s)})
            try:
                return _coerce_utc(datetime.fromisoformat(s.replace("Z", "+00:00")))
            except ValueError:
                continue
    return None


def _coerce_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)
