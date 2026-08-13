"""Pure helpers for keeper-vault-sharing diff (extracted for NSF/KC-1361 tests)."""

from __future__ import annotations

from typing import Any

KC1361_OWNER_SHARE_REASON = (
    "cannot grant share to folder/record owner (KC-1361); Commander rejects owner-targeted shares"
)


def normalise_email(value: Any) -> str:
    return str(value).strip().casefold()


def grantee_parts(payload: dict[str, Any]) -> tuple[str | None, str | None]:
    grantee = payload.get("grantee")
    if isinstance(grantee, dict):
        kind = grantee.get("kind")
        if kind == "user" and grantee.get("user_email") is not None:
            return "user", normalise_email(grantee["user_email"])
        if kind == "team" and grantee.get("team_uid_ref") is not None:
            return "team", str(grantee["team_uid_ref"])

    if payload.get("user_email") is not None:
        return "user", normalise_email(payload["user_email"])
    if payload.get("team_uid_ref") is not None:
        return "team", str(payload["team_uid_ref"])
    return None, None


def owner_share_conflict_reason(
    *,
    grantee_kind: str | None,
    grantee_identifier: str | None,
    owner_email: str | None,
) -> str | None:
    if owner_email is None or grantee_kind != "user" or not grantee_identifier:
        return None
    if normalise_email(grantee_identifier) == normalise_email(owner_email):
        return KC1361_OWNER_SHARE_REASON
    return None


def shared_folder_owner_email_map(
    live_shared_folders: list[dict[str, Any]] | None,
) -> dict[str, str]:
    owners: dict[str, str] = {}
    if not live_shared_folders:
        return owners
    for row in live_shared_folders:
        uid_ref = row.get("uid_ref")
        email = row.get("owner_user_email")
        if uid_ref is not None and email is not None:
            owners[str(uid_ref)] = normalise_email(email)
    return owners


def prefer_team_uid_over_title(
    *,
    team_uid: str | None,
    team_name: str | None,
) -> str:
    """Stable team identity for NSF title-fragility (prefer UID when present)."""
    if team_uid and str(team_uid).strip():
        return str(team_uid).strip()
    return str(team_name or "").strip()


__all__ = [
    "KC1361_OWNER_SHARE_REASON",
    "grantee_parts",
    "normalise_email",
    "owner_share_conflict_reason",
    "prefer_team_uid_over_title",
    "shared_folder_owner_email_map",
]
