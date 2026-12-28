"""Desired-vs-live diff for ``keeper-drive.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_key_leaf, split_known_prefix
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault.models_keeper_drive import KeeperDriveManifestV1


def _sort_folders_parent_first(folders: list[Any]) -> list[Any]:
    """Return *folders* ordered topologically so every parent precedes its children."""
    by_exact: dict[str, Any] = {}
    by_leaf: dict[str, Any] = {}
    ambiguous_leaves: set[str] = set()
    for folder in folders:
        raw_ref = str(folder.uid_ref)
        bare = _strip_drive_prefix(raw_ref, "folders")
        by_exact[raw_ref] = folder
        by_exact[bare] = folder
        by_exact[f"keeper-drive:folders:{bare}"] = folder
        leaf = canonical_key_leaf(bare)
        if leaf in ambiguous_leaves:
            continue
        existing = by_leaf.get(leaf)
        if existing is not None and existing is not folder:
            by_leaf.pop(leaf, None)
            ambiguous_leaves.add(leaf)
        else:
            by_leaf[leaf] = folder

    ordered: list[Any] = []
    state: dict[int, int] = {}  # 0=unvisited, 1=visiting, 2=done

    def _visit(folder: Any) -> None:
        fid = id(folder)
        st = state.get(fid, 0)
        if st == 2:
            return
        if st == 1:
            raise ValueError(
                f"cycle detected in keeper-drive folder hierarchy at {folder.uid_ref!r}"
            )
        state[fid] = 1
        parent_ref = getattr(folder, "parent_folder_uid_ref", None)
        if parent_ref:
            parent_str = str(parent_ref)
            bare_parent = _strip_drive_prefix(parent_str, "folders")
            parent = by_exact.get(parent_str) or by_exact.get(bare_parent)
            if parent is None and ":" not in bare_parent:
                if bare_parent in ambiguous_leaves:
                    raise ValueError(f"ambiguous keeper-drive parent_folder_uid_ref {parent_str!r}")
                parent = by_leaf.get(bare_parent)
            if parent is not None:
                _visit(parent)
        state[fid] = 2
        ordered.append(folder)

    for folder in folders:
        _visit(folder)
    return ordered


def compute_keeper_drive_diff(
    manifest: KeeperDriveManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit a manifest-scoped Keeper Drive diff.

    When ``live`` is omitted, every row remains a CREATE because Commander has
    no tenant-wide Keeper Drive listing contract. When a provider supplies a
    manifest-scoped readback, existing folders/files become NOOP rows and share
    permission drift becomes UPDATE.
    """

    name = manifest_name or "keeper-drive"
    live_map = live or {}
    if live and not any(key in live_map for key in ("folders", "files", "shares")):
        raise NotImplementedError(
            "keeper-drive.v1 live readback requires Commander Drive list-folders, "
            "list-files, or share snapshot keys",
        )
    live_folders = _live_rows(live_map, "folders")
    live_files = _live_rows(live_map, "files")
    live_shares = _live_rows(live_map, "shares")
    changes: list[Change] = []

    for folder in _sort_folders_parent_first(list(manifest.folders)):
        payload = folder.model_dump(mode="python", exclude_none=True)
        row = _find_live_drive_row(
            live_folders, uid_ref=folder.uid_ref, name=folder.name, kind="folders"
        )
        before = _folder_before(row, payload) if row is not None else {}
        kind = ChangeKind.CREATE if row is None else _kind_for_static_drive_row(before, payload)
        changes.append(
            Change(
                kind=kind,
                uid_ref=folder.uid_ref,
                resource_type="keeper_drive_folder",
                title=str(folder.name),
                keeper_uid=_keeper_uid(row),
                before=before,
                after=payload,
                manifest_name=name,
                reason=None if kind is not ChangeKind.NOOP else "keeper-drive folder exists",
            ),
        )

    for file in manifest.files:
        payload = file.model_dump(mode="python", exclude_none=True)
        row = _find_live_drive_row(live_files, uid_ref=file.uid_ref, name=file.name, kind="files")
        before = _file_before(row, payload) if row is not None else {}
        kind = (
            ChangeKind.CREATE
            if row is None
            else _kind_for_static_drive_row(before, payload, ignore={"source_path", "content_hash"})
        )
        changes.append(
            Change(
                kind=kind,
                uid_ref=file.uid_ref,
                resource_type="keeper_drive_file",
                title=str(file.name),
                keeper_uid=_keeper_uid(row),
                before=before,
                after=payload,
                manifest_name=name,
                reason=None if kind is not ChangeKind.NOOP else "keeper-drive file record exists",
            ),
        )

    for share in manifest.shares:
        payload = share.model_dump(mode="python", exclude_none=True)
        row = _find_live_share_row(
            live_shares,
            uid_ref=share.uid_ref,
            file_uid_ref=share.file_uid_ref,
            grantee=share.grantee,
        )
        before = _share_before(row, payload) if row is not None else {}
        kind = ChangeKind.CREATE
        reason = None
        if row is not None:
            kind = (
                ChangeKind.NOOP
                if before.get("permission") == payload.get("permission")
                else ChangeKind.UPDATE
            )
            if kind is ChangeKind.NOOP:
                reason = "keeper-drive share permission exists"
        changes.append(
            Change(
                kind=kind,
                uid_ref=share.uid_ref,
                resource_type="keeper_drive_share",
                title=str(share.uid_ref),
                keeper_uid=_keeper_uid(row),
                before=before,
                after=payload,
                manifest_name=name,
                reason=reason,
            ),
        )

    return changes


def _live_rows(live: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    value = live.get(key)
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, Mapping)]


def _find_live_drive_row(
    rows: list[Mapping[str, Any]],
    *,
    uid_ref: str,
    name: str,
    kind: str | None = None,
) -> Mapping[str, Any] | None:
    bare_target = _strip_drive_prefix(uid_ref, kind)
    exact_candidates = {uid_ref, bare_target}
    if kind:
        exact_candidates.add(f"keeper-drive:{kind}:{bare_target}")
    exact_matches = [
        row
        for row in rows
        if (
            str(row.get("uid_ref") or "") in exact_candidates
            or (
                row.get("uid_ref")
                and _strip_drive_prefix(str(row.get("uid_ref") or ""), kind) == bare_target
            )
        )
    ]
    if len(exact_matches) > 1:
        raise ValueError(
            f"ambiguous live Keeper Drive uid_ref {uid_ref!r}: "
            f"found {len(exact_matches)} matching rows"
        )
    if exact_matches:
        return exact_matches[0]
    folded = str(name).casefold()
    all_name_matches = [
        row for row in rows if str(row.get("name") or row.get("title") or "").casefold() == folded
    ]
    if len(all_name_matches) > 1:
        raise ValueError(
            f"ambiguous live Keeper Drive name {name!r}: found {len(all_name_matches)} matching rows"
        )
    unattributed = [row for row in all_name_matches if not str(row.get("uid_ref") or "").strip()]
    return unattributed[0] if unattributed else None


def _find_live_share_row(
    rows: list[Mapping[str, Any]],
    *,
    uid_ref: str,
    file_uid_ref: str,
    grantee: str,
) -> Mapping[str, Any] | None:
    bare_share = _strip_drive_prefix(uid_ref, "shares")
    exact_matches = [
        row
        for row in rows
        if (
            str(row.get("uid_ref") or "") == uid_ref
            or (
                row.get("uid_ref")
                and _strip_drive_prefix(str(row.get("uid_ref") or ""), "shares") == bare_share
            )
        )
    ]
    if len(exact_matches) > 1:
        raise ValueError(
            f"ambiguous live Keeper Drive share uid_ref {uid_ref!r}: "
            f"found {len(exact_matches)} matching rows"
        )
    if exact_matches:
        return exact_matches[0]
    file_key = _strip_drive_prefix(file_uid_ref, "files")
    grantee_key = str(grantee).casefold()
    matches = [
        row
        for row in rows
        if (
            (
                _strip_drive_prefix(str(row.get("file_uid_ref") or ""), "files")
                if row.get("file_uid_ref")
                else ""
            )
            == file_key
            and str(row.get("grantee") or row.get("accessor_name") or "").casefold() == grantee_key
        )
    ]
    if len(matches) > 1:
        raise ValueError(
            f"ambiguous live Keeper Drive share for {file_uid_ref!r} -> {grantee!r}: "
            f"found {len(matches)} matching rows"
        )
    return matches[0] if matches else None


def _folder_before(row: Mapping[str, Any], desired: Mapping[str, Any]) -> dict[str, Any]:
    before = {
        "uid_ref": str(row.get("uid_ref") or desired.get("uid_ref") or ""),
        "name": str(row.get("name") or row.get("title") or desired.get("name") or ""),
    }
    parent = row.get("parent_folder_uid_ref")
    if parent is not None:
        before["parent_folder_uid_ref"] = str(parent)
    return before


def _file_before(row: Mapping[str, Any], desired: Mapping[str, Any]) -> dict[str, Any]:
    before = {
        "uid_ref": str(row.get("uid_ref") or desired.get("uid_ref") or ""),
        "name": str(row.get("name") or row.get("title") or desired.get("name") or ""),
        "folder_uid_ref": str(row.get("folder_uid_ref") or ""),
    }
    return before


def _share_before(row: Mapping[str, Any], desired: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "uid_ref": str(row.get("uid_ref") or desired.get("uid_ref") or ""),
        "file_uid_ref": str(row.get("file_uid_ref") or desired.get("file_uid_ref") or ""),
        "grantee": str(
            row.get("grantee") or row.get("accessor_name") or desired.get("grantee") or ""
        ),
        "permission": str(row.get("permission") or desired.get("permission") or "read"),
    }


def _kind_for_static_drive_row(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    ignore: set[str] | None = None,
) -> ChangeKind:
    ignored = ignore or set()
    comparable_after = {k: v for k, v in after.items() if k not in ignored}
    comparable_before = {k: v for k, v in before.items() if k in comparable_after}
    if comparable_before == comparable_after:
        return ChangeKind.NOOP
    return ChangeKind.CONFLICT


def _keeper_uid(row: Mapping[str, Any] | None) -> str | None:
    if row is None:
        return None
    uid = row.get("keeper_uid") or row.get("folder_uid") or row.get("record_uid") or row.get("uid")
    return str(uid) if uid else None


_DRIVE_REF_PREFIXES = (
    "keeper-drive:folders:",
    "keeper-drive:files:",
    "keeper-drive:shares:",
)


def _strip_drive_prefix(ref: str, kind: str | None = None) -> str:
    raw = str(ref)
    if kind:
        prefix, remainder = split_known_prefix(raw, known_prefixes=(f"keeper-drive:{kind}:",))
        return remainder if prefix else raw
    prefix, remainder = split_known_prefix(raw, known_prefixes=_DRIVE_REF_PREFIXES)
    return remainder if prefix else raw


__all__ = ["compute_keeper_drive_diff"]
