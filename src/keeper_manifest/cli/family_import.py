"""``keeper-manifest import``: claim existing live objects for a manifest.

Import records ownership and changes nothing else. Each family keeps ownership
where Keeper allows it: a marker field on records, or a private note in the
signed-in account's vault for objects that have no fields of their own. Families
that need no marker are matched by their Keeper ID, so import only checks them.
"""

from __future__ import annotations

import copy
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core import (
    CapabilityError,
    Change,
    ChangeKind,
    OwnershipError,
    compute_diff,
    compute_msp_diff,
    redact,
)
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.vault.vault_diff import compute_vault_diff
from keeper_manifest.core.errors import CollisionError
from keeper_manifest.core.manifest_loader import (
    _canonical_document_with_locks,
    read_manifest_document_with_locks_from_root,
    read_raw_manifest_from_root,
)
from keeper_manifest.core.path_guard import is_symlink_or_junction
from keeper_manifest.core.planner import build_plan

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_CONFLICT = 4
EXIT_CAPABILITY = 5

INDEX_NAME = "export-index.yaml"
# Records come first, because shares and KSM bindings refer to them.
IMPORT_ORDER = (
    "keeper-enterprise.v1",
    "msp-environment.v1",
    "keeper-vault.v1",
    "pam-environment.v1",
    "keeper-vault-sharing.v1",
    "keeper-ksm.v1",
)
_ADOPTION = "adoption: write ownership marker"


def _is_adoption(change: Change) -> bool:
    return change.kind is ChangeKind.UPDATE and "adoption" in (change.reason or "")


def _pam_changes(bundle: Any) -> list[Change]:
    return list(
        compute_diff(bundle.pam, bundle.live, manifest_name=bundle.manifest_name, adopt=True)
    )


def _vault_changes(bundle: Any, *, is_mock: bool = False) -> list[Change]:
    from keeper_manifest.cli._dispatch.plan_runner import observe_vault_trash  # noqa: PLC0415

    trash_observation = observe_vault_trash(bundle.provider, is_mock=is_mock)
    return list(
        compute_vault_diff(
            bundle.vault,
            bundle.live,
            manifest_name=bundle.manifest_name,
            adopt=True,
            trash_observation=trash_observation,
        )
    )


def _claimed_elsewhere(bundle: Any, family: str) -> dict[str, str]:
    """Objects whose private ownership note belongs to another manifest."""
    read = getattr(bundle.provider, "claimed_by_other_manifests", None)
    return read(family, bundle.manifest_name) if callable(read) else {}


def _refuse_claimed(changes: list[Change], claimed: dict[str, str]) -> list[Change]:
    return [
        replace(
            change,
            kind=ChangeKind.CONFLICT,
            reason=f"already managed by manifest {claimed[str(change.keeper_uid)]!r}",
        )
        if _is_adoption(change) and str(change.keeper_uid) in claimed
        else change
        for change in changes
    ]


def _msp_changes(bundle: Any) -> list[Change]:
    return list(compute_msp_diff(bundle.msp, bundle.live_msp, adopt=True))


def _enterprise_changes(bundle: Any) -> list[Change]:
    manifest = bundle.enterprise
    changes = compute_enterprise_diff(
        manifest, bundle.live_enterprise, manifest_name=bundle.manifest_name, adopt=True
    )
    # An external row only names an object, so it must never be claimed.
    external = {row.uid_ref for row in (*manifest.nodes, *manifest.roles) if row.external}
    types = getattr(bundle.provider, "adoptable_enterprise_types", None)
    kept = [
        change
        for change in changes
        if not (
            _is_adoption(change)
            and (change.uid_ref in external or (types and change.resource_type not in types))
        )
    ]
    return _refuse_claimed(kept, _claimed_elsewhere(bundle, "enterprise"))


def _sharing_changes(bundle: Any) -> list[Change]:
    from keeper_manifest.cli._sharing import sharing_live_rows_by_type  # noqa: PLC0415
    from keeper_manifest.core.domains.vault.sharing_diff import (
        compute_sharing_diff,  # noqa: PLC0415
    )

    provider, manifest = bundle.provider, bundle.sharing
    # Use the explicit owner name that plan and apply use for this family.
    resolved_name = (
        getattr(provider, "_manifest_name", None)
        or getattr(bundle, "manifest_name", None)
        or getattr(manifest, "name", None)
    )
    if not isinstance(resolved_name, str) or not resolved_name.strip():
        raise ValueError(
            "explicit manifest_name is required for keeper-vault-sharing.v1 import "
            "(unnamed manifests must not share a default owner name)"
        )
    bundle.manifest_name = resolved_name.strip()
    managed = list(provider.discover())
    read = getattr(provider, "discover_unmanaged_sharing", None)
    known = {(row.resource_type, row.keeper_uid) for row in managed}
    found = [
        r
        for r in (read() if callable(read) else [])
        if (r.resource_type, r.keeper_uid) not in known
    ]
    # A share is matched through its folder, and the folder may be new to this manifest.
    folder_refs = {
        row.keeper_uid: str((row.marker or {}).get("uid_ref") or "")
        for row in managed
        if row.resource_type == "sharing_shared_folder"
    }
    by_path = {folder.path: folder.uid_ref for folder in manifest.shared_folders}
    folder_paths = {}
    for row in found:
        if row.resource_type == "sharing_folder":
            folder_paths[row.keeper_uid] = row.payload.get("path")
        elif row.resource_type == "sharing_shared_folder":
            ref = by_path.get(str(row.payload.get("path")))
            if ref:
                folder_refs[row.keeper_uid] = ref
    parents = {folder.path: folder.parent_folder_uid_ref for folder in manifest.folders}
    refs = {folder.path: folder.uid_ref for folder in manifest.folders}
    teams = {
        share.grantee.team_uid_ref
        for share in manifest.share_folders
        if share.kind == "grantee" and share.grantee.kind == "team"
    }
    record_refs = {share.record_uid_ref for share in manifest.share_records}
    ready, follows = [], []
    for row in found:
        payload = dict(row.payload)
        if row.resource_type == "sharing_share_folder":
            ref = folder_refs.get(str(payload.pop("_shared_folder_uid", "")))
            if not ref:
                continue
            payload["shared_folder_uid_ref"] = f"keeper-vault-sharing:shared_folders:{ref}"
            team = payload["grantee"].get("team_uid_ref")
            if team:
                # A manifest may name the team by a handle that ends with its Keeper UID.
                named = next((w for w in teams if w.endswith(team)), team)
                payload["grantee"] = {"kind": "team", "team_uid_ref": named}
            if payload.pop("_follows_folder", False):
                follows.append(replace(row, payload=payload))
                continue
        elif row.resource_type == "sharing_record_share":
            # The record may not be claimed yet, so match a handle that ends with its UID.
            uid = str(row.keeper_uid).partition(":")[0]
            payload["record_uid_ref"] = next(
                (ref for ref in record_refs if ref.endswith(uid)), payload["record_uid_ref"]
            )
        elif row.resource_type == "sharing_folder":
            # Keep a declared parent only when it is the real one.
            parent = refs.get(str(folder_paths.get(payload.pop("_parent_uid", None)) or ""))
            declared = parents.get(str(payload.get("path")))
            if declared and parent and declared == f"keeper-vault-sharing:folders:{parent}":
                payload["parent_folder_uid_ref"] = declared
        ready.append(replace(row, payload=payload))
    unclaimed = {(row.resource_type, row.keeper_uid) for row in ready}
    unclaimed |= {(r.resource_type, r.keeper_uid) for r in managed if not r.marker}
    live = sharing_live_rows_by_type([*managed, *ready, *follows])
    changes = compute_sharing_diff(
        manifest,
        live_folders=live["sharing_folder"],
        live_shared_folders=live["sharing_shared_folder"],
        live_share_records=live["sharing_record_share"],
        live_share_folders=live["sharing_share_folder"],
        manifest_name=bundle.manifest_name,
    )
    desired = {
        row.uid_ref
        for block in ("folders", "shared_folders", "share_records", "share_folders")
        for row in getattr(manifest, block)
    }
    return [
        replace(change, kind=ChangeKind.UPDATE, reason=_ADOPTION)
        if change.kind is ChangeKind.SKIP
        and change.uid_ref in desired
        and (change.resource_type, change.keeper_uid) in unclaimed
        else change
        for change in changes
    ]


def _ksm_changes(bundle: Any) -> list[Change]:
    owned = getattr(bundle.provider, "owned_ksm_apps", None)
    owned_uids = owned() if callable(owned) else None
    live = {str(row.get("uid_ref")): row for row in bundle.live_ksm.get("apps") or []}
    changes = []
    for app in bundle.ksm.apps:
        # Live applications without a marker are matched by their unique name.
        row = live.get(app.uid_ref)
        change = Change(
            kind=ChangeKind.UPDATE,
            uid_ref=app.uid_ref,
            resource_type="ksm_app",
            title=app.name,
            keeper_uid=str(row["keeper_uid"]) if row else None,
            before={"name": row["name"]} if row else {},
            after={"uid_ref": app.uid_ref, "name": app.name},
            reason=_ADOPTION,
            manifest_name=bundle.manifest_name,
        )
        if row is None:
            changes.append(replace(change, kind=ChangeKind.CREATE, reason=None))
        elif row.get("marker"):
            if row["marker"].get("manifest") != bundle.manifest_name:
                reason = f"already managed by manifest {row['marker'].get('manifest')!r}"
                changes.append(replace(change, kind=ChangeKind.CONFLICT, reason=reason))
        elif owned_uids is not None and change.keeper_uid not in owned_uids:
            reason = "this account does not own the application, so it cannot claim it"
            changes.append(replace(change, kind=ChangeKind.CONFLICT, reason=reason))
        else:
            changes.append(change)
    return _refuse_claimed(changes, _claimed_elsewhere(bundle, "ksm"))


def _writer(name: str, fallback: str = "apply_plan") -> Callable[[Any, Any, Any], Any]:
    def write(provider: Any, plan: Any, _bundle: Any) -> Any:
        # The mock provider has no separate notes, so its apply also records ownership.
        method = getattr(provider, name, None) or getattr(provider, fallback)
        return method(plan)

    return write


def _write_enterprise(provider: Any, plan: Any, bundle: Any) -> Any:
    if bundle.enterprise.target_mc is not None and hasattr(provider, "adoptable_enterprise_types"):
        return provider.adopt_enterprise_plan(plan, target_mc=bundle.enterprise.target_mc)
    return provider.adopt_enterprise_plan(plan)


# Bundle attribute -> (how to find rows to claim, how to claim them).
_FAMILIES: dict[str, tuple[Callable[[Any], list[Change]], Callable[[Any, Any, Any], Any]]] = {
    "pam": (_pam_changes, _writer("adopt_record_plan")),
    "vault": (_vault_changes, _writer("adopt_record_plan")),
    "sharing": (_sharing_changes, _writer("adopt_sharing_plan")),
    "ksm": (_ksm_changes, _writer("adopt_ksm_plan", "apply_ksm_plan")),
    "enterprise": (_enterprise_changes, _write_enterprise),
    "msp": (_msp_changes, _writer("adopt_managed_companies")),
}


_MISSING = object()


@dataclass(frozen=True)
class _PinnedManifestEntry:
    """Single-read manifest snapshot captured through a pinned ``WorkspaceRoot``."""

    path: Path
    rel_name: str
    folder_uid: str | None
    document: dict[str, Any]
    lock_intents: dict[str | None, Any]


def import_family(
    ctx: click.Context,
    manifest_path: Path,
    *,
    auto_approve: bool,
    dry_run: bool,
    manifest_document: dict[str, Any] | None = None,
    lock_intents: dict[str | None, Any] | None = None,
    pinned_root: km_fs.WorkspaceRoot | None = None,
    load_plan_context: Callable[[click.Context, Path], Any] | None = None,
    dispatch_plan_changes: Callable[..., Any] | None = None,
) -> int:
    """Claim live objects for one manifest and return the exit code."""
    if load_plan_context is None:
        from keeper_manifest.cli import plan_context as _pc  # noqa: PLC0415

        load_plan_context = _pc._load_plan_context
    del pinned_root  # lifetime held by caller; snapshot already read via its dir_fd
    saved_keys = (
        "_merged_manifest_base_path",
        "_merged_manifest_document",
        "_merged_lock_intents",
    )
    previous = {key: ctx.obj.get(key, _MISSING) for key in saved_keys}
    try:
        if manifest_document is not None:
            ctx.obj["_merged_manifest_base_path"] = manifest_path
            ctx.obj["_merged_manifest_document"] = copy.deepcopy(manifest_document)
            ctx.obj["_merged_lock_intents"] = copy.deepcopy(lock_intents or {})
        bundle = load_plan_context(ctx, manifest_path)
    finally:
        if manifest_document is not None:
            for key, old in previous.items():
                if old is _MISSING:
                    ctx.obj.pop(key, None)
                else:
                    ctx.obj[key] = old
    attr = next((name for name in _FAMILIES if getattr(bundle, name, None) is not None), None)
    if attr is None:
        return _check_only(ctx, manifest_path, bundle, dispatch_plan_changes=dispatch_plan_changes)
    find, write = _FAMILIES[attr]
    try:
        if attr == "vault":
            is_mock = str(ctx.obj.get("provider", "mock")) == "mock"
            changes = _vault_changes(bundle, is_mock=is_mock)
        else:
            changes = find(bundle)
    except OwnershipError as exc:
        km_output.emit_err(f"ownership error: {exc}")
        return EXIT_CAPABILITY
    except CollisionError as exc:
        km_output.emit_err(f"conflict: {redact(str(exc))}")
        return EXIT_CONFLICT
    except CapabilityError as exc:
        km_output.emit_err(f"discovery failed: {redact(str(exc))}")
        return EXIT_CAPABILITY
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    missing = [c for c in changes if c.kind in (ChangeKind.CREATE, ChangeKind.ADD)]
    plan = build_plan(
        bundle.manifest_name, [c for c in changes if _is_adoption(c)] + conflicts, bundle.order
    )
    km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(plan))
    if attr == "enterprise":
        for change in plan.updates:
            km_output.emit_terminal(f"adoption: {change.uid_ref or change.title}: {change.reason}")
    if missing:
        names = ", ".join(str(c.title) for c in missing[:5])
        km_output.emit_err(f"not found live, so not claimed: {len(missing)} ({names})")
    if conflicts:
        for change in conflicts:
            km_output.emit_err(
                f"conflict: {change.uid_ref or change.title}: {change.reason or 'blocked'}"
            )
        km_output.emit_err("nothing was claimed; resolve the conflicts first.")
        return EXIT_CONFLICT
    if plan.is_clean:
        km_output.emit_terminal("no records to adopt.")
        return EXIT_OK
    if dry_run:
        return EXIT_OK
    if not auto_approve:
        click.confirm("Proceed?", abort=True)
    try:
        outcomes = write(bundle.provider, plan, bundle)
    except CapabilityError as exc:
        km_output.emit_err(f"provider error: {redact(str(exc))}")
        return EXIT_CAPABILITY
    km_output.emit_terminal_raw(ctx.obj["renderer"].render_outcomes(outcomes))
    return EXIT_OK


def _check_only(
    ctx: click.Context,
    manifest_path: Path,
    bundle: Any,
    *,
    dispatch_plan_changes: Callable[..., Any] | None = None,
) -> int:
    """Families without markers: report which rows already match a live object."""
    if dispatch_plan_changes is None:
        from keeper_manifest.cli._dispatch import _dispatch_plan_changes  # noqa: PLC0415

        dispatch_plan_changes = _dispatch_plan_changes

    try:
        changes, _ = dispatch_plan_changes(ctx, manifest_path, bundle, allow_delete=False)
    except CapabilityError as exc:
        km_output.emit_err(f"capability error: {redact(str(exc))}")
        return EXIT_CAPABILITY
    matched = [c for c in changes if c.kind in (ChangeKind.UPDATE, ChangeKind.NOOP)]
    missing = [c for c in changes if c.kind in (ChangeKind.CREATE, ChangeKind.ADD)]
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    km_output.emit_terminal(
        f"This family needs no ownership marker. Matched live: {len(matched)}. "
        f"Not found live: {len(missing)}. Conflicts: {len(conflicts)}."
    )
    for change in (*missing, *conflicts):
        km_output.emit_terminal(
            f"  {change.kind.value}: {change.title} {change.reason or ''}".rstrip()
        )
    km_output.emit_terminal("Use `plan` and `apply` as usual. Nothing was written.")
    return EXIT_CONFLICT if conflicts else EXIT_OK


def _validate_confined_file(root: km_fs.WorkspaceRoot, rel_raw: str) -> Path:
    if not rel_raw or "\x00" in rel_raw:
        raise click.ClickException(f"{INDEX_NAME} names an invalid file path")
    candidate = Path(rel_raw)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise click.ClickException(f"{INDEX_NAME} names a file outside the folder")
    try:
        rel = root._validate_rel(candidate, check_repo_policy=False)
        km_fs.assert_regular_or_missing_no_follow(root, rel, label=INDEX_NAME)
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"{INDEX_NAME} names an unsafe file: {exc}") from exc
    return rel


def _iter_manifest_files_no_follow(root: km_fs.WorkspaceRoot) -> list[Path]:
    """Enumerate relative YAML files beneath *root* via pinned ``dir_fd`` without following symlinks."""
    try:
        return km_fs.iter_regular_files_no_follow(
            root,
            suffixes=(".yaml", ".yml"),
            reject_symlink_matching_suffix=True,
        )
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


def _open_import_root(directory: Path) -> km_fs.WorkspaceRoot:
    if is_symlink_or_junction(directory):
        raise click.ClickException(f"refusing to import from symlink folder: {directory}")
    try:
        return km_fs.WorkspaceRoot(directory, label="import folder")
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"cannot open import folder {directory}: {exc}") from exc


def _read_folder_entries_pinned(root: km_fs.WorkspaceRoot) -> list[_PinnedManifestEntry]:
    if km_fs.exists(root, INDEX_NAME):
        try:
            document = km_untrusted.read_yaml_bounded(root, INDEX_NAME, label=INDEX_NAME) or {}
        except (OSError, ValueError) as exc:
            raise click.ClickException(f"cannot read {INDEX_NAME}: {exc}") from exc
        if not isinstance(document, dict):
            raise click.ClickException(f"{INDEX_NAME} must be a YAML mapping")
        entries: list[_PinnedManifestEntry] = []
        for row in document.get("manifests") or []:
            if not isinstance(row, dict) or "file" not in row:
                raise click.ClickException(f"{INDEX_NAME} contains a malformed manifest entry")
            rel = _validate_confined_file(root, str(row["file"]))
            try:
                canonical_doc, lock_intents = read_manifest_document_with_locks_from_root(
                    root, rel, label=rel.as_posix()
                )
            except (OSError, ValueError) as exc:
                raise click.ClickException(f"cannot read manifest {rel.as_posix()}: {exc}") from exc
            folder_uid = row.get("folder_uid")
            entries.append(
                _PinnedManifestEntry(
                    path=root.path / rel,
                    rel_name=rel.as_posix(),
                    folder_uid=str(folder_uid) if folder_uid else None,
                    document=canonical_doc,
                    lock_intents=lock_intents,
                )
            )
        return entries

    found: list[tuple[int, str, _PinnedManifestEntry]] = []
    for rel in _iter_manifest_files_no_follow(root):
        try:
            raw_doc = read_raw_manifest_from_root(root, rel, label=rel.as_posix())
        except (OSError, ValueError) as exc:
            raise click.ClickException(f"cannot read manifest {rel.as_posix()}: {exc}") from exc
        family = raw_doc.get("schema") if isinstance(raw_doc, dict) else None
        if family:
            try:
                canonical_doc, lock_intents = _canonical_document_with_locks(raw_doc)
            except (OSError, ValueError) as exc:
                raise click.ClickException(f"cannot read manifest {rel.as_posix()}: {exc}") from exc
            rank = IMPORT_ORDER.index(family) if family in IMPORT_ORDER else len(IMPORT_ORDER)
            found.append(
                (
                    rank,
                    rel.as_posix(),
                    _PinnedManifestEntry(
                        path=root.path / rel,
                        rel_name=rel.as_posix(),
                        folder_uid=None,
                        document=canonical_doc,
                        lock_intents=lock_intents,
                    ),
                )
            )
    return [entry for _, _name, entry in sorted(found, key=lambda item: (item[0], item[1]))]


def _folder_entries(directory: Path) -> Iterable[tuple[Path, str, str | None]]:
    with _open_import_root(directory) as root:
        return [(e.path, e.rel_name, e.folder_uid) for e in _read_folder_entries_pinned(root)]


def import_folder(
    ctx: click.Context,
    directory: Path,
    *,
    auto_approve: bool,
    dry_run: bool,
    load_plan_context: Callable[[click.Context, Path], Any] | None = None,
    dispatch_plan_changes: Callable[..., Any] | None = None,
) -> int:
    """Import every manifest in a folder. One failure does not stop the others."""
    given = ctx.obj.get("folder_uid")
    results: list[tuple[str, int]] = []
    try:
        with _open_import_root(directory) as root:
            entries = _read_folder_entries_pinned(root)
            for entry in entries:
                km_output.emit_terminal(f"\n== {entry.rel_name}")
                ctx.obj["folder_uid"] = entry.folder_uid or given
                # A fresh provider per manifest, so no scope or cache carries over.
                for key in [
                    k
                    for k in ctx.obj
                    if str(k).startswith("_merged_manifest") or str(k) == "_merged_lock_intents"
                ]:
                    ctx.obj.pop(key)
                try:
                    code = import_family(
                        ctx,
                        entry.path,
                        auto_approve=auto_approve,
                        dry_run=dry_run,
                        manifest_document=entry.document,
                        lock_intents=entry.lock_intents,
                        pinned_root=root,
                        load_plan_context=load_plan_context,
                        dispatch_plan_changes=dispatch_plan_changes,
                    )
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else EXIT_GENERIC
                results.append((entry.rel_name, code))
    finally:
        ctx.obj["folder_uid"] = given
    if not results:
        raise click.ClickException(f"no manifests found in {directory}")
    failed = [(name, code) for name, code in results if code != EXIT_OK]
    km_output.emit_terminal(f"\nimported {len(results) - len(failed)} of {len(results)} manifests")
    for name, code in failed:
        km_output.emit_err(f"  needs attention (exit {code}): {name}")
    return max((code for _, code in failed), default=EXIT_OK)


def run_import(
    ctx: click.Context,
    path: Path,
    *,
    auto_approve: bool,
    dry_run: bool,
    load_plan_context: Callable[[click.Context, Path], Any] | None = None,
    dispatch_plan_changes: Callable[..., Any] | None = None,
) -> None:
    target = import_folder if path.is_dir() else import_family
    sys.exit(
        target(
            ctx,
            path,
            auto_approve=auto_approve,
            dry_run=dry_run,
            load_plan_context=load_plan_context,
            dispatch_plan_changes=dispatch_plan_changes,
        )
    )
