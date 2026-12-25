"""``keeper-manifest import``: claim existing live objects for a manifest.

Import records ownership and changes nothing else. Each family keeps ownership
where Keeper allows it: a marker field on records, or a private note in the
signed-in account's vault for objects that have no fields of their own. Families
that need no marker are matched by their Keeper ID, so import only checks them.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable, Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any

import click
import yaml

from keeper_manifest.core import (
    CapabilityError,
    Change,
    ChangeKind,
    OwnershipError,
    compute_diff,
    compute_msp_diff,
    redact,
)
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.errors import CollisionError
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.vault_diff import compute_vault_diff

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


def _vault_changes(bundle: Any) -> list[Change]:
    return list(
        compute_vault_diff(
            bundle.vault, bundle.live, manifest_name=bundle.manifest_name, adopt=True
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
    from keeper_manifest.cli._sharing import sharing_live_rows_by_type
    from keeper_manifest.core.sharing_diff import compute_sharing_diff

    provider, manifest = bundle.provider, bundle.sharing
    # Use the owner name that plan and apply use for this family.
    bundle.manifest_name = getattr(provider, "_manifest_name", None) or "vault-sharing"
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


def import_family(
    ctx: click.Context, manifest_path: Path, *, auto_approve: bool, dry_run: bool
) -> int:
    """Claim live objects for one manifest and return the exit code."""
    runtime = importlib.import_module("keeper_manifest.cli.main")
    bundle = runtime._load_plan_context(ctx, manifest_path)
    attr = next((name for name in _FAMILIES if getattr(bundle, name, None) is not None), None)
    if attr is None:
        return _check_only(ctx, manifest_path, bundle)
    find, write = _FAMILIES[attr]
    try:
        changes = find(bundle)
    except OwnershipError as exc:
        click.echo(f"ownership error: {exc}", err=True)
        return EXIT_CAPABILITY
    except CollisionError as exc:
        click.echo(f"conflict: {redact(str(exc))}", err=True)
        return EXIT_CONFLICT
    except CapabilityError as exc:
        click.echo(f"discovery failed: {redact(str(exc))}", err=True)
        return EXIT_CAPABILITY
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    missing = [c for c in changes if c.kind in (ChangeKind.CREATE, ChangeKind.ADD)]
    plan = build_plan(
        bundle.manifest_name, [c for c in changes if _is_adoption(c)] + conflicts, bundle.order
    )
    click.echo(ctx.obj["renderer"].render_plan(plan))
    if attr == "enterprise":
        for change in plan.updates:
            click.echo(f"adoption: {change.uid_ref or change.title}: {change.reason}")
    if missing:
        names = ", ".join(str(c.title) for c in missing[:5])
        click.echo(f"not found live, so not claimed: {len(missing)} ({names})", err=True)
    if conflicts:
        for change in conflicts:
            click.echo(
                f"conflict: {change.uid_ref or change.title}: {change.reason or 'blocked'}",
                err=True,
            )
        click.echo("nothing was claimed; resolve the conflicts first.", err=True)
        return EXIT_CONFLICT
    if plan.is_clean:
        click.echo("no records to adopt.")
        return EXIT_OK
    if dry_run:
        return EXIT_OK
    if not auto_approve:
        click.confirm("Proceed?", abort=True)
    try:
        outcomes = write(bundle.provider, plan, bundle)
    except CapabilityError as exc:
        click.echo(f"provider error: {redact(str(exc))}", err=True)
        return EXIT_CAPABILITY
    click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
    return EXIT_OK


def _check_only(ctx: click.Context, manifest_path: Path, bundle: Any) -> int:
    """Families without markers: report which rows already match a live object."""
    from keeper_manifest.cli._dispatch import _dispatch_plan_changes

    try:
        changes, _ = _dispatch_plan_changes(ctx, manifest_path, bundle, allow_delete=False)
    except CapabilityError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        return EXIT_CAPABILITY
    matched = [c for c in changes if c.kind in (ChangeKind.UPDATE, ChangeKind.NOOP)]
    missing = [c for c in changes if c.kind in (ChangeKind.CREATE, ChangeKind.ADD)]
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    click.echo(
        f"This family needs no ownership marker. Matched live: {len(matched)}. "
        f"Not found live: {len(missing)}. Conflicts: {len(conflicts)}."
    )
    for change in (*missing, *conflicts):
        click.echo(f"  {change.kind.value}: {change.title} {change.reason or ''}".rstrip())
    click.echo("Use `plan` and `apply` as usual. Nothing was written.")
    return EXIT_CONFLICT if conflicts else EXIT_OK


def _folder_entries(directory: Path) -> Iterable[tuple[Path, str | None]]:
    index = directory / INDEX_NAME
    if index.is_file():
        document = yaml.safe_load(index.read_text(encoding="utf-8")) or {}
        for row in document.get("manifests") or []:
            path = (directory / str(row["file"])).resolve()
            if not path.is_relative_to(directory.resolve()):
                raise click.ClickException(f"{INDEX_NAME} names a file outside the folder")
            yield path, row.get("folder_uid")
        return
    found = []
    for path in sorted((*directory.rglob("*.yaml"), *directory.rglob("*.yml"))):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        family = document.get("schema") if isinstance(document, dict) else None
        if family:
            rank = IMPORT_ORDER.index(family) if family in IMPORT_ORDER else len(IMPORT_ORDER)
            found.append((rank, path))
    for _, path in sorted(found):
        yield path, None


def import_folder(ctx: click.Context, directory: Path, **options: Any) -> int:
    """Import every manifest in a folder. One failure does not stop the others."""
    given = ctx.obj.get("folder_uid")
    results: list[tuple[str, int]] = []
    try:
        for path, folder_uid in _folder_entries(directory):
            name = str(path.relative_to(directory.resolve())) if path.is_absolute() else str(path)
            click.echo(f"\n== {name}")
            ctx.obj["folder_uid"] = folder_uid or given
            # A fresh provider per manifest, so no scope or cache carries over.
            for key in [k for k in ctx.obj if str(k).startswith("_merged_manifest")]:
                ctx.obj.pop(key)
            try:
                code = import_family(ctx, path, **options)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else EXIT_GENERIC
            results.append((name, code))
    finally:
        ctx.obj["folder_uid"] = given
    if not results:
        raise click.ClickException(f"no manifests found in {directory}")
    failed = [(name, code) for name, code in results if code != EXIT_OK]
    click.echo(f"\nimported {len(results) - len(failed)} of {len(results)} manifests")
    for name, code in failed:
        click.echo(f"  needs attention (exit {code}): {name}", err=True)
    return max((code for _, code in failed), default=EXIT_OK)


def run_import(ctx: click.Context, path: Path, *, auto_approve: bool, dry_run: bool) -> None:
    target = import_folder if path.is_dir() else import_family
    sys.exit(target(ctx, path, auto_approve=auto_approve, dry_run=dry_run))
