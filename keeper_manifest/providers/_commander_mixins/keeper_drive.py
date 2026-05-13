"""Mixin — keeper-drive.v1 resource family for CommanderCliProvider.

Wires folder and file (record) creation to the ``keepercommander.keeper_drive``
helpers: ``create_folder_v3`` and ``create_record_v3``.

Scope limitations (documented in capability matrix):
- Only ``keeper_drive_folder`` CREATE is fully implemented.
- ``keeper_drive_file`` (record) CREATE is a best-effort stub: creates a
  generic note record in the target folder; ``source_path`` / ``content_hash``
  are not materialised (no upload path available through Commander API).
- ``keeper_drive_share`` is not yet implemented (requires live file UID lookup
  after creation, plus a separate share call).
- UPDATE and DELETE are not supported (live readback not implemented yet;
  ``compute_keeper_drive_diff`` only emits CREATE rows).

Private implementation module — not a public API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan

if TYPE_CHECKING:
    pass

_KEEPER_DRIVE_FAMILY = "keeper-drive.v1"
_FOLDER_TYPE = "keeper_drive_folder"
_FILE_TYPE = "keeper_drive_file"
_SHARE_TYPE = "keeper_drive_share"


class _KeeperDriveMixin:
    """Method carrier — keeper-drive.v1 resource family."""

    def apply_keeper_drive_m_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply a keeper-drive.v1 plan using Commander ``keeper_drive`` helpers.

        Creates folders in topological order (parents before children) using
        ``create_folder_v3``, then creates file records using
        ``create_record_v3``. Share rows emit a capability warning (not yet
        wired) and are skipped.

        Returns one :class:`ApplyOutcome` per change row.
        """
        try:
            import keepercommander.keeper_drive as _kd  # noqa: PLC0415
        except ImportError as exc:
            raise CapabilityError(
                reason="keeper-drive.v1 apply requires keepercommander.keeper_drive",
                next_action="upgrade keepercommander to a version that provides keeper_drive helpers",
            ) from exc

        params = self._get_keeper_params()  # type: ignore[attr-defined]

        # uid_ref → actual Keeper UID for folders created in this plan run.
        # Used to resolve parent_folder_uid_ref before creating child folders.
        uid_to_keeper_uid: dict[str, str] = {}

        outcomes: list[ApplyOutcome] = []

        for change in plan.ordered():
            rt = change.resource_type
            payload = change.after or {}

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "conflict"},
                    )
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"skipped": change.kind.value},
                    )
                )
                continue

            if rt == _SHARE_TYPE:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="noop",
                        details={
                            "family": _KEEPER_DRIVE_FAMILY,
                            "skipped": "share: not yet wired to Commander share API",
                            "dry_run": dry_run,
                        },
                    )
                )
                continue

            if rt == _FOLDER_TYPE:
                folder_name = str(payload.get("name") or change.uid_ref or "")
                parent_ref = payload.get("parent_folder_uid_ref")
                parent_uid: str | None = None
                if parent_ref:
                    # Resolve using both the full ref and the leaf uid
                    # (manifests may use either "keeper-drive:folders:X" or "X").
                    parent_uid = uid_to_keeper_uid.get(str(parent_ref))
                    if parent_uid is None:
                        leaf = str(parent_ref).rsplit(":", 1)[-1]
                        parent_uid = uid_to_keeper_uid.get(leaf)

                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid="",
                            action="create",
                            details={
                                "family": _KEEPER_DRIVE_FAMILY,
                                "folder_name": folder_name,
                                "parent_uid": parent_uid,
                                "dry_run": True,
                            },
                        )
                    )
                    continue

                try:
                    result = _kd.create_folder_v3(
                        params,
                        folder_name=folder_name,
                        parent_uid=parent_uid,
                    )
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"keeper-drive.v1 folder create failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="verify Commander session has KeeperDrive write access",
                    ) from exc

                # The result object carries the new folder UID.
                new_uid: str = ""
                if result is not None:
                    if isinstance(result, str):
                        new_uid = result
                    elif hasattr(result, "folder_uid"):
                        new_uid = str(result.folder_uid)
                    elif hasattr(result, "uid"):
                        new_uid = str(result.uid)
                    elif isinstance(result, dict):
                        new_uid = str(result.get("folder_uid") or result.get("uid") or "")

                if change.uid_ref and new_uid:
                    uid_to_keeper_uid[change.uid_ref] = new_uid

                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=new_uid,
                        action="create",
                        details={
                            "family": _KEEPER_DRIVE_FAMILY,
                            "folder_name": folder_name,
                            "parent_uid": parent_uid or "",
                        },
                    )
                )
                continue

            if rt == _FILE_TYPE:
                file_name = str(payload.get("name") or change.uid_ref or "")
                folder_ref = payload.get("folder_uid_ref")
                folder_uid: str | None = None
                if folder_ref:
                    folder_uid = uid_to_keeper_uid.get(str(folder_ref))
                    if folder_uid is None:
                        leaf = str(folder_ref).rsplit(":", 1)[-1]
                        folder_uid = uid_to_keeper_uid.get(leaf)

                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid="",
                            action="create",
                            details={
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_name": file_name,
                                "folder_uid": folder_uid,
                                "dry_run": True,
                            },
                        )
                    )
                    continue

                try:
                    result = _kd.create_record_v3(
                        params,
                        title=file_name,
                        record_type="file",
                        folder_uid=folder_uid,
                    )
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"keeper-drive.v1 file record create failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="verify Commander session has KeeperDrive write access",
                    ) from exc

                new_uid = ""
                if result is not None:
                    if isinstance(result, str):
                        new_uid = result
                    elif hasattr(result, "record_uid"):
                        new_uid = str(result.record_uid)
                    elif hasattr(result, "uid"):
                        new_uid = str(result.uid)
                    elif isinstance(result, dict):
                        new_uid = str(result.get("record_uid") or result.get("uid") or "")

                if change.uid_ref and new_uid:
                    uid_to_keeper_uid[change.uid_ref] = new_uid

                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=new_uid,
                        action="create",
                        details={
                            "family": _KEEPER_DRIVE_FAMILY,
                            "file_name": file_name,
                            "folder_uid": folder_uid or "",
                            "note": "file content (source_path) not uploaded; record created as placeholder",
                        },
                    )
                )
                continue

            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid="",
                    action="noop",
                    details={"skipped_resource_type": rt},
                )
            )

        return outcomes
