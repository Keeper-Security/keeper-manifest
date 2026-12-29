"""Private typed models for ``keeper-drive.v1`` manifests."""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from keeper_manifest.core.canonical_ref import canonical_key_leaf, split_known_prefix
from keeper_manifest.core.errors import SchemaError

KEEPER_DRIVE_FAMILY: Literal["keeper-drive.v1"] = "keeper-drive.v1"

UidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
FolderRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-drive:folders:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
FileRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-drive:files:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]


class _KeeperDriveModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)


class KeeperDriveFolder(_KeeperDriveModel):
    """One KeeperDrive folder."""

    uid_ref: UidRef
    name: NonEmptyString
    parent_folder_uid_ref: FolderRef | None = None


class KeeperDriveFile(_KeeperDriveModel):
    """One KeeperDrive file placeholder."""

    uid_ref: UidRef
    name: NonEmptyString
    folder_uid_ref: FolderRef
    source_path: NonEmptyString | None = None
    content_hash: NonEmptyString | None = None


class KeeperDriveShare(_KeeperDriveModel):
    """One KeeperDrive file share."""

    uid_ref: UidRef
    file_uid_ref: FileRef
    grantee: NonEmptyString
    permission: Literal["read", "write", "owner"] = "read"


class KeeperDriveManifestV1(_KeeperDriveModel):
    """Top-level private ``keeper-drive.v1`` manifest."""

    keeper_drive_schema: Literal["keeper-drive.v1"] = Field(
        default=KEEPER_DRIVE_FAMILY,
        alias="schema",
    )
    name: NonEmptyString | None = None
    folders: list[KeeperDriveFolder] = Field(default_factory=lambda: list())
    files: list[KeeperDriveFile] = Field(default_factory=lambda: list())
    shares: list[KeeperDriveShare] = Field(default_factory=lambda: list())

    @model_validator(mode="after")
    def _refs_are_consistent(self) -> KeeperDriveManifestV1:
        seen_raw: set[str] = set()
        seen_canonical: set[tuple[str, str]] = set()
        duplicates: list[str] = []
        for uid_ref, kind in self.iter_uid_refs():
            prefix_kind = (
                "folders"
                if kind == "keeper_drive_folder"
                else "files"
                if kind == "keeper_drive_file"
                else "shares"
            )
            canonical = _canonical_drive_key(uid_ref, prefix_kind)
            if uid_ref in seen_raw or (kind, canonical) in seen_canonical:
                duplicates.append(uid_ref)
            seen_raw.add(uid_ref)
            seen_canonical.add((kind, canonical))
        if duplicates:
            raise ValueError(f"duplicate uid_ref values: {sorted(set(duplicates))}")

        folder_keys = {_canonical_drive_key(folder.uid_ref, "folders") for folder in self.folders}
        file_keys = {_canonical_drive_key(file.uid_ref, "files") for file in self.files}
        folder_leaf_counts: dict[str, int] = {}
        for key in folder_keys:
            leaf = canonical_key_leaf(key)
            folder_leaf_counts[leaf] = folder_leaf_counts.get(leaf, 0) + 1
        file_leaf_counts: dict[str, int] = {}
        for key in file_keys:
            leaf = canonical_key_leaf(key)
            file_leaf_counts[leaf] = file_leaf_counts.get(leaf, 0) + 1

        missing_folders: set[str] = set()
        ambiguous_folders: set[str] = set()
        for ref in [f.parent_folder_uid_ref for f in self.folders] + [
            f.folder_uid_ref for f in self.files
        ]:
            if ref is None:
                continue
            target_key = _canonical_drive_key(ref, "folders")
            if target_key in folder_keys:
                continue
            if ":" not in target_key:
                count = folder_leaf_counts.get(target_key, 0)
                if count == 1:
                    continue
                if count > 1:
                    ambiguous_folders.add(ref)
                    continue
            missing_folders.add(target_key)
        if ambiguous_folders:
            raise ValueError(f"ambiguous KeeperDrive folder refs: {sorted(ambiguous_folders)}")
        if missing_folders:
            raise ValueError(f"unknown KeeperDrive folder refs: {sorted(missing_folders)}")

        missing_files: set[str] = set()
        ambiguous_files: set[str] = set()
        for share in self.shares:
            target_key = _canonical_drive_key(share.file_uid_ref, "files")
            if target_key in file_keys:
                continue
            if ":" not in target_key:
                count = file_leaf_counts.get(target_key, 0)
                if count == 1:
                    continue
                if count > 1:
                    ambiguous_files.add(share.file_uid_ref)
                    continue
            missing_files.add(target_key)
        if ambiguous_files:
            raise ValueError(f"ambiguous KeeperDrive file refs: {sorted(ambiguous_files)}")
        if missing_files:
            raise ValueError(f"unknown KeeperDrive file refs: {sorted(missing_files)}")
        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        refs: list[tuple[str, str]] = []
        refs.extend((folder.uid_ref, "keeper_drive_folder") for folder in self.folders)
        refs.extend((file.uid_ref, "keeper_drive_file") for file in self.files)
        refs.extend((share.uid_ref, "keeper_drive_share") for share in self.shares)
        return refs


def _canonical_drive_key(ref: str, kind: str) -> str:
    prefix, remainder = split_known_prefix(ref, known_prefixes=(f"keeper-drive:{kind}:",))
    return remainder if prefix else ref


def load_keeper_drive_manifest(document: dict[str, Any]) -> KeeperDriveManifestV1:
    """Validate with JSON Schema, then parse as ``KeeperDriveManifestV1``."""
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(document)
    if family != KEEPER_DRIVE_FAMILY:
        raise SchemaError(
            reason=f"expected {KEEPER_DRIVE_FAMILY!r}, got {family!r}",
            next_action="set schema: keeper-drive.v1 on the manifest",
        )
    try:
        return KeeperDriveManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-drive.v1 typed rules",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-drive.v1 typed rules",
        ) from exc


__all__ = [
    "KEEPER_DRIVE_FAMILY",
    "KeeperDriveFile",
    "KeeperDriveFolder",
    "KeeperDriveManifestV1",
    "KeeperDriveShare",
    "load_keeper_drive_manifest",
]
