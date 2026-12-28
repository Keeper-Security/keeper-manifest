"""Sealed, intent-only gateway operation registry and compatibility facade.

Domain contracts live in sibling modules (``_contract_base``, ``_contracts_vault``,
``_contracts_pam``, ``_contracts_sharing``, ``_contracts_ksm``, ``_contracts_drive``,
``_transport``). This module assembles
the single closed :data:`SEALED_OPERATION_CONTRACTS` registry and preserves the
public ``__all__`` surface for existing callers and tests.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from keeper_manifest.providers._gateway._contract_base import (
    EffectFieldProjection,
    FolderScopeMode,
    NotFoundReadbackSentinel,
    ResultContract,
    SealedIntent,
    SealedOperationContract,
    UncertainWriteEffectError,
    assert_effect_projections_satisfiable,
    verify_contract_folder_scope,
)
from keeper_manifest.providers._gateway._contract_base import (
    _entry_digest as _entry_digest,
)
from keeper_manifest.providers._gateway._contract_base import (
    _entry_name as _entry_name,
)
from keeper_manifest.providers._gateway._contract_base import (
    _entry_size as _entry_size,
)
from keeper_manifest.providers._gateway._contract_base import (
    _parse_data_unencrypted as _parse_data_unencrypted,
)
from keeper_manifest.providers._gateway._contracts_drive import (
    DRIVE_CONTRACTS,
    DriveObjectMutateIntent,
    DriveObjectReadbackSnapshot,
    DriveShareMutateIntent,
    DriveShareReadbackSnapshot,
)
from keeper_manifest.providers._gateway._contracts_ksm import (
    KSM_CONTRACTS,
    KsmAppCreateIntent,
    KsmAppDeleteIntent,
    KsmAppDeleteReadbackSnapshot,
    KsmAppReadbackSnapshot,
    KsmClientMutateIntent,
    KsmClientReadbackSnapshot,
    KsmShareMutateIntent,
    KsmShareReadbackSnapshot,
)
from keeper_manifest.providers._gateway._contracts_pam import (
    PAM_CONTRACTS,
    ArchiveLinkReadbackSnapshot,
    PamRotationEditIntent,
    PamRotationScriptAddIntent,
    PamRotationScriptArchiveLinkIntent,
    PamRotationScriptDeleteIntent,
    PamRotationScriptUploadIntent,
    RotationReadbackSnapshot,
    ScriptUploadReadbackSnapshot,
    extract_script_entries,
    extract_script_file_refs,
    parse_script_file_metadata,
    require_owned_script_link,
    require_private_unshared_archive_record,
    snapshot_archive_record_state,
)
from keeper_manifest.providers._gateway._contracts_pam import (
    _precondition_pam_rotation_script_delete as _precondition_pam_rotation_script_delete,
)
from keeper_manifest.providers._gateway._contracts_sharing import (
    SHARING_CONTRACTS,
    SharingAclMutateIntent,
    SharingAclReadbackSnapshot,
    SharingSidecarDeleteIntent,
)
from keeper_manifest.providers._gateway._contracts_vault import (
    VAULT_CONTRACTS,
    AttachmentReadbackSnapshot,
    AttachmentUploadIntent,
    VaultFolderCreateIntent,
    VaultFolderCreateReadbackSnapshot,
    VaultFolderDeleteIntent,
    VaultRecordBatchMutateIntent,
    VaultRecordCreateIntent,
    VaultRecordDeleteIntent,
    VaultRecordUpdateIntent,
    VaultRecordUpdateReadbackSnapshot,
    require_owned_folder,
    require_owned_record,
)
from keeper_manifest.providers._gateway._deferred_routes import DEFERRED_LEGACY_WRITE_ROUTES
from keeper_manifest.providers._gateway._transport import (
    TRANSPORT_DISPATCHERS,
    dispatch_sealed_transport,
)
from keeper_manifest.providers._gateway._transport import (
    _build_vault_create_execute_kwargs as _build_vault_create_execute_kwargs,
)

SEALED_OPERATION_CONTRACTS: Mapping[type[SealedIntent], SealedOperationContract] = MappingProxyType(
    {
        **VAULT_CONTRACTS,
        **PAM_CONTRACTS,
        **SHARING_CONTRACTS,
        **KSM_CONTRACTS,
        **DRIVE_CONTRACTS,
    }
)


def lookup_sealed_contract(intent: Any) -> SealedOperationContract:
    """Return the exact contract for ``type(intent)``, rejecting subclasses and verb strings."""
    if isinstance(intent, str):
        raise TypeError("sealed gateway rejects proof_verb strings; pass a registered SealedIntent")
    intent_cls = type(intent)
    contract = SEALED_OPERATION_CONTRACTS.get(intent_cls)
    if contract is None:
        raise TypeError(
            f"intent type {intent_cls.__qualname__!r} is not in closed SEALED_OPERATION_CONTRACTS"
        )
    return contract


__all__ = [
    "DEFERRED_LEGACY_WRITE_ROUTES",
    "SEALED_OPERATION_CONTRACTS",
    "TRANSPORT_DISPATCHERS",
    "ArchiveLinkReadbackSnapshot",
    "AttachmentReadbackSnapshot",
    "AttachmentUploadIntent",
    "DriveObjectMutateIntent",
    "DriveObjectReadbackSnapshot",
    "DriveShareMutateIntent",
    "DriveShareReadbackSnapshot",
    "EffectFieldProjection",
    "FolderScopeMode",
    "KsmAppCreateIntent",
    "KsmAppDeleteIntent",
    "KsmAppDeleteReadbackSnapshot",
    "KsmAppReadbackSnapshot",
    "KsmClientMutateIntent",
    "KsmClientReadbackSnapshot",
    "KsmShareMutateIntent",
    "KsmShareReadbackSnapshot",
    "NotFoundReadbackSentinel",
    "PamRotationEditIntent",
    "PamRotationScriptAddIntent",
    "PamRotationScriptArchiveLinkIntent",
    "PamRotationScriptDeleteIntent",
    "PamRotationScriptUploadIntent",
    "ResultContract",
    "RotationReadbackSnapshot",
    "ScriptUploadReadbackSnapshot",
    "SealedIntent",
    "SealedOperationContract",
    "SharingAclMutateIntent",
    "SharingAclReadbackSnapshot",
    "SharingSidecarDeleteIntent",
    "UncertainWriteEffectError",
    "VaultFolderCreateIntent",
    "VaultFolderCreateReadbackSnapshot",
    "VaultFolderDeleteIntent",
    "VaultRecordBatchMutateIntent",
    "VaultRecordCreateIntent",
    "VaultRecordDeleteIntent",
    "VaultRecordUpdateIntent",
    "VaultRecordUpdateReadbackSnapshot",
    "assert_effect_projections_satisfiable",
    "dispatch_sealed_transport",
    "extract_script_entries",
    "extract_script_file_refs",
    "lookup_sealed_contract",
    "parse_script_file_metadata",
    "require_owned_folder",
    "require_owned_record",
    "require_owned_script_link",
    "require_private_unshared_archive_record",
    "snapshot_archive_record_state",
    "verify_contract_folder_scope",
]
