"""Import shim - moved to keeper_manifest.core.domains.vault.sharing_diff (P2 #16)."""

from keeper_manifest.core.domains.vault.sharing_diff import *  # noqa: F401,F403
from keeper_manifest.core.domains.vault.sharing_diff import (  # noqa: F401
    _RECORD_SHARE_RESOURCE,
    _SHARE_FOLDER_RESOURCE,
    _SHARED_FOLDER_RESOURCE,
    _SHARING_FOLDER_RESOURCE,
    MARKER_FIELD_LABEL,  # in module namespace but not __all__; needed by tests
    _compute_folders_changes,
    _folder_marker,
    _managed_by_manifest,
    _marker_value,
    _share_folder_key,
)
