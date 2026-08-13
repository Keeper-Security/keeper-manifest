"""Import shim - moved to keeper_manifest.core.domains.vault.vault_diff (P2 #16)."""

from keeper_manifest.core.domains.vault.vault_diff import *  # noqa: F401,F403
from keeper_manifest.core.domains.vault.vault_diff import (  # noqa: F401
    _KEEPER_FILL_RESOURCE_TYPE,
    _KEEPER_FILL_SETTING_RESOURCE_TYPE,
    _KEEPER_FILL_UID_REF,
    _attachment_field,
    _attachment_keeper_uid,
    _attachment_key,
    _attachment_name,
    _attachment_payload,
    _attachment_title,
    _attachment_uid_ref,
    _defined_keeper_fill,
    _index_keeper_fill_settings,
    _keeper_fill_marker,
    _keeper_fill_setting_key,
    _marker_value,
    _record_type_live_uid,
)
