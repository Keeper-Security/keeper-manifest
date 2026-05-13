"""Shared record-type alias map.

Single source of truth for record-type alias resolution. Imported by
both keeper_manifest.core.vault_models (L2 schema validation) and
keeper_manifest.cli.cmd_import_from_keepercmd (alias resolution during import).

The previous duplicate maps in vault_models.py and cmd_import_from_keepercmd.py
risked drift on the next type addition. This module is the canonical map.
"""

from __future__ import annotations

# Map alias → canonical Keeper record type name.
# When adding a new alias, only edit this file.
RECORD_TYPE_ALIASES: dict[str, str] = {
    # Commander legacy / alternate names
    "bankCard": "paymentCard",
    "encryptedNotes": "generalNote",
    "general": "generalNote",
    "secureNote": "generalNote",
    # Rare Keeper v3 types with no direct Keeper Manifest equivalent yet — explicit
    # documented fallback to login is better than an unexpected crash.
    "wifiCredentials": "login",
    "birthCertificate": "login",
}
