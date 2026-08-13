"""BUG-04: PAM shared-folder blocks accept display-only names."""

from __future__ import annotations

import pytest

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.schema import validate_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    schema_module._get_cached_validator.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()
    schema_module._get_cached_validator.cache_clear()


def test_pam_environment_shared_folder_block_accepts_name() -> None:
    document = {
        "schema": "pam-environment.v1",
        "version": "1",
        "name": "pam-shared-folder-name",
        "shared_folders": {
            "resources": {
                "uid_ref": "sf.resources",
                "name": "Resource Shared Folder",
                "manage_users": True,
                "manage_records": True,
            },
            "users": {
                "uid_ref": "sf.users",
                "name": "User Shared Folder",
                "can_edit": False,
                "can_share": False,
            },
        },
    }

    assert validate_manifest(document) == "pam-environment.v1"
