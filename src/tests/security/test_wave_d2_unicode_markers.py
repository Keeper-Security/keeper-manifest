"""Regression tests for Unicode confusable and cross-engine reserved marker spoofing."""

from __future__ import annotations

import pytest

from keeper_manifest.core import load_vault_manifest
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.field_names import canonical_collision_key
from keeper_manifest.core.metadata import is_ownership_marker_label, is_reserved_system_label


@pytest.mark.parametrize(
    "spoofed_label",
    [
        "\uff4b\uff45\uff45\uff50\uff45\uff52_declarative_manager",  # fullwidth keeper
        "k\u0435\u0435per_declarative_manager",  # Cyrillic е
        "keeper_declar\u0430tive_manager",  # Cyrillic а
        "k\u03b5\u03b5p\u03b5r_declarative_manager",  # Greek ε
        "\uff3f\uff4b\uff45\uff45\uff50\uff45\uff52\uff3fmanifest_owner",  # fullwidth alias
        "_keeper_manifest_owner",
        "$text:k\u0435\u0435per_declarative_manager",
        "keeper\u200b_declar\u0430tive_manager",
    ],
)
def test_confusable_and_cross_engine_markers_are_rejected(spoofed_label: str) -> None:
    assert is_reserved_system_label(spoofed_label) is True
    if "owner" not in spoofed_label:
        assert is_ownership_marker_label(spoofed_label) is True
    with pytest.raises(SchemaError, match="reserved"):
        load_vault_manifest(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid_ref": "vault.login.confusable",
                        "type": "login",
                        "title": "Confusable",
                        "custom": [{"type": "text", "label": spoofed_label, "value": ["x"]}],
                    }
                ],
            }
        )


def test_user_field_identity_remains_nfc_for_non_latin_labels() -> None:
    assert canonical_collision_key("Пароль") == "пароль"
    assert canonical_collision_key("秘密") == "秘密"
    assert is_reserved_system_label("Пароль") is False
    assert is_reserved_system_label("秘密") is False
