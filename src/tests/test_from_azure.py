"""Tests for the Azure migration bridge."""

from __future__ import annotations


def test_from_azure_requires_azure_keyvault_import(monkeypatch):
    """Missing Azure SDK raises CapabilityError."""
    import pytest

    from keeper_manifest.core import CapabilityError
    from keeper_manifest.migrate.from_azure import discover_azure_secrets

    def fake_import(name, *args, **kwargs):
        if name.startswith("azure"):
            raise ImportError("missing azure")
        return real_import(name, *args, **kwargs)

    real_import = __import__
    monkeypatch.setattr("builtins.__import__", fake_import)
    with pytest.raises(CapabilityError):
        discover_azure_secrets("https://test.vault.azure.net/", dry_run=True)


def test_write_azure_migration_creates_artifacts(tmp_path):
    from keeper_manifest.migrate.from_azure import AzureSecret, write_azure_migration

    secrets = [
        AzureSecret(
            source="test-vault",
            name="db-password",
            value="secret",
            content_type=None,
            id="https://vault.azure.net/secrets/db-password/1",
        )
    ]
    out = tmp_path / "output"
    write_azure_migration(secrets, out, allow_plaintext=True)
    assert (out / "vault-import.yaml").exists()
    assert (out / "uid-map.yaml").exists()
