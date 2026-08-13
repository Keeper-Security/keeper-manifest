"""Tests for the GCP Secret Manager migration bridge."""

from __future__ import annotations


def test_from_gcp_requires_google_cloud_secret_manager(monkeypatch):
    """Missing google-cloud-secret-manager raises CapabilityError."""
    import pytest

    from keeper_manifest.core import CapabilityError
    from keeper_manifest.migrate.from_gcp import discover_gcp_secrets

    def fake_import(name, *args, **kwargs):
        if name.startswith("google"):
            raise ImportError("missing google")
        return real_import(name, *args, **kwargs)

    real_import = __import__
    monkeypatch.setattr("builtins.__import__", fake_import)
    with pytest.raises(CapabilityError):
        discover_gcp_secrets("my-project", dry_run=True)


def test_write_gcp_migration_creates_artifacts(tmp_path):
    from keeper_manifest.migrate.from_gcp import GcpSecret, write_gcp_migration

    secrets = [
        GcpSecret(
            source="my-project",
            name="db-password",
            value="secret",
            secret_id="projects/my-project/secrets/db-password",
        )
    ]
    out = tmp_path / "output"
    write_gcp_migration(secrets, out, allow_plaintext=True)
    assert (out / "vault-import.yaml").exists()
    assert (out / "uid-map.yaml").exists()
