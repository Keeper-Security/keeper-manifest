"""Tests for the Kubernetes Secret manifest migration bridge."""

from __future__ import annotations

import base64

import yaml


def test_discover_k8s_secrets_from_file(tmp_path):
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "db-secret", "namespace": "default"},
        "type": "Opaque",
        "data": {
            "password": base64.b64encode(b"supersecret").decode(),
            "username": base64.b64encode(b"admin").decode(),
        },
    }
    manifest_file = tmp_path / "secret.yaml"
    manifest_file.write_text(yaml.safe_dump(secret))
    from keeper_manifest.migrate.from_kubernetes import discover_k8s_secrets

    secrets = discover_k8s_secrets(tmp_path)
    assert len(secrets) == 2
    keys = {s.key for s in secrets}
    assert "password" in keys
    assert "username" in keys


def test_discover_k8s_secrets_skips_non_secrets(tmp_path):
    deploy = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "app"},
        "spec": {},
    }
    f = tmp_path / "deploy.yaml"
    f.write_text(yaml.safe_dump(deploy))
    from keeper_manifest.migrate.from_kubernetes import discover_k8s_secrets

    assert discover_k8s_secrets(tmp_path) == []


def test_discover_k8s_secrets_namespace_filter(tmp_path):
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "s", "namespace": "production"},
        "data": {"key": base64.b64encode(b"val").decode()},
    }
    (tmp_path / "s.yaml").write_text(yaml.safe_dump(secret))
    from keeper_manifest.migrate.from_kubernetes import discover_k8s_secrets

    assert discover_k8s_secrets(tmp_path, namespace_filter="staging") == []
    assert len(discover_k8s_secrets(tmp_path, namespace_filter="production")) == 1


def test_write_k8s_migration_creates_artifacts(tmp_path):
    from keeper_manifest.migrate.from_kubernetes import K8sSecret, write_k8s_migration

    secrets = [
        K8sSecret(
            source="secret.yaml",
            namespace="default",
            name="db",
            key="password",
            value="secret",
        )
    ]
    out = tmp_path / "output"
    write_k8s_migration(secrets, out, allow_plaintext=True)
    assert (out / "vault-import.yaml").exists()
    assert (out / "uid-map.yaml").exists()
