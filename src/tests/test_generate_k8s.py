"""Tests for ``keeper-manifest generate-k8s-externalsecret``."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.cmd_generate_k8s import _external_secret_data


def _write_manifest(path: Path) -> None:
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: database_password
    keeper_uid: AAAAAAAAAAAAAAAAAAAAAA
    type: login
    title: Database Password
    fields:
      - type: password
        env_var: DATABASE_PASSWORD
  - uid_ref: api_key
    keeper_uid: BBBBBBBBBBBBBBBBBBBBBQ
    type: login
    title: API Key
    fields:
      - type: secret
        env_var: API_KEY
""",
        encoding="utf-8",
    )


def test_generate_externalsecret_creates_valid_k8s_yaml(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "externalsecret.yaml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        [
            "generate-k8s-externalsecret",
            "--manifest",
            str(manifest),
            "--namespace",
            "prod",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    data = yaml.safe_load(output.read_text(encoding="utf-8"))
    assert data["apiVersion"] == "external-secrets.io/v1beta1"
    assert data["kind"] == "ExternalSecret"
    assert data["metadata"] == {"name": "my-app-secrets", "namespace": "prod"}
    assert data["spec"]["secretStoreRef"]["name"] == "keeper-secret-store"


def test_generate_externalsecret_maps_native_uids(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "externalsecret.yaml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        ["generate-k8s-externalsecret", "--manifest", str(manifest), "--output", str(output)],
    )

    assert result.exit_code == 0, result.output
    data = yaml.safe_load(output.read_text(encoding="utf-8"))
    assert data["spec"]["data"] == [
        {
            "secretKey": "API_KEY",
            "remoteRef": {"key": "BBBBBBBBBBBBBBBBBBBBBQ", "property": "secret"},
        },
        {
            "secretKey": "DATABASE_PASSWORD",
            "remoteRef": {"key": "AAAAAAAAAAAAAAAAAAAAAA", "property": "password"},
        },
    ]


def test_generate_externalsecret_rejects_ambiguous_target_keys(tmp_path: Path) -> None:
    manifest = {
        "records": [
            {
                "uid_ref": "first",
                "keeper_uid": "AAAAAAAAAAAAAAAAAAAAAA",
                "fields": [{"type": "password", "env_var": "API_KEY"}],
            },
            {
                "uid_ref": "second",
                "keeper_uid": "BBBBBBBBBBBBBBBBBBBBBQ",
                "fields": [{"type": "password", "env_var": "API_KEY"}],
            },
        ]
    }
    with pytest.raises(ValueError, match="duplicate"):
        _external_secret_data(manifest)

    source = tmp_path / "vault.yaml"
    target = tmp_path / "external.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    result = CliRunner().invoke(
        main,
        [
            "generate-k8s-externalsecret",
            "--manifest",
            str(source),
            "--output",
            str(target),
        ],
    )
    assert result.exit_code != 0
    assert not target.exists()


@pytest.mark.parametrize("keeper_uid", [None, "", "database_password", " UID_DB ", 42, True])
def test_generate_externalsecret_requires_native_uid(tmp_path: Path, keeper_uid: object) -> None:
    source = tmp_path / "vault.yaml"
    target = tmp_path / "external.yaml"
    source.write_text(
        yaml.safe_dump(
            {
                "records": [
                    {
                        "uid_ref": "database_password",
                        "keeper_uid": keeper_uid,
                        "fields": [{"type": "password"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        main, ["generate-k8s-externalsecret", "--manifest", str(source), "--output", str(target)]
    )
    assert result.exit_code != 0
    assert "keeper_uid" in result.output
    assert not target.exists()
