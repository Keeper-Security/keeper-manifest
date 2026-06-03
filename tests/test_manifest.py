"""Manifest loading + dumping."""

from __future__ import annotations

from pathlib import Path

import pytest

import keeper_manifest.core.manifest as manifest_module
from keeper_manifest.core import dump_manifest, load_manifest
from keeper_manifest.core.errors import ManifestError, SchemaError
from keeper_manifest.core.manifest import load_and_merge_manifests


def test_load_minimal(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)
    assert manifest.name == "acme-lab-minimal"
    assert len(manifest.gateways) == 1
    assert manifest.gateways[0].uid_ref == "acme-lab-gw"
    assert len(manifest.pam_configurations) == 1
    assert manifest.pam_configurations[0].environment == "local"
    assert len(manifest.resources) == 1


def test_load_full_local(full_local_manifest_path: Path) -> None:
    manifest = load_manifest(full_local_manifest_path)
    assert manifest.name == "acme-prod-full-local"
    kinds = {resource.type for resource in manifest.resources}
    assert kinds == {"pamMachine", "pamDatabase", "pamDirectory", "pamRemoteBrowser"}


def test_load_aws(aws_manifest_path: Path) -> None:
    manifest = load_manifest(aws_manifest_path)
    config = manifest.pam_configurations[0]
    assert config.environment == "aws"


def test_load_domain(domain_manifest_path: Path) -> None:
    manifest = load_manifest(domain_manifest_path)
    config = manifest.pam_configurations[0]
    assert config.environment == "domain"


def test_dump_roundtrip(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)
    dumped = dump_manifest(manifest, fmt="yaml")
    assert "acme-lab-minimal" in dumped
    assert "pamMachine" in dumped


def test_iter_uid_refs_unique(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)
    uid_refs = [uid_ref for uid_ref, _ in manifest.iter_uid_refs()]
    assert len(uid_refs) == len(set(uid_refs))


def test_manifest_size_env_rejects_non_integer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", "not-an-int")

    with pytest.raises(ManifestError) as exc:
        manifest_module._max_manifest_bytes()

    assert "must be an integer" in exc.value.reason


def test_manifest_parse_depth_env_rejects_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "0")

    with pytest.raises(ManifestError) as exc:
        manifest_module._parse('{"schema":"keeper-vault.v1"}', ".json")

    assert "greater than 0" in exc.value.reason


def test_dump_manifest_rejects_unknown_format(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)

    with pytest.raises(ValueError) as exc:
        dump_manifest(manifest, fmt="toml")

    assert "unsupported dump format" in str(exc.value)


def test_imp04_multi_file_merge(tmp_path: Path) -> None:
    base = tmp_path / "base.yaml"
    override = tmp_path / "override.yaml"
    base.write_text(
        "schema: pam-environment.v1\n"
        "version: '1'\n"
        "name: base-name\n"
        "gateways:\n"
        "  - uid_ref: base-project\n"
        "    name: Base Gateway\n",
        encoding="utf-8",
    )
    override.write_text(
        "schema: pam-environment.v1\n"
        "name: override-name\n"
        "gateways:\n"
        "  - uid_ref: override-project\n"
        "    name: Override Gateway\n",
        encoding="utf-8",
    )

    merged = load_and_merge_manifests([base, override])

    assert merged["name"] == "override-name"
    assert [gateway["uid_ref"] for gateway in merged["gateways"]] == [
        "base-project",
        "override-project",
    ]


def test_imp04_multi_file_schema_validation(tmp_path: Path) -> None:
    base = tmp_path / "base.yaml"
    override = tmp_path / "override.yaml"
    base.write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: merged-invalid\n",
        encoding="utf-8",
    )
    override.write_text(
        "resources:\n"
        "  - uid_ref: bad-resource\n"
        "    type: not-a-real-resource-type\n"
        "    title: Bad Resource\n",
        encoding="utf-8",
    )

    with pytest.raises(SchemaError):
        load_and_merge_manifests([base, override])
