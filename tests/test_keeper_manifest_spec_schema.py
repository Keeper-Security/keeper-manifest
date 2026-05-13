"""Schema regression tests for ``keeper-manifest-spec.v1``.

Each test exercises one slice of the schema contract authored in
``keeper_manifest/core/schemas/keeper-manifest-spec/keeper-manifest-spec.v1.schema.json``
and the typed model in :mod:`keeper_manifest.core.models_keeper_manifest_spec`.

The cases mirror the RR plan written to
``.internal/orchestration/rr/manifests-in-vault-20260515T085317Z.md`` —
required fields, defaults, validation failures, lock composition, and
round-trip.
"""

from __future__ import annotations

import textwrap
from typing import Any

import pytest
import yaml

from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import (
    load_declarative_manifest_string,
    read_manifest_document_string,
    read_manifest_document_with_locks,
)
from keeper_manifest.core.models_keeper_manifest_spec import (
    DEFAULT_RECORD_TYPE,
    KEEPER_MANIFEST_SPEC_FAMILY,
    KeeperManifestSpecManifestV1,
    canonical_sha256,
    dump_keeper_manifest_spec,
    load_keeper_manifest_spec,
)
from keeper_manifest.core.schema import (
    SCHEMA_RESOURCE_BY_FAMILY,
    load_schema_for_family,
    resolve_manifest_family,
)

# A canonical sample YAML — a small ``ai-token.v1`` manifest body stored as
# the ``manifest_yaml`` value. We use ``acme.com`` as the placeholder
# tenant identifier per the customer-facing hygiene rule.
_SAMPLE_YAML_BODY = textwrap.dedent(
    """\
    schema: ai-token.v1
    name: acme-ai-broker
    tokens:
      - name: ssh-bastion
        agent_uid_ref: agent.ai-bastion
        resources: []
        ttl_seconds: 900
    """
)

_MIN_MANIFEST = textwrap.dedent(
    """\
    schema: keeper-manifest-spec.v1
    specs:
      - uid_ref: spec.ai-token
        title: "AI token policy (in-vault)"
        manifest_yaml: |
          schema: ai-token.v1
          name: acme-ai-broker
          tokens:
            - name: ssh-bastion
              agent_uid_ref: agent.ai-bastion
              resources: []
              ttl_seconds: 900
    """
)


def test_schema_registered_and_loadable() -> None:
    """Family resolves and the packaged JSON Schema loads cleanly."""
    assert KEEPER_MANIFEST_SPEC_FAMILY in SCHEMA_RESOURCE_BY_FAMILY
    schema = load_schema_for_family(KEEPER_MANIFEST_SPEC_FAMILY)
    props = schema.get("properties") or {}
    assert props.get("schema", {}).get("const") == KEEPER_MANIFEST_SPEC_FAMILY
    assert "specs" in (schema.get("required") or [])


def test_minimal_manifest_validates() -> None:
    """A minimal one-spec manifest validates and parses into the typed model."""
    document = read_manifest_document_string(_MIN_MANIFEST)
    assert resolve_manifest_family(document) == KEEPER_MANIFEST_SPEC_FAMILY
    manifest = load_keeper_manifest_spec(document)
    assert isinstance(manifest, KeeperManifestSpecManifestV1)
    assert len(manifest.specs) == 1
    entry = manifest.specs[0]
    assert entry.uid_ref == "spec.ai-token"
    assert entry.record_type == DEFAULT_RECORD_TYPE  # default applied
    assert entry.manifest_yaml.strip().startswith("schema: ai-token.v1")


def test_required_fields_enforced() -> None:
    """Missing ``manifest_yaml`` or ``uid_ref`` raises SchemaError."""
    missing_yaml = textwrap.dedent(
        """\
        schema: keeper-manifest-spec.v1
        specs:
          - uid_ref: spec.x
            title: "Missing YAML"
        """
    )
    missing_uid_ref = textwrap.dedent(
        """\
        schema: keeper-manifest-spec.v1
        specs:
          - title: "Missing uid_ref"
            manifest_yaml: "schema: ai-token.v1\\nname: foo\\n"
        """
    )

    with pytest.raises(SchemaError):
        load_declarative_manifest_string(missing_yaml, suffix=".yaml")
    with pytest.raises(SchemaError):
        load_declarative_manifest_string(missing_uid_ref, suffix=".yaml")


def test_defaults_and_optional_fields() -> None:
    """``record_type`` defaults to ``generalNote``; ``sha256`` is optional."""
    manifest = load_declarative_manifest_string(_MIN_MANIFEST, suffix=".yaml")
    assert isinstance(manifest, KeeperManifestSpecManifestV1)
    entry = manifest.specs[0]
    assert entry.record_type == "generalNote"
    assert entry.sha256 is None
    # ``expected_sha256`` is deterministic and matches ``canonical_sha256``.
    assert entry.expected_sha256() == canonical_sha256(entry.manifest_yaml)


def test_validation_failures() -> None:
    """Bad ``sha256`` shape and non-string ``manifest_yaml`` are rejected."""
    bad_sha = textwrap.dedent(
        """\
        schema: keeper-manifest-spec.v1
        specs:
          - uid_ref: spec.bad-sha
            title: "Bad SHA"
            manifest_yaml: "schema: ai-token.v1\\nname: x\\n"
            sha256: "not-a-hex-string"
        """
    )
    non_string_yaml: dict[str, Any] = {
        "schema": "keeper-manifest-spec.v1",
        "specs": [
            {
                "uid_ref": "spec.bad-yaml",
                "title": "Bad YAML",
                "manifest_yaml": 123,
            }
        ],
    }

    with pytest.raises(SchemaError):
        load_declarative_manifest_string(bad_sha, suffix=".yaml")
    with pytest.raises(SchemaError):
        load_keeper_manifest_spec(non_string_yaml)


def test_lock_block_composes_via_pre_loader() -> None:
    """A manifest-level ``lock:`` block strips out cleanly + intents recover."""
    locked = textwrap.dedent(
        """\
        schema: keeper-manifest-spec.v1
        lock:
          mode: enforce
          unlock: gitops
          reason: "audit-locked"
        specs:
          - uid_ref: spec.audit-locked
            title: "Audit-locked manifest"
            manifest_yaml: |
              schema: ai-token.v1
              name: acme-ai-broker
              tokens: []
        """
    )
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "specs.yaml"
        path.write_text(locked, encoding="utf-8")
        document, intents = read_manifest_document_with_locks(path)
        # The ``lock`` block must have been stripped before schema validation.
        assert "lock" not in document
        # Manifest-level intent is recoverable for the planner gate.
        assert None in intents
        assert intents[None].mode == "enforce"
        manifest = load_declarative_manifest_string(locked, suffix=".yaml")
        assert isinstance(manifest, KeeperManifestSpecManifestV1)
        assert len(manifest.specs) == 1


def test_round_trip_dump_then_load_is_identity() -> None:
    """``dump`` followed by ``load`` reproduces the typed manifest exactly."""
    manifest = load_declarative_manifest_string(_MIN_MANIFEST, suffix=".yaml")
    assert isinstance(manifest, KeeperManifestSpecManifestV1)
    dumped = dump_keeper_manifest_spec(manifest, fmt="yaml")
    redocument = yaml.safe_load(dumped)
    reloaded = load_keeper_manifest_spec(redocument)
    assert reloaded.model_dump(mode="json", exclude_none=True, by_alias=True) == manifest.model_dump(
        mode="json", exclude_none=True, by_alias=True
    )


def test_duplicate_uid_ref_rejected() -> None:
    """Two specs with the same ``uid_ref`` are caught at the typed-model layer."""
    document = {
        "schema": KEEPER_MANIFEST_SPEC_FAMILY,
        "specs": [
            {
                "uid_ref": "spec.dup",
                "title": "First",
                "manifest_yaml": "schema: ai-token.v1\nname: x\n",
            },
            {
                "uid_ref": "spec.dup",
                "title": "Second",
                "manifest_yaml": "schema: ai-token.v1\nname: y\n",
            },
        ],
    }
    # JSON-schema-side: ``uniqueItems: true`` catches the second copy as
    # structurally-identical entries; if both have different titles, the
    # typed model's duplicate-detection raises instead.
    with pytest.raises(SchemaError):
        load_keeper_manifest_spec(document)


def test_canonical_sha256_is_stable() -> None:
    """Two callers hashing the same YAML body get the same hex digest."""
    text = _SAMPLE_YAML_BODY
    digest_a = canonical_sha256(text)
    digest_b = canonical_sha256(text)
    assert digest_a == digest_b
    assert len(digest_a) == 64
    assert all(c in "0123456789abcdef" for c in digest_a)
