"""Provider tests for ``keeper-manifest-spec.v1``.

The tests exercise the standalone :class:`KeeperManifestSpecProvider`
against the deterministic :class:`InMemorySpecBackend`. The full live-
Commander backend (:class:`CommanderSpecBackend`) is operator-gated and
covered by the ``keeper-manifest live-smoke`` flow; here we lock the
public contract: CREATE / UPDATE / NOOP / DELETE / marker / isolation /
error shapes / round-trip / lock composition.
"""

from __future__ import annotations

import textwrap
from typing import Any
from unittest.mock import patch

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError, LockedResourceError
from keeper_manifest.core.locks import check_plan_against_locks, extract_lock_intents
from keeper_manifest.core.manifest import load_declarative_manifest_string
from keeper_manifest.core.models_keeper_manifest_spec import (
    DEFAULT_RECORD_TYPE,
    KEEPER_MANIFEST_SPEC_FAMILY,
    KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
    KeeperManifestSpecEntry,
    KeeperManifestSpecManifestV1,
    canonical_sha256,
    compute_keeper_manifest_spec_diff,
)
from keeper_manifest.providers.keeper_manifest_spec_provider import (
    ENV_FOLDER_UID,
    CommanderSpecBackend,
    InMemorySpecBackend,
    KeeperManifestSpecProvider,
    LiveSpecRecord,
    make_mock_provider,
)


def _build_manifest(*entries: dict[str, Any]) -> KeeperManifestSpecManifestV1:
    """Build a typed manifest from one or more entry dicts."""
    document = {
        "schema": KEEPER_MANIFEST_SPEC_FAMILY,
        "name": "test-manifest",
        "specs": list(entries),
    }
    return KeeperManifestSpecManifestV1.model_validate(document)


_SAMPLE_YAML = textwrap.dedent(
    """\
    schema: ai-token.v1
    name: acme-ai-broker
    tokens: []
    """
)


def test_apply_create_calls_backend_with_yaml_payload() -> None:
    """A single CREATE change drives backend.create_record with the YAML body."""
    backend = InMemorySpecBackend()
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "Acme AI broker policy",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )

    outcomes = provider.apply(manifest)

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid  # backend assigned a UID
    assert outcomes[0].details["marker_written"] is True
    assert outcomes[0].details["sha256"] == canonical_sha256(_SAMPLE_YAML)

    assert len(backend.create_calls) == 1
    call = backend.create_calls[0]
    assert call["manifest_yaml"] == _SAMPLE_YAML
    assert call["record_type"] == DEFAULT_RECORD_TYPE
    assert call["sha256"] == canonical_sha256(_SAMPLE_YAML)


def test_apply_update_on_yaml_drift() -> None:
    """A seeded live record with a stale sha256 produces an UPDATE."""
    backend = InMemorySpecBackend()
    # Seed a live record whose stored YAML differs from the manifest's.
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-1",
            uid_ref="spec.x",
            title="Acme AI broker policy",
            manifest_yaml="schema: ai-token.v1\nname: stale\ntokens: []\n",
            sha256=canonical_sha256("schema: ai-token.v1\nname: stale\ntokens: []\n"),
        )
    )
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "Acme AI broker policy",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )

    outcomes = provider.apply(manifest)

    assert len(outcomes) == 1
    assert outcomes[0].action == "update"
    assert outcomes[0].keeper_uid == "kuid-1"
    assert outcomes[0].details["record_updated"] is True
    assert outcomes[0].details["sha256"] == canonical_sha256(_SAMPLE_YAML)

    assert len(backend.update_calls) == 1
    assert backend.update_calls[0][0] == "kuid-1"


def test_apply_noop_when_sha_matches() -> None:
    """An identical live YAML yields a NOOP outcome, no mutation calls."""
    backend = InMemorySpecBackend()
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-1",
            uid_ref="spec.x",
            title="Acme AI broker policy",
            manifest_yaml=_SAMPLE_YAML,
            sha256=canonical_sha256(_SAMPLE_YAML),
        )
    )
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "Acme AI broker policy",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )

    outcomes = provider.apply(manifest)

    assert len(outcomes) == 1
    assert outcomes[0].action == "noop"
    assert backend.create_calls == []
    assert backend.update_calls == []
    assert backend.delete_calls == []


def test_apply_delete_on_omission_with_allow_delete() -> None:
    """A live record omitted from the manifest is removed when ``--allow-delete``."""
    backend = InMemorySpecBackend()
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-omitted",
            uid_ref="spec.omitted",
            title="Removed spec",
            manifest_yaml=_SAMPLE_YAML,
            sha256=canonical_sha256(_SAMPLE_YAML),
        )
    )
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "New spec",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )

    outcomes = provider.apply(manifest, allow_delete=True)

    actions = sorted(o.action for o in outcomes)
    assert actions == ["create", "delete"]
    assert backend.delete_calls == ["kuid-omitted"]


def test_apply_skip_on_omission_without_allow_delete() -> None:
    """Without ``--allow-delete`` the omission becomes a SKIP, no removal."""
    backend = InMemorySpecBackend()
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-omitted",
            uid_ref="spec.omitted",
            title="Will be left alone",
            manifest_yaml=_SAMPLE_YAML,
            sha256=canonical_sha256(_SAMPLE_YAML),
        )
    )
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "New spec",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )

    plan = provider.plan(manifest, allow_delete=False)
    assert any(c.kind is ChangeKind.SKIP for c in plan.changes)

    outcomes = provider.apply(manifest, allow_delete=False)
    assert backend.delete_calls == []
    assert all(o.action != "delete" for o in outcomes)


def test_apply_creates_ownership_marker_in_outcome_details() -> None:
    """Each CREATE outcome surfaces the serialized ownership marker."""
    backend = InMemorySpecBackend()
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "AI token policy",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )

    outcomes = provider.apply(manifest)

    assert outcomes[0].action == "create"
    marker_blob = outcomes[0].details.get("marker")
    assert isinstance(marker_blob, str)
    # The serialized marker is a JSON string with the family resource_type.
    assert KEEPER_MANIFEST_SPEC_RESOURCE_TYPE in marker_blob
    assert "uid_ref" in marker_blob


def test_isolation_per_ksm_app_env_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """The provider's env-var surface is distinct from the secrets-vault one."""
    # The spec-storage family deliberately reads its own folder-pin env var
    # so admins can grant the spec KSM app to a different audience than
    # the secrets KSM app.
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    backend = CommanderSpecBackend(keeper_params=object(), folder_uid=None)
    with pytest.raises(CapabilityError) as excinfo:
        backend.create_record({"uid_ref": "spec.x", "title": "x", "manifest_yaml": "x"})
    assert ENV_FOLDER_UID in str(excinfo.value.next_action)

    monkeypatch.setenv(ENV_FOLDER_UID, "folder-uid-from-env")
    backend_with_env = CommanderSpecBackend(keeper_params=object(), folder_uid=None)
    # No raise on the folder-scope check now — but commander unavailable still
    # produces a clear next_action (we just need to know the folder pin was read).
    assert backend_with_env._folder_uid == "folder-uid-from-env"


def test_error_on_missing_folder_scope() -> None:
    """No folder uid and no env var → CapabilityError points at the env var."""
    backend = CommanderSpecBackend(keeper_params=object(), folder_uid=None)
    with patch.dict("os.environ", {}, clear=False):
        # Ensure env var is unset for this call.
        import os

        os.environ.pop(ENV_FOLDER_UID, None)
        with pytest.raises(CapabilityError) as excinfo:
            backend.update_record("kuid", {"title": "x", "manifest_yaml": "x"})
        assert ENV_FOLDER_UID in str(excinfo.value.next_action)


def test_error_when_commander_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Importing keepercommander raising ImportError → CapabilityError."""
    monkeypatch.setenv(ENV_FOLDER_UID, "folder-uid")
    backend = CommanderSpecBackend(keeper_params=object(), folder_uid="folder-uid")
    # Force the import inside _ensure_commander to fail. We patch
    # builtins.__import__ to raise for the keepercommander module only.
    import builtins

    real_import = builtins.__import__

    def _no_kc(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "keepercommander":
            raise ImportError("simulated missing keepercommander")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_kc)
    with pytest.raises(CapabilityError) as excinfo:
        backend.create_record({"uid_ref": "spec.x", "title": "x", "manifest_yaml": "x"})
    assert "keepercommander" in str(excinfo.value)


def test_lock_gate_blocks_update_for_locked_spec() -> None:
    """A locked spec entry's UPDATE row is refused by the lock pre-loader gate."""
    backend = InMemorySpecBackend()
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-locked",
            uid_ref="spec.audit-locked",
            title="Audit-locked",
            manifest_yaml="schema: ai-token.v1\nname: stale\ntokens: []\n",
            sha256=canonical_sha256("schema: ai-token.v1\nname: stale\ntokens: []\n"),
        )
    )
    provider = KeeperManifestSpecProvider(backend=backend)

    locked_manifest_text = textwrap.dedent(
        """\
        schema: keeper-manifest-spec.v1
        specs:
          - uid_ref: spec.audit-locked
            title: "Audit-locked"
            lock:
              mode: enforce
              unlock: gitops
              reason: "audit-locked"
            manifest_yaml: |
              schema: ai-token.v1
              name: acme-ai-broker
              tokens: []
        """
    )
    # The CLI's _build_plan does the strip + intents extraction; we mirror
    # that flow here.
    import yaml

    raw_doc = yaml.safe_load(locked_manifest_text)
    cleaned, intents = extract_lock_intents(raw_doc)
    manifest = load_declarative_manifest_string(locked_manifest_text, suffix=".yaml")
    assert isinstance(manifest, KeeperManifestSpecManifestV1)
    assert "spec.audit-locked" in intents

    plan = provider.plan(manifest)
    update_rows = [c for c in plan.changes if c.kind is ChangeKind.UPDATE]
    assert update_rows, "expected an UPDATE row for the drifted live record"

    with pytest.raises(LockedResourceError) as excinfo:
        check_plan_against_locks(plan, intents, manifest_path=None)
    assert "spec.audit-locked" in str(excinfo.value)


def test_pull_round_trip_after_simulated_web_edit() -> None:
    """Apply → simulate an edit in the vault → pull surfaces drift cleanly."""
    backend = InMemorySpecBackend()
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "AI token policy",
            "source_path": "examples/use-cases/manifests-in-vault/specs.yaml",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )
    outcomes = provider.apply(manifest)
    assert outcomes[0].action == "create"
    keeper_uid = outcomes[0].keeper_uid

    # Simulate the operator editing the YAML in the Web Vault UI: replace
    # the live record's manifest_yaml with a different body. The backend's
    # update_record is the same call path the Web Vault save action would
    # produce.
    edited_yaml = _SAMPLE_YAML.replace("acme-ai-broker", "acme-ai-broker-edited")
    backend.update_record(
        keeper_uid,
        {
            "uid_ref": "spec.x",
            "title": "AI token policy",
            "manifest_yaml": edited_yaml,
            "sha256": canonical_sha256(edited_yaml),
            "record_type": DEFAULT_RECORD_TYPE,
        },
    )

    # Pull should surface drift relative to the manifest's pinned hash.
    pulled = provider.pull(manifest)
    assert len(pulled) == 1
    row = pulled[0]
    assert row["uid_ref"] == "spec.x"
    assert row["manifest_yaml"] == edited_yaml
    assert row["drift"] is True
    assert row["sha256_live"] == canonical_sha256(edited_yaml)
    assert row["sha256_manifest"] == canonical_sha256(_SAMPLE_YAML)
    assert row["source_path"] == "examples/use-cases/manifests-in-vault/specs.yaml"


def test_diff_handles_empty_live_as_all_create() -> None:
    """When ``discover()`` returns no specs, every entry is a CREATE."""
    backend = InMemorySpecBackend()
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.a",
            "title": "A",
            "manifest_yaml": "schema: ai-token.v1\nname: a\ntokens: []\n",
        },
        {
            "uid_ref": "spec.b",
            "title": "B",
            "manifest_yaml": "schema: ai-token.v1\nname: b\ntokens: []\n",
        },
    )
    plan = provider.plan(manifest)
    assert [c.kind for c in plan.changes] == [ChangeKind.CREATE, ChangeKind.CREATE]
    assert [c.uid_ref for c in plan.changes] == ["spec.a", "spec.b"]


def test_dry_run_does_not_mutate_backend() -> None:
    """``apply(dry_run=True)`` produces outcomes but skips backend mutations."""
    backend = InMemorySpecBackend()
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {
            "uid_ref": "spec.x",
            "title": "x",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )
    outcomes = provider.apply(manifest, dry_run=True)
    assert outcomes[0].details.get("dry_run") is True
    assert backend.create_calls == []


def test_make_mock_provider_returns_in_memory_backend() -> None:
    """The convenience factory wires the standard in-memory backend."""
    provider = make_mock_provider(manifest_name="demo")
    assert isinstance(provider.backend, InMemorySpecBackend)
    # The plan against an empty backend is a no-op when the manifest is empty;
    # but we want to confirm the plan path works without raising.
    manifest = _build_manifest(
        {
            "uid_ref": "spec.demo",
            "title": "demo",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )
    plan = provider.plan(manifest)
    assert plan.manifest_name == "demo"
    assert len(plan.changes) == 1
    assert plan.changes[0].kind is ChangeKind.CREATE


def test_compute_diff_directly_with_no_live() -> None:
    """The diff helper produces CREATE rows when called without ``live``."""
    manifest = _build_manifest(
        {
            "uid_ref": "spec.a",
            "title": "A",
            "manifest_yaml": _SAMPLE_YAML,
        }
    )
    changes = compute_keeper_manifest_spec_diff(manifest)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CREATE
    assert changes[0].resource_type == KEEPER_MANIFEST_SPEC_RESOURCE_TYPE


def test_cli_pull_emits_json_envelope(tmp_path: Any) -> None:
    """`keeper-manifest pull --provider mock --json` returns a stable envelope."""
    import json
    import subprocess
    import sys

    spec_path = tmp_path / "specs.yaml"
    spec_path.write_text(
        textwrap.dedent(
            """\
            schema: keeper-manifest-spec.v1
            name: cli-pull-smoke
            specs:
              - uid_ref: spec.cli-smoke
                title: "CLI smoke spec"
                manifest_yaml: |
                  schema: ai-token.v1
                  name: cli-smoke
                  tokens: []
            """
        ),
        encoding="utf-8",
    )

    # The mock provider has no live record for this uid_ref, so pull should
    # surface ``missing_in_vault=True`` for the single entry. The envelope
    # itself is the contract under test.
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest.cli",
            "pull",
            str(spec_path),
            "--provider",
            "mock",
            "--no-write",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    envelope = json.loads(result.stdout)
    assert envelope["schema"] == "keeper-manifest.v1.envelope"
    assert envelope["command"] == "pull"
    assert envelope["result"]["family"] == KEEPER_MANIFEST_SPEC_FAMILY
    entries = envelope["result"]["entries"]
    assert len(entries) == 1
    assert entries[0]["uid_ref"] == "spec.cli-smoke"
    assert entries[0]["missing_in_vault"] is True


def test_provider_apply_outcome_marker_uid_ref_matches_manifest() -> None:
    """The marker carries the manifest's ``uid_ref`` (round-trip identifier)."""
    backend = InMemorySpecBackend()
    provider = KeeperManifestSpecProvider(backend=backend, manifest_name="acme-prod")
    entry = KeeperManifestSpecEntry(
        uid_ref="spec.policies.ai-token",
        title="AI token policy (vault-edited)",
        manifest_yaml=_SAMPLE_YAML,
    )
    manifest = KeeperManifestSpecManifestV1(
        schema=KEEPER_MANIFEST_SPEC_FAMILY,  # type: ignore[arg-type]
        specs=[entry],
    )
    outcomes = provider.apply(manifest)
    marker_blob = outcomes[0].details["marker"]
    assert "spec.policies.ai-token" in marker_blob
    assert "acme-prod" in marker_blob
