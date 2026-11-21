"""Provider tests for ``keeper-manifest-spec.v1``.

The tests exercise the standalone :class:`KeeperManifestSpecProvider`
against the deterministic :class:`InMemorySpecBackend`. The full live-
Commander backend (:class:`CommanderSpecBackend`) is operator-gated and
covered by the ``keeper-manifest live-smoke`` flow; here we lock the
public contract: CREATE / UPDATE / NOOP / DELETE / marker / isolation /
error shapes / round-trip / lock composition.
"""

from __future__ import annotations

import json
import textwrap
from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError, LockedResourceError
from keeper_manifest.core.locks import check_plan_against_locks, extract_lock_intents
from keeper_manifest.core.manifest import load_declarative_manifest_string
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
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


class _FakeKeeperParams:
    def __init__(
        self,
        *,
        folder_uid: str = "folder-uid",
        records: dict[str, dict[str, Any]] | None = None,
        folder_records: list[str] | None = None,
    ) -> None:
        self.record_cache = records or {}
        self.subfolder_record_cache = (
            {folder_uid: folder_records} if folder_records is not None else {}
        )
        self.folder_cache = {}
        self.root_folder = None
        self.record_owner_cache = {}


def _cached_spec_record(
    *,
    keeper_uid: str,
    uid_ref: str,
    title: str = "Spec record",
    manifest_yaml: str = _SAMPLE_YAML,
    resource_type: str = KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
) -> dict[str, Any]:
    marker = encode_marker(
        uid_ref=uid_ref,
        manifest="test-manifest",
        resource_type=resource_type,
    )
    data = {
        "type": DEFAULT_RECORD_TYPE,
        "title": title,
        "notes": "editable manifest",
        "fields": [],
        "custom": [
            {"type": "multiline", "label": "manifest_yaml", "value": [manifest_yaml]},
            {"type": "text", "label": "manifest_family", "value": ["ai-token.v1"]},
            {"type": "text", "label": "source_path", "value": ["examples/spec.yaml"]},
            {"type": "text", "label": "sha256", "value": [canonical_sha256(manifest_yaml)]},
            {
                "type": "text",
                "label": "last_synced",
                "value": ["2026-05-17T00:00:00Z"],
            },
            {
                "type": "text",
                "label": MARKER_FIELD_LABEL,
                "value": [serialize_marker(marker)],
            },
        ],
    }
    return {
        "record_uid": keeper_uid,
        "version": 3,
        "record_key_unencrypted": b"0" * 32,
        "data_unencrypted": json.dumps(data),
    }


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
    """A live record omitted from the manifest is removed when ``--allow-delete`` and owned."""
    backend = InMemorySpecBackend()
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-omitted",
            uid_ref="spec.omitted",
            title="Removed spec",
            manifest_yaml=_SAMPLE_YAML,
            sha256=canonical_sha256(_SAMPLE_YAML),
            marker=encode_marker(
                uid_ref="spec.omitted",
                manifest="test-manifest",
                resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
            ),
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


def test_apply_skips_unmarked_omitted_spec_even_with_allow_delete() -> None:
    """Unmarked omitted spec records stay SKIP and are never deleted."""
    backend = InMemorySpecBackend()
    backend.seed(
        LiveSpecRecord(
            keeper_uid="kuid-unmarked",
            uid_ref="spec.unmarked",
            title="Unmanaged spec",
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

    plan = provider.plan(manifest, allow_delete=True)
    skips = [c for c in plan.changes if c.kind is ChangeKind.SKIP]
    assert len(skips) == 1
    assert "unmanaged" in (skips[0].reason or "").lower()

    outcomes = provider.apply(manifest, allow_delete=True)
    assert backend.delete_calls == []
    assert [o.action for o in outcomes] == ["create"]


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
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    backend = CommanderSpecBackend(keeper_params=object(), folder_uid=None)

    def _fail_resolve(_path: str) -> str:
        raise CapabilityError(
            reason="simulated missing folder",
            next_action=f"export {ENV_FOLDER_UID}=<folder-uid>",
        )

    monkeypatch.setattr(backend, "_resolve_folder_uid_by_path", _fail_resolve)
    with pytest.raises(CapabilityError) as excinfo:
        backend.create_record({"uid_ref": "spec.x", "title": "x", "manifest_yaml": "x"})
    assert ENV_FOLDER_UID in str(excinfo.value.next_action)

    monkeypatch.setenv(ENV_FOLDER_UID, "folder-uid-from-env")
    backend_with_env = CommanderSpecBackend(keeper_params=object(), folder_uid=None)
    # No raise on the folder-scope check now - but commander unavailable still
    # produces a clear next_action (we just need to know the folder pin was read).
    assert backend_with_env._folder_uid == "folder-uid-from-env"


def test_error_on_missing_folder_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    """No folder uid and no env var → CapabilityError points at the env var."""
    backend = CommanderSpecBackend(keeper_params=object(), folder_uid=None)
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)

    def _fail_resolve(_path: str) -> str:
        raise CapabilityError(
            reason="simulated missing folder",
            next_action=f"export {ENV_FOLDER_UID}=<folder-uid>",
        )

    monkeypatch.setattr(backend, "_resolve_folder_uid_by_path", _fail_resolve)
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


def test_commander_list_records_reads_spec_records_from_folder_cache() -> None:
    """Commander backend discovers owned spec records from KeeperParams cache."""
    keeper_uid = "AbCdEfGhIjKlMnOpQrStUv"
    foreign_uid = "VwXyZaBcDeFgHiJkLmNoPq"
    params = _FakeKeeperParams(
        records={
            keeper_uid: _cached_spec_record(
                keeper_uid=keeper_uid,
                uid_ref="spec.ai-token",
                title="AI token policy",
            ),
            foreign_uid: _cached_spec_record(
                keeper_uid=foreign_uid,
                uid_ref="vault.login",
                title="Foreign record",
                resource_type="keeper_vault_record",
            ),
        },
        folder_records=[keeper_uid, foreign_uid],
    )
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")

    rows = backend.list_records()

    assert len(rows) == 1
    row = rows[0]
    assert row.keeper_uid == keeper_uid
    assert row.uid_ref == "spec.ai-token"
    assert row.title == "AI token policy"
    assert row.manifest_yaml == _SAMPLE_YAML
    assert row.record_type == DEFAULT_RECORD_TYPE
    assert row.sha256 == canonical_sha256(_SAMPLE_YAML)
    assert row.family == "ai-token.v1"
    assert row.source_path == "examples/spec.yaml"
    assert row.last_synced == "2026-05-17T00:00:00Z"
    assert row.notes == "editable manifest"


def test_commander_create_update_delete_use_record_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commander backend create/update/delete use real command classes with fakes."""
    params = _FakeKeeperParams()
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    add_calls: list[dict[str, Any]] = []
    edit_calls: list[dict[str, Any]] = []
    remove_calls: list[dict[str, Any]] = []

    import keepercommander.commands.record as record_module
    import keepercommander.commands.recordv3 as recordv3_module

    class FakeRecordAddCommand:
        def execute(self, call_params: Any, **kwargs: Any) -> str:
            assert call_params is params
            add_calls.append(kwargs)
            return "created-record-uid"

    class FakeRecordEditCommand:
        def execute(self, call_params: Any, **kwargs: Any) -> None:
            assert call_params is params
            edit_calls.append(kwargs)
            kwargs["return_result"]["update_record_v3"] = True

    class FakeRecordRemoveCommand:
        def execute(self, call_params: Any, **kwargs: Any) -> None:
            assert call_params is params
            remove_calls.append(kwargs)

    monkeypatch.setattr(recordv3_module, "RecordAddCommand", FakeRecordAddCommand)
    monkeypatch.setattr(recordv3_module, "RecordEditCommand", FakeRecordEditCommand)
    monkeypatch.setattr(record_module, "RecordRemoveCommand", FakeRecordRemoveCommand)

    created_uid = backend.create_record(
        {"uid_ref": "spec.x", "title": "x", "manifest_yaml": _SAMPLE_YAML}
    )
    backend.update_record(
        "existing-record-uid",
        {"uid_ref": "spec.x", "title": "x2", "manifest_yaml": _SAMPLE_YAML},
    )
    backend.delete_record("existing-record-uid")

    assert created_uid == "created-record-uid"
    assert add_calls[0]["folder"] == "folder-uid"
    add_data = json.loads(add_calls[0]["data"])
    assert add_data["custom"][0]["label"] == "manifest_yaml"
    assert add_data["custom"][0]["value"] == [_SAMPLE_YAML]
    add_custom = {field["label"]: field["value"][0] for field in add_data["custom"]}
    add_marker = json.loads(add_custom[MARKER_FIELD_LABEL])
    assert add_marker["uid_ref"] == "spec.x"
    assert add_marker["resource_type"] == KEEPER_MANIFEST_SPEC_RESOURCE_TYPE

    assert edit_calls[0]["record"] == "existing-record-uid"
    edit_data = json.loads(edit_calls[0]["data"])
    assert edit_data["title"] == "x2"
    edit_custom = {field["label"]: field["value"][0] for field in edit_data["custom"]}
    edit_marker = json.loads(edit_custom[MARKER_FIELD_LABEL])
    assert edit_marker["uid_ref"] == "spec.x"
    assert edit_marker["resource_type"] == KEEPER_MANIFEST_SPEC_RESOURCE_TYPE

    assert remove_calls == [{"records": ["existing-record-uid"], "force": True}]


def test_commander_delete_wraps_remove_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commander delete failures remain fail-closed CapabilityError rows."""
    backend = CommanderSpecBackend(
        keeper_params=_FakeKeeperParams(),
        folder_uid="folder-uid",
    )

    import keepercommander.commands.record as record_module

    class FakeRecordRemoveCommand:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            raise RuntimeError("no delete permission")

    monkeypatch.setattr(record_module, "RecordRemoveCommand", FakeRecordRemoveCommand)

    with pytest.raises(CapabilityError) as excinfo:
        backend.delete_record("existing-record-uid")
    assert "record-remove failed" in str(excinfo.value)
    assert "delete rights" in str(excinfo.value.next_action)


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


def test_commander_spec_backend_resolves_folder_path_when_uid_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Plan/apply should resolve ``KEEPER_MANIFEST_SPECS_FOLDER_NAME`` to a UID."""
    params = _FakeKeeperParams(folder_uid="resolved-folder-uid", folder_records=[])
    backend = CommanderSpecBackend(keeper_params=params, folder_uid=None)
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.setenv(
        "KEEPER_MANIFEST_SPECS_FOLDER_NAME", "/2026 Keeper Manifest Demo/Engineering Secrets"
    )

    def fake_resolve(path: str) -> str:
        assert path == "/2026 Keeper Manifest Demo/Engineering Secrets"
        return "resolved-folder-uid"

    monkeypatch.setattr(backend, "_resolve_folder_uid_by_path", fake_resolve)
    assert backend._ensure_folder() == "resolved-folder-uid"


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


def test_spec_provider_for_cli_pins_folder_uid_without_default_folder_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import commander_cli
    from keeper_manifest.providers.keeper_manifest_spec_provider import spec_provider_for_cli

    params = _FakeKeeperParams(folder_uid="ExplicitFolderUid12345", folder_records=[])

    class FakeCommanderCliProvider:
        def __init__(self, *, folder_uid: str = "", **_kwargs: Any) -> None:
            self._folder_uid = folder_uid

        def _get_keeper_params(self) -> Any:
            return params

    monkeypatch.setattr(commander_cli, "CommanderCliProvider", FakeCommanderCliProvider)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)

    provider = spec_provider_for_cli(
        provider_name="commander",
        manifest_name="pinned-manifest",
        folder_uid="ExplicitFolderUid12345",
    )
    assert isinstance(provider.backend, CommanderSpecBackend)
    assert provider.backend._folder_uid == "ExplicitFolderUid12345"

    monkeypatch.setattr(
        provider.backend,
        "_resolve_folder_uid_by_path",
        lambda _path: pytest.fail("must not fall back to DEFAULT_SPECS_FOLDER_NAME"),
    )
    assert provider.backend._ensure_folder() == "ExplicitFolderUid12345"


def test_a2_06_commander_spec_backend_explicit_folder_uid_hydrates_cold_vault_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import types

    from keepercommander.params import KeeperParams

    folder_uid = "ExplicitFolderUid12345"
    rec_uid = "SpecRecUid1234567890ab"
    cold_params = KeeperParams()
    cold_params.session_token = "spec-cold-session-tok"  # pragma: allowlist secret
    assert cold_params.record_cache == {}
    assert cold_params.subfolder_record_cache == {}

    sync_calls: list[Any] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache[rec_uid] = _cached_spec_record(
            keeper_uid=rec_uid,
            uid_ref="spec.cold.1",
            title="Cold Spec",
        )
        p.subfolder_record_cache[folder_uid] = [rec_uid]

    fake_api = types.SimpleNamespace(sync_down=fake_sync_down)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: fake_api,
    )

    provider = KeeperManifestSpecProvider.from_commander(
        keeper_params=cold_params,
        folder_uid=folder_uid,
        manifest_name="test-manifest",
    )
    assert isinstance(provider.backend, CommanderSpecBackend)

    # list_records on cold KeeperParams with explicit folder_uid hydrates once and sees record.
    records = provider.backend.list_records()
    assert len(sync_calls) == 1
    assert [r.keeper_uid for r in records] == [rec_uid]

    # Subsequent list_records on already-synced/populated params does NOT re-sync.
    sync_calls.clear()
    assert [r.keeper_uid for r in provider.backend.list_records()] == [rec_uid]
    assert sync_calls == []

    # Fresh cold params for update_record & delete_record also hydrate once before cache lookup.
    cold_upd_params = KeeperParams()
    cold_upd_params.session_token = "spec-cold-upd-session"  # pragma: allowlist secret
    upd_backend = CommanderSpecBackend(keeper_params=cold_upd_params, folder_uid=folder_uid)
    updated_payloads: list[Any] = []

    class FakeEditCmd:
        def execute(
            self,
            p: Any,
            *,
            record: str,
            data: str,
            return_result: dict[str, Any],
        ) -> None:
            assert record in p.record_cache
            updated_payloads.append((record, data))
            return_result["update_record_v3"] = True

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_edit_command_class",
        lambda: FakeEditCmd,
    )
    upd_backend.update_record(
        rec_uid,
        {
            "uid_ref": "spec.cold.1",
            "title": "Cold Spec Updated",
            "manifest_yaml": _SAMPLE_YAML,
        },
    )
    assert len(sync_calls) == 1
    assert len(updated_payloads) == 1

    # Fresh cold params for delete_record also hydrates once before checking record_cache.
    sync_calls.clear()
    cold_del_params = KeeperParams()
    cold_del_params.session_token = "spec-cold-del-session"  # pragma: allowlist secret
    del_backend = CommanderSpecBackend(keeper_params=cold_del_params, folder_uid=folder_uid)
    removed_uids: list[str] = []

    class FakeRemoveCmd:
        def execute(self, p: Any, *, records: list[str], force: bool = False) -> None:
            assert force is True
            assert all(r in p.record_cache for r in records)
            removed_uids.extend(records)

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_remove_command_class",
        lambda: FakeRemoveCmd,
    )
    del_backend.delete_record(rec_uid)
    assert len(sync_calls) == 1
    assert removed_uids == [rec_uid]
