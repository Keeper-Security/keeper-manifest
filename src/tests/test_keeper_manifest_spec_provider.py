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
from pathlib import Path
from types import SimpleNamespace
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
        self.folder_cache = {
            folder_uid: SimpleNamespace(
                uid=folder_uid, name="keeper-manifest-specs", type="user_folder", parent_uid=None
            )
        }
        self.root_folder = SimpleNamespace(uid="", subfolders=[folder_uid])
        self.current_folder = ""
        self.record_owner_cache = {uid: SimpleNamespace(owner=True) for uid in self.record_cache}


@pytest.fixture
def offline_spec_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    """No Commander mutation test may reach a live vault."""
    fake_api = SimpleNamespace(sync_down=lambda _params: None)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: fake_api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_api,
    )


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
            marker=encode_marker(
                uid_ref="spec.x",
                manifest="test-manifest",
                resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
            ),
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
            marker=encode_marker(
                uid_ref="spec.x",
                manifest="test-manifest",
                resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
            ),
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


def test_isolation_per_ksm_app_env_variables(
    monkeypatch: pytest.MonkeyPatch, offline_spec_sync: None
) -> None:
    """The provider's env-var surface is distinct from the secrets-vault one."""
    # The spec-storage family deliberately reads its own folder-pin env var
    # so admins can grant the spec KSM app to a different audience than
    # the secrets KSM app.
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    backend = CommanderSpecBackend(keeper_params=SimpleNamespace(), folder_uid=None)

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


def test_error_on_missing_folder_scope(
    monkeypatch: pytest.MonkeyPatch, offline_spec_sync: None
) -> None:
    """No folder uid and no env var → CapabilityError points at the env var."""
    backend = CommanderSpecBackend(keeper_params=SimpleNamespace(), folder_uid=None)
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
    import importlib

    real_import = builtins.__import__
    real_import_module = importlib.import_module

    def _no_kc(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "keepercommander":
            raise ImportError("simulated missing keepercommander")
        return real_import(name, *args, **kwargs)

    def _no_kc_mod(name: str, package: str | None = None) -> Any:
        if name == "keepercommander" or name.startswith("keepercommander."):
            raise ImportError("simulated missing keepercommander")
        return real_import_module(name, package)

    monkeypatch.setattr(builtins, "__import__", _no_kc)
    monkeypatch.setattr(importlib, "import_module", _no_kc_mod)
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
    offline_spec_sync: None,
) -> None:
    """Commander backend create/update/delete use real command classes with fakes."""
    params = _FakeKeeperParams(
        records={
            "existing-record-uid": _cached_spec_record(
                keeper_uid="existing-record-uid", uid_ref="spec.x"
            )
        },
        folder_records=["existing-record-uid"],
    )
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
            call_params.record_cache["created-record-uid"] = {
                "record_uid": "created-record-uid",
                "data_unencrypted": kwargs["data"],
            }
            call_params.subfolder_record_cache.setdefault("folder-uid", []).append(
                "created-record-uid"
            )
            call_params.record_owner_cache["created-record-uid"] = SimpleNamespace(owner=True)
            return "created-record-uid"

    class FakeRecordEditCommand:
        def execute(self, call_params: Any, **kwargs: Any) -> None:
            assert call_params is params
            edit_calls.append(kwargs)
            call_params.record_cache[kwargs["record"]] = {
                "record_uid": kwargs["record"],
                "data_unencrypted": kwargs["data"],
            }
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
        {
            "uid_ref": "spec.x",
            "title": "x2",
            "manifest_yaml": _SAMPLE_YAML,
            "__manifest_name__": "test-manifest",
        },
    )
    backend.delete_record(
        "existing-record-uid", expected_uid_ref="spec.x", expected_manifest="test-manifest"
    )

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


def test_commander_delete_wraps_remove_errors(
    monkeypatch: pytest.MonkeyPatch, offline_spec_sync: None
) -> None:
    """Commander delete failures remain fail-closed CapabilityError rows."""
    backend = CommanderSpecBackend(
        keeper_params=_FakeKeeperParams(
            records={
                "existing-record-uid": _cached_spec_record(
                    keeper_uid="existing-record-uid", uid_ref="spec.x"
                )
            },
            folder_records=["existing-record-uid"],
        ),
        folder_uid="folder-uid",
    )

    import keepercommander.commands.record as record_module

    class FakeRecordRemoveCommand:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            raise RuntimeError("no delete permission")

    monkeypatch.setattr(record_module, "RecordRemoveCommand", FakeRecordRemoveCommand)

    with pytest.raises(CapabilityError) as excinfo:
        backend.delete_record(
            "existing-record-uid", expected_uid_ref="spec.x", expected_manifest="test-manifest"
        )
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
            marker=encode_marker(
                uid_ref="spec.audit-locked",
                manifest="keeper-manifest-spec.v1",
                resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
            ),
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


def test_pull_cli_refuses_unsealed_plaintext_secret_and_redacts_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli.cmd_pull import pull_cmd

    secret_val = "SuperPlaintextPullSecret99!"  # pragma: allowlist secret
    leaked_yaml = (
        "schema: keeper-vault.v1\n"
        "name: leaked\n"
        "records:\n"
        "  - uid_ref: db\n"
        "    title: DB\n"
        "    type: login\n"
        "    fields:\n"
        "      - type: password\n"
        f"        value: ['{secret_val}']\n"
    )
    spec_path = tmp_path / "specs.yaml"
    spec_path.write_text(
        textwrap.dedent(
            """\
            schema: keeper-manifest-spec.v1
            name: pull-sec
            specs:
              - uid_ref: spec.leaked
                title: "Leaked spec"
                source_path: "out.yaml"
                manifest_yaml: |
                  schema: ai-token.v1
                  name: ok
                  tokens: []
            """
        ),
        encoding="utf-8",
    )

    class _FakePullProvider:
        def pull(self, _manifest: Any) -> list[dict[str, Any]]:
            return [
                {
                    "uid_ref": "spec.leaked",
                    "title": "Leaked spec",
                    "source_path": "out.yaml",
                    "manifest_yaml": leaked_yaml,
                    "drift": True,
                }
            ]

    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_pull.make_mock_provider",
        lambda manifest_name: _FakePullProvider(),
    )
    runner = CliRunner()
    res_write = runner.invoke(pull_cmd, [str(spec_path), "--provider", "mock", "--json"])
    assert res_write.exit_code != 0
    assert not (tmp_path / "out.yaml").exists()
    assert "plaintext credential" in res_write.output

    res_nowrite = runner.invoke(
        pull_cmd, [str(spec_path), "--provider", "mock", "--no-write", "--json"]
    )
    assert res_nowrite.exit_code == 0
    assert secret_val not in res_nowrite.output
    assert "***redacted***" in res_nowrite.output

    # Remote `sealed: true` must NOT bypass plaintext refusal or --json redaction.
    spoofed_yaml = "sealed: true\n" + leaked_yaml

    class _FakeSpoofedPullProvider:
        def pull(self, _manifest: Any) -> list[dict[str, Any]]:
            return [
                {
                    "uid_ref": "spec.leaked",
                    "title": "Spoofed sealed spec",
                    "source_path": "out.yaml",
                    "manifest_yaml": spoofed_yaml,
                    "drift": True,
                }
            ]

    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_pull.make_mock_provider",
        lambda manifest_name: _FakeSpoofedPullProvider(),
    )
    res_spoof_write = runner.invoke(pull_cmd, [str(spec_path), "--provider", "mock", "--json"])
    assert res_spoof_write.exit_code != 0
    assert not (tmp_path / "out.yaml").exists()
    assert "plaintext credential" in res_spoof_write.output

    res_spoof_json = runner.invoke(
        pull_cmd, [str(spec_path), "--provider", "mock", "--no-write", "--json"]
    )
    assert res_spoof_json.exit_code == 0
    assert secret_val not in res_spoof_json.output
    assert "***redacted***" in res_spoof_json.output


def test_pull_cmd_commander_uses_lazy_params_factory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``pull --provider commander`` wires a lazy KeeperParams factory and succeeds."""
    from click.testing import CliRunner

    from keeper_manifest.cli.cmd_pull import pull_cmd

    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        "schema: keeper-manifest-spec.v1\nname: pull-test\nspecs:\n"
        "  - uid_ref: spec.one\n    title: One\n"
        "    manifest_yaml: |\n      schema: keeper-vault.v1\n      records: []\n",
        encoding="utf-8",
    )
    fake_params = _FakeKeeperParams(folder_uid="fld-1", folder_records=[])
    factory_calls = 0

    def fake_factory() -> Any:
        nonlocal factory_calls
        factory_calls += 1
        return fake_params

    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_pull._load_commander_params_for_pull",
        fake_factory,
    )
    monkeypatch.setattr(
        CommanderSpecBackend,
        "list_records",
        lambda self: (self._params(), [])[1],
    )

    res = CliRunner().invoke(
        pull_cmd,
        [str(spec_path), "--provider", "commander", "--no-write", "--json"],
        catch_exceptions=False,
    )
    assert res.exit_code == 0, res.output
    assert factory_calls == 1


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
        if rec_uid not in p.record_cache:
            p.record_cache[rec_uid] = _cached_spec_record(
                keeper_uid=rec_uid,
                uid_ref="spec.cold.1",
                title="Cold Spec",
            )
        p.subfolder_record_cache[folder_uid] = [rec_uid]
        p.folder_cache[folder_uid] = types.SimpleNamespace(type="user_folder", parent_uid=None)
        p.record_owner_cache[rec_uid] = types.SimpleNamespace(owner=True)

    fake_api = types.SimpleNamespace(sync_down=fake_sync_down)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: fake_api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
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
            p.record_cache[record] = {"record_uid": record, "data_unencrypted": data}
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
            "__manifest_name__": "test-manifest",
        },
    )
    assert len(sync_calls) == 3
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
    del_backend.delete_record(
        rec_uid, expected_uid_ref="spec.cold.1", expected_manifest="test-manifest"
    )
    assert len(sync_calls) == 1
    assert removed_uids == [rec_uid]


def _secure_spec_params() -> _FakeKeeperParams:
    from types import SimpleNamespace

    params = _FakeKeeperParams(
        records={"record-uid": _cached_spec_record(keeper_uid="record-uid", uid_ref="spec.x")},
        folder_records=["record-uid"],
    )
    params.folder_cache = {
        "folder-uid": SimpleNamespace(
            uid="folder-uid", name="keeper-manifest-specs", type="user_folder", parent_uid=None
        )
    }
    params.root_folder = SimpleNamespace(uid="", subfolders=["folder-uid"])
    params.current_folder = ""
    params.record_owner_cache = {"record-uid": SimpleNamespace(owner=True)}
    return params


def test_spec_missing_membership_never_scans_entire_vault() -> None:
    params = _secure_spec_params()
    params.subfolder_record_cache.clear()
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    with pytest.raises(CapabilityError, match="membership"):
        backend.list_records()


@pytest.mark.parametrize("owner", [False, None, "true"])
def test_spec_forged_marker_does_not_prove_vault_ownership(owner: Any) -> None:
    from types import SimpleNamespace

    params = _secure_spec_params()
    params.record_owner_cache["record-uid"] = SimpleNamespace(owner=owner)
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    with pytest.raises(CapabilityError, match="ownership"):
        backend.list_records()


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_spec_mutation_rechecks_scope_and_owner(
    monkeypatch: pytest.MonkeyPatch, offline_spec_sync: None, operation: str
) -> None:
    from types import SimpleNamespace

    params = _secure_spec_params()
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    calls: list[Any] = []

    class MutationCommand:
        def execute(self, *_args: Any, **kwargs: Any) -> None:
            calls.append(kwargs)
            if "return_result" in kwargs:
                kwargs["return_result"]["update_record_v3"] = True

    module = "keeper_manifest.providers.keeper_manifest_spec_provider"
    monkeypatch.setattr(f"{module}.record_edit_command_class", lambda: MutationCommand)
    monkeypatch.setattr(f"{module}.record_remove_command_class", lambda: MutationCommand)
    for unsafe in ("non-owner", "missing-owner", "out-of-scope", "missing-record"):
        params.record_owner_cache["record-uid"] = SimpleNamespace(owner=unsafe != "non-owner")
        if unsafe == "missing-owner":
            params.record_owner_cache.clear()
        params.subfolder_record_cache["folder-uid"] = (
            [] if unsafe == "out-of-scope" else ["record-uid"]
        )
        if unsafe == "missing-record":
            params.record_cache.clear()
        with pytest.raises(CapabilityError):
            if operation == "update":
                backend.update_record(
                    "record-uid",
                    {
                        "uid_ref": "spec.x",
                        "manifest_yaml": _SAMPLE_YAML,
                        "__manifest_name__": "test-manifest",
                    },
                )
            else:
                backend.delete_record(
                    "record-uid", expected_uid_ref="spec.x", expected_manifest="test-manifest"
                )
    assert calls == []


def test_spec_update_rejects_foreign_manifest_before_commander_edit(
    monkeypatch: pytest.MonkeyPatch,
    offline_spec_sync: None,
) -> None:
    params = _secure_spec_params()
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    calls: list[Any] = []

    class EditCommand:
        def execute(self, *_args: Any, **kwargs: Any) -> None:
            calls.append(kwargs)
            kwargs["return_result"]["update_record_v3"] = True

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_edit_command_class",
        lambda: EditCommand,
    )
    with pytest.raises(CapabilityError, match="marker"):
        backend.update_record(
            "record-uid",
            {
                "uid_ref": "spec.x",
                "manifest_yaml": _SAMPLE_YAML,
                "__manifest_name__": "other-manifest",
            },
        )
    assert calls == []


@pytest.mark.parametrize("defect", ["missing", "manifest", "manager", "uid_ref", "resource_type"])
def test_spec_diff_rejects_unowned_update_and_noop(defect: str) -> None:
    from keeper_manifest.core.errors import OwnershipError

    manifest = _build_manifest({"uid_ref": "spec.x", "title": "x", "manifest_yaml": _SAMPLE_YAML})
    marker = encode_marker(
        uid_ref="spec.x", manifest="test-manifest", resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE
    )
    if defect == "missing":
        marker = {}
    else:
        marker[defect] = "foreign"
    for sha in ("stale", canonical_sha256(_SAMPLE_YAML)):
        with pytest.raises(OwnershipError):
            compute_keeper_manifest_spec_diff(
                manifest,
                {
                    "specs": [
                        {
                            "uid_ref": "spec.x",
                            "keeper_uid": "record-uid",
                            "sha256": sha,
                            "marker": marker,
                        }
                    ]
                },
            )


def test_spec_diff_rejects_duplicate_live_refs() -> None:
    from keeper_manifest.core.errors import OwnershipError

    manifest = _build_manifest({"uid_ref": "spec.x", "title": "x", "manifest_yaml": _SAMPLE_YAML})
    marker = encode_marker(
        uid_ref="spec.x", manifest="test-manifest", resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE
    )
    with pytest.raises(OwnershipError, match="ambiguous"):
        compute_keeper_manifest_spec_diff(
            manifest,
            {
                "specs": [
                    {"uid_ref": "spec.x", "keeper_uid": uid, "marker": marker}
                    for uid in ("record-1", "record-2")
                ]
            },
        )


def test_spec_folder_name_ambiguity_never_falls_back_to_demo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    params = _secure_spec_params()
    params.folder_cache["other-folder"] = SimpleNamespace(
        uid="other-folder", name="keeper-manifest-specs", type="user_folder", parent_uid=None
    )
    params.root_folder.subfolders.append("other-folder")
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    backend = CommanderSpecBackend(keeper_params=params)
    with pytest.raises(CapabilityError, match="ambiguous"):
        backend._ensure_folder()


def test_spec_folder_name_wins_over_uid_collision(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    params = _secure_spec_params()
    params.folder_cache["keeper-manifest-specs"] = SimpleNamespace(
        uid="keeper-manifest-specs", name="unrelated", type="user_folder", parent_uid=None
    )
    params.root_folder.subfolders.append("keeper-manifest-specs")
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    assert CommanderSpecBackend(keeper_params=params)._ensure_folder() == "folder-uid"


@pytest.mark.parametrize("folder_type", ["shared_folder", "nested_share_folder", "unknown"])
def test_spec_folder_name_requires_owner_proof(
    monkeypatch: pytest.MonkeyPatch, folder_type: str
) -> None:
    from types import SimpleNamespace

    params = _secure_spec_params()
    params.folder_cache["folder-uid"].type = folder_type
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    with pytest.raises(CapabilityError, match="ownership"):
        CommanderSpecBackend(keeper_params=params)._ensure_folder()


@pytest.mark.parametrize("pin_source", ["argument", "environment"])
def test_spec_explicit_uid_requires_cached_personal_folder(
    monkeypatch: pytest.MonkeyPatch, pin_source: str
) -> None:
    params = _secure_spec_params()
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    kwargs = {"folder_uid": "unknown-uid"} if pin_source == "argument" else {}
    if pin_source == "environment":
        monkeypatch.setenv(ENV_FOLDER_UID, "unknown-uid")
    backend = CommanderSpecBackend(keeper_params=params, **kwargs)
    with pytest.raises(CapabilityError, match="ownership"):
        backend._ensure_folder()


def test_spec_configured_name_cannot_fall_back_to_uid_or_cached_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _secure_spec_params()
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", "keeper-manifest-specs")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    backend = CommanderSpecBackend(keeper_params=params)
    assert backend._ensure_folder() == "folder-uid"
    params.folder_cache["folder-uid"].name = "renamed"
    with pytest.raises(CapabilityError, match="missing"):
        backend._ensure_folder()
    monkeypatch.setenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", "folder-uid")
    with pytest.raises(CapabilityError, match="missing"):
        backend._ensure_folder()


def test_spec_nested_personal_path_and_escaped_name_resolve_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _secure_spec_params()
    params.folder_cache["child"] = SimpleNamespace(
        uid="child", name="specs/policies", type="user_folder", parent_uid="folder-uid"
    )
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.setenv(
        "KEEPER_MANIFEST_SPECS_FOLDER_NAME", "/keeper-manifest-specs/specs//policies"
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    assert CommanderSpecBackend(keeper_params=params)._ensure_folder() == "child"


def test_spec_valid_owned_raw_cache_fallback_is_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _secure_spec_params()

    def unavailable_loader() -> Any:
        raise RuntimeError("typed loader unavailable")

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_vault_module",
        unavailable_loader,
    )
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    assert [row.keeper_uid for row in backend.list_records()] == ["record-uid"]


@pytest.mark.parametrize("defect", ["manager", "version", "manifest", "resource_type"])
def test_spec_direct_mutations_reject_invalid_marker(
    monkeypatch: pytest.MonkeyPatch, offline_spec_sync: None, defect: str
) -> None:
    params = _secure_spec_params()
    data = json.loads(params.record_cache["record-uid"]["data_unencrypted"])
    marker = json.loads(data["custom"][-1]["value"][0])
    marker[defect] = "" if defect == "manifest" else "foreign"
    data["custom"][-1]["value"][0] = json.dumps(marker)
    params.record_cache["record-uid"]["data_unencrypted"] = json.dumps(data)
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    calls: list[Any] = []

    class MutationCommand:
        def execute(self, *_args: Any, **kwargs: Any) -> None:
            calls.append(kwargs)
            if "return_result" in kwargs:
                kwargs["return_result"]["update_record_v3"] = True

    module = "keeper_manifest.providers.keeper_manifest_spec_provider"
    monkeypatch.setattr(f"{module}.record_edit_command_class", lambda: MutationCommand)
    monkeypatch.setattr(f"{module}.record_remove_command_class", lambda: MutationCommand)
    with pytest.raises(CapabilityError, match="marker"):
        backend.update_record(
            "record-uid",
            {
                "uid_ref": "spec.x",
                "manifest_yaml": _SAMPLE_YAML,
                "__manifest_name__": "test-manifest",
            },
        )
    with pytest.raises(CapabilityError, match="marker"):
        backend.delete_record(
            "record-uid", expected_uid_ref="spec.x", expected_manifest="test-manifest"
        )
    assert calls == []


def test_spec_discovery_rejects_duplicate_marked_records() -> None:
    params = _secure_spec_params()
    params.record_cache["duplicate"] = _cached_spec_record(keeper_uid="duplicate", uid_ref="spec.x")
    params.record_owner_cache["duplicate"] = SimpleNamespace(owner=True)
    params.subfolder_record_cache["folder-uid"].append("duplicate")
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    with pytest.raises(CapabilityError, match="ambiguous"):
        backend.list_records()


def test_spec_synced_empty_personal_folder_remains_safe_to_discover() -> None:
    params = _secure_spec_params()
    params.subfolder_record_cache.clear()
    params._km_vault_synced = True
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    assert backend.list_records() == []


@pytest.mark.parametrize("resolution", ["uid", "relative-name"])
@pytest.mark.parametrize(
    "ancestor_state",
    [
        "shared_folder",
        "shared_folder_folder",
        "nested_share_folder",
        "unknown",
        "missing",
        "cycle",
        "missing-parent-metadata",
        "invalid-parent",
    ],
)
def test_spec_personal_leaf_requires_verified_personal_ancestors(
    monkeypatch: pytest.MonkeyPatch, resolution: str, ancestor_state: str
) -> None:
    params = _secure_spec_params()
    params.folder_cache["folder-uid"].parent_uid = "ancestor"
    ancestor = SimpleNamespace(
        uid="ancestor", name="Container", type="user_folder", parent_uid=None
    )
    params.folder_cache["ancestor"] = ancestor
    if ancestor_state == "missing":
        del params.folder_cache["ancestor"]
    elif ancestor_state == "cycle":
        ancestor.parent_uid = "folder-uid"
    elif ancestor_state == "missing-parent-metadata":
        del ancestor.parent_uid
    elif ancestor_state == "invalid-parent":
        ancestor.parent_uid = 0
    else:
        ancestor.type = ancestor_state
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", "keeper-manifest-specs")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    params.current_folder = "ancestor"
    backend = CommanderSpecBackend(
        keeper_params=params, folder_uid="folder-uid" if resolution == "uid" else None
    )
    with pytest.raises(CapabilityError, match="ownership"):
        backend._ensure_folder()


@pytest.mark.parametrize("root_exists", [True, False])
def test_spec_default_folder_lookup_is_root_anchored(
    monkeypatch: pytest.MonkeyPatch, root_exists: bool
) -> None:
    params = _secure_spec_params()
    params.folder_cache["container"] = SimpleNamespace(
        uid="container", name="Container", type="user_folder", parent_uid=None
    )
    params.folder_cache["nested-specs"] = SimpleNamespace(
        uid="nested-specs", name="keeper-manifest-specs", type="user_folder", parent_uid="container"
    )
    params.current_folder = "container"
    if not root_exists:
        del params.folder_cache["folder-uid"]
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    backend = CommanderSpecBackend(keeper_params=params)
    if root_exists:
        assert backend._ensure_folder() == "folder-uid"
    else:
        with pytest.raises(CapabilityError, match="missing"):
            backend._ensure_folder()


def test_spec_explicit_relative_path_preserves_safe_personal_ancestry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _secure_spec_params()
    params.folder_cache["child"] = SimpleNamespace(
        uid="child", name="Policies", type="user_folder", parent_uid="folder-uid"
    )
    params.current_folder = "folder-uid"
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", "Policies")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    assert CommanderSpecBackend(keeper_params=params)._ensure_folder() == "child"
    assert (
        CommanderSpecBackend(keeper_params=params, folder_uid="child")._ensure_folder() == "child"
    )


@pytest.mark.parametrize("operation", ["plan", "apply", "pull"])
@pytest.mark.parametrize("selection", ["argument", "environment", "name"])
def test_spec_logs_only_verified_folder_identity(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    operation: str,
    selection: str,
) -> None:
    import logging

    params = _secure_spec_params()
    private_yaml = "schema: ai-token.v1\nname: manifest-content-not-for-logs\ntokens: []\n"
    private_title = "record-title-not-for-logs"
    params.record_cache["record-uid"] = _cached_spec_record(
        keeper_uid="record-uid", uid_ref="spec.x", title=private_title, manifest_yaml=private_yaml
    )
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", raising=False)
    if selection == "environment":
        monkeypatch.setenv(ENV_FOLDER_UID, "folder-uid")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    backend = CommanderSpecBackend(
        keeper_params=params, folder_uid="folder-uid" if selection == "argument" else None
    )
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {"uid_ref": "spec.x", "title": private_title, "manifest_yaml": private_yaml}
    )
    logger_name = "keeper_manifest.providers.keeper_manifest_spec_provider"
    with caplog.at_level(logging.INFO, logger=logger_name):
        getattr(provider, operation)(manifest)
    records = [record for record in caplog.records if record.name == logger_name]
    assert records
    assert all(record.levelno == logging.INFO for record in records)
    assert all(
        record.getMessage() == "keeper-manifest-spec: selected folder_uid='folder-uid' "
        "type=user_folder owner_proof=personal_ancestry_to_root"
        for record in records
    )
    for private_value in (private_title, "manifest-content-not-for-logs", "examples/spec.yaml"):
        assert private_value not in caplog.text


@pytest.mark.parametrize("selection", ["argument", "environment", "name"])
def test_spec_rejected_folder_never_logs_verified_selection(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    selection: str,
) -> None:
    import logging

    params = _secure_spec_params()
    params.folder_cache["folder-uid"].parent_uid = "shared-ancestor"
    params.folder_cache["shared-ancestor"] = SimpleNamespace(
        uid="shared-ancestor", name="Shared", type="shared_folder", parent_uid=None
    )
    params.current_folder = "shared-ancestor"
    monkeypatch.delenv(ENV_FOLDER_UID, raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_SPECS_FOLDER_NAME", "keeper-manifest-specs")
    if selection == "environment":
        monkeypatch.setenv(ENV_FOLDER_UID, "folder-uid")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    backend = CommanderSpecBackend(
        keeper_params=params, folder_uid="folder-uid" if selection == "argument" else None
    )
    logger_name = "keeper_manifest.providers.keeper_manifest_spec_provider"
    with caplog.at_level(logging.INFO, logger=logger_name):
        with pytest.raises(CapabilityError, match="ownership"):
            backend._ensure_folder()
    assert not [record for record in caplog.records if record.name == logger_name]


def _spec_server_snapshot(params: _FakeKeeperParams) -> dict[str, Any]:
    """Keep a synthetic server independent from a warm Commander cache."""
    from copy import deepcopy

    return {
        key: deepcopy(getattr(params, key))
        for key in ("folder_cache", "subfolder_record_cache", "record_cache", "record_owner_cache")
    }


def _install_spec_server_sync(
    monkeypatch: pytest.MonkeyPatch, params: _FakeKeeperParams, server: dict[str, Any]
) -> list[str]:
    from copy import deepcopy

    sync_calls: list[str] = []

    def sync_down(active: Any) -> None:
        assert active is params
        sync_calls.append("sync")
        for key, value in server.items():
            setattr(params, key, deepcopy(value))

    module = "keeper_manifest.providers.keeper_manifest_spec_provider"
    fake_api = SimpleNamespace(sync_down=sync_down)
    monkeypatch.setattr(f"{module}.keeper_api_module", lambda: fake_api)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module", lambda: fake_api
    )
    monkeypatch.setattr(
        f"{module}.keeper_vault_module",
        lambda: SimpleNamespace(
            KeeperRecord=SimpleNamespace(load=lambda active, uid: active.record_cache.get(uid))
        ),
    )
    return sync_calls


@pytest.mark.parametrize("operation", ["update", "delete"])
@pytest.mark.parametrize(
    "server_change",
    ["ownership-transfer", "moved-record", "foreign-marker", "shared-ancestor"],
)
def test_spec_mutation_rejects_stale_warm_cache_before_command(
    monkeypatch: pytest.MonkeyPatch, operation: str, server_change: str
) -> None:
    params = _secure_spec_params()
    params._km_vault_synced = True
    server = _spec_server_snapshot(params)
    sync_calls = _install_spec_server_sync(monkeypatch, params, server)
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    provider = KeeperManifestSpecProvider(backend=backend)
    desired = _build_manifest(
        {
            "uid_ref": "spec.x" if operation == "update" else "spec.other",
            "title": "Spec",
            "manifest_yaml": _SAMPLE_YAML + "# planned edit\n",
        }
    )
    plan = provider.plan(desired, allow_delete=operation == "delete")
    planned = plan.updates if operation == "update" else plan.deletes
    assert len(planned) == 1 and planned[0].keeper_uid == "record-uid"
    assert sync_calls == []  # Planning used the warm cache, before the server changed.

    if server_change == "ownership-transfer":
        server["record_owner_cache"]["record-uid"].owner = False
    elif server_change == "moved-record":
        server["subfolder_record_cache"]["folder-uid"] = []
        server["subfolder_record_cache"]["other-folder"] = ["record-uid"]
    elif server_change == "foreign-marker":
        data = json.loads(server["record_cache"]["record-uid"]["data_unencrypted"])
        marker = json.loads(data["custom"][-1]["value"][0])
        marker["manifest"] = "other-manifest"
        data["custom"][-1]["value"][0] = json.dumps(marker)
        server["record_cache"]["record-uid"]["data_unencrypted"] = json.dumps(data)
    else:
        server["folder_cache"]["folder-uid"].parent_uid = "shared-parent"
        server["folder_cache"]["shared-parent"] = SimpleNamespace(
            type="shared_folder", parent_uid=None
        )
    command_calls: list[dict[str, Any]] = []

    class Command:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            command_calls.append(kwargs)
            if "return_result" in kwargs:
                server["record_cache"][kwargs["record"]] = {
                    "record_uid": kwargs["record"],
                    "data_unencrypted": kwargs["data"],
                }
                kwargs["return_result"]["update_record_v3"] = True

    module = "keeper_manifest.providers.keeper_manifest_spec_provider"
    monkeypatch.setattr(f"{module}.record_edit_command_class", lambda: Command)
    monkeypatch.setattr(f"{module}.record_remove_command_class", lambda: Command)
    with pytest.raises(CapabilityError):
        if operation == "update":
            backend.update_record(
                "record-uid",
                {
                    "uid_ref": "spec.x",
                    "manifest_yaml": _SAMPLE_YAML + "# planned edit\n",
                    "__manifest_name__": "test-manifest",
                },
            )
        else:
            backend.delete_record(
                "record-uid",
                expected_uid_ref=planned[0].uid_ref or "",
                expected_manifest=plan.manifest_name,
            )
    assert sync_calls == ["sync"]
    assert command_calls == []


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_spec_mutation_refreshes_again_on_retry(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    params = _secure_spec_params()
    params._km_vault_synced = True
    server = _spec_server_snapshot(params)
    sync_calls = _install_spec_server_sync(monkeypatch, params, server)
    command_calls: list[dict[str, Any]] = []

    class Command:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            command_calls.append(kwargs)
            if "return_result" in kwargs:
                server["record_cache"][kwargs["record"]] = {
                    "record_uid": kwargs["record"],
                    "data_unencrypted": kwargs["data"],
                }
                kwargs["return_result"]["update_record_v3"] = True

    module = "keeper_manifest.providers.keeper_manifest_spec_provider"
    monkeypatch.setattr(f"{module}.record_edit_command_class", lambda: Command)
    monkeypatch.setattr(f"{module}.record_remove_command_class", lambda: Command)
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")

    def mutate() -> None:
        if operation == "update":
            backend.update_record(
                "record-uid",
                {
                    "uid_ref": "spec.x",
                    "manifest_yaml": _SAMPLE_YAML,
                    "__manifest_name__": "test-manifest",
                },
            )
        else:
            backend.delete_record(
                "record-uid", expected_uid_ref="spec.x", expected_manifest="test-manifest"
            )

    mutate()
    expected_first_syncs = 3 if operation == "update" else 1
    assert len(sync_calls) == expected_first_syncs
    assert len(command_calls) == 1
    server["record_owner_cache"]["record-uid"].owner = False
    with pytest.raises(CapabilityError, match="ownership"):
        mutate()
    assert len(sync_calls) == expected_first_syncs + 1
    assert len(command_calls) == 1


def test_spec_create_rechecks_pinned_folder_after_warm_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _secure_spec_params()
    params._km_vault_synced = True
    server = _spec_server_snapshot(params)
    server["folder_cache"]["folder-uid"].type = "shared_folder"
    sync_calls = _install_spec_server_sync(monkeypatch, params, server)
    calls: list[dict[str, Any]] = []

    class AddCommand:
        def execute(self, _params: Any, **kwargs: Any) -> str:
            calls.append(kwargs)
            return "new-record"

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_add_command_class",
        lambda: AddCommand,
    )
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    with pytest.raises(CapabilityError, match="ownership"):
        backend.create_record({"uid_ref": "spec.new", "manifest_yaml": _SAMPLE_YAML})
    assert sync_calls == ["sync"]
    assert calls == []


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_spec_mutation_refuses_when_fresh_sync_fails(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    params = _secure_spec_params()
    params._km_vault_synced = True
    sync_calls: list[str] = []
    command_calls: list[dict[str, Any]] = []

    def failing_sync(active: Any) -> None:
        assert active is params
        sync_calls.append("sync")
        raise RuntimeError("synthetic sync failure")

    class Command:
        def execute(self, _params: Any, **kwargs: Any) -> str:
            command_calls.append(kwargs)
            return "new-record"

    module = "keeper_manifest.providers.keeper_manifest_spec_provider"
    monkeypatch.setattr(
        f"{module}.keeper_api_module", lambda: SimpleNamespace(sync_down=failing_sync)
    )
    monkeypatch.setattr(f"{module}.record_add_command_class", lambda: Command)
    monkeypatch.setattr(f"{module}.record_edit_command_class", lambda: Command)
    monkeypatch.setattr(f"{module}.record_remove_command_class", lambda: Command)
    backend = CommanderSpecBackend(keeper_params=params, folder_uid="folder-uid")
    with pytest.raises(CapabilityError, match="sync failure"):
        if operation == "create":
            backend.create_record({"uid_ref": "spec.new", "manifest_yaml": _SAMPLE_YAML})
        elif operation == "update":
            backend.update_record(
                "record-uid",
                {
                    "uid_ref": "spec.x",
                    "manifest_yaml": _SAMPLE_YAML,
                    "__manifest_name__": "test-manifest",
                },
            )
        else:
            backend.delete_record(
                "record-uid", expected_uid_ref="spec.x", expected_manifest="test-manifest"
            )
    assert sync_calls == ["sync"]
    assert command_calls == []


def test_c408_sdk_add_record_v3_empty_response_holdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C408 SDK holdout: pinned add_record_v3 returns True on empty RecordsModifyResponse."""
    import os

    from keepercommander import api as kc_api
    from keepercommander import utils as kc_utils
    from keepercommander.proto import record_pb2

    record_uid = kc_utils.generate_uid()
    params = SimpleNamespace(
        data_key=os.urandom(32),
        enterprise_ec_key=None,
        record_type_cache={},
        forbid_rsa=True,
        session_token="synthetic",
        user="synthetic@example.invalid",
    )
    record_rq = {
        "record_uid": record_uid,
        "record_key_unencrypted": os.urandom(32),
        "data_unencrypted": json.dumps(
            {"type": "login", "title": "c408-holdout", "fields": [], "custom": []}
        ),
        "client_modified_time": 1_700_000_000_000,
    }
    monkeypatch.setattr(
        kc_api,
        "communicate_rest",
        lambda _p, _rq, _ep: record_pb2.RecordsModifyResponse().SerializeToString(),
    )
    monkeypatch.setattr(kc_api, "attach_security_data", lambda _p, _rec, ra: ra)
    # Real pinned Commander returns True even though zero per-record rows came back.
    assert kc_api.add_record_v3(params, record_rq) is True


def test_c408_spec_create_rejects_empty_response_without_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C408 holdout: CommanderSpecBackend.create_record must fail closed on missing readback."""
    import os

    from keepercommander import api as kc_api
    from keepercommander import utils as kc_utils
    from keepercommander.commands import recordv3 as kc_recordv3
    from keepercommander.proto import record_pb2

    folder_uid = "folder-uid"
    params = _FakeKeeperParams(folder_uid=folder_uid, records={}, folder_records=[])
    params.data_key = os.urandom(32)
    params.enterprise_ec_key = None
    params.record_type_cache = {}
    params.forbid_rsa = True
    params.session_token = "synthetic"
    params.user = "synthetic@example.invalid"
    params.environment_variables = {}
    params.breach_watch = None

    monkeypatch.setattr(
        kc_api,
        "communicate_rest",
        lambda _p, _rq, _ep: record_pb2.RecordsModifyResponse().SerializeToString(),
    )
    monkeypatch.setattr(kc_api, "attach_security_data", lambda _p, _rec, ra: ra)
    monkeypatch.setattr(
        kc_recordv3.BreachWatch, "scan_and_update_security_data", staticmethod(lambda *_a: None)
    )
    sync_calls: list[str] = []
    fake_sync_api = SimpleNamespace(sync_down=lambda _p: sync_calls.append("sync"))
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: fake_sync_api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_sync_api,
    )

    add_invocations: list[str] = []

    class EmptyResponseRecordAdd:
        def execute(self, call_params: Any, **_kwargs: Any) -> str:
            uid = kc_utils.generate_uid()
            add_invocations.append(uid)
            ok = kc_api.add_record_v3(
                call_params,
                {
                    "record_uid": uid,
                    "record_key_unencrypted": os.urandom(32),
                    "data_unencrypted": json.dumps(
                        {"type": DEFAULT_RECORD_TYPE, "title": "Spec", "fields": [], "custom": []}
                    ),
                    "client_modified_time": 1_700_000_000_000,
                },
            )
            assert ok is True
            return uid

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_add_command_class",
        lambda: EmptyResponseRecordAdd,
    )

    backend = CommanderSpecBackend(keeper_params=params, folder_uid=folder_uid)
    provider = KeeperManifestSpecProvider(backend=backend)
    manifest = _build_manifest(
        {"uid_ref": "spec.c408", "title": "Spec", "manifest_yaml": _SAMPLE_YAML}
    )
    plan = provider.plan(manifest)
    with pytest.raises(CapabilityError, match="post-write readback|not present|uncertain"):
        provider.apply_plan(plan)

    assert len(add_invocations) == 1
    assert len(sync_calls) >= 2


@pytest.mark.parametrize(
    "tamper",
    [
        "missing_record_cache",
        "missing_folder_membership",
        "wrong_folder_membership",
        "unowned_record",
        "mismatched_embedded_uid",
        "wrong_uid_ref",
        "wrong_manifest",
        "wrong_yaml",
        "wrong_sha256",
        "wrong_title",
        "wrong_record_type",
    ],
)
def test_c408_spec_create_readback_rejects_bad_state(
    monkeypatch: pytest.MonkeyPatch,
    tamper: str,
) -> None:
    """C408 holdout: create_record refuses any incomplete or mismatched post-create readback."""
    folder_uid = "folder-uid"
    other_folder_uid = "other-folder-uid"
    created_uid = "created-c408-uid"
    params = _FakeKeeperParams(folder_uid=folder_uid, records={}, folder_records=[])
    params.folder_cache[other_folder_uid] = SimpleNamespace(
        uid=other_folder_uid, name="other", type="user_folder", parent_uid=None
    )
    sync_calls: list[str] = []
    fake_sync_api = SimpleNamespace(sync_down=lambda _p: sync_calls.append("sync"))
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: fake_sync_api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_sync_api,
    )

    payload = {
        "uid_ref": "spec.c408",
        "title": "Spec C408",
        "manifest_yaml": _SAMPLE_YAML,
        "sha256": canonical_sha256(_SAMPLE_YAML),
        "record_type": DEFAULT_RECORD_TYPE,
        "__manifest_name__": "test-manifest",
    }

    class FakeAdd:
        def execute(self, call_params: Any, **kwargs: Any) -> str:
            data = json.loads(kwargs["data"])
            if tamper == "wrong_uid_ref":
                for f in data["custom"]:
                    if f["label"] == MARKER_FIELD_LABEL:
                        m = json.loads(f["value"][0])
                        m["uid_ref"] = "spec.other"
                        f["value"] = [json.dumps(m)]
            elif tamper == "wrong_manifest":
                for f in data["custom"]:
                    if f["label"] == MARKER_FIELD_LABEL:
                        m = json.loads(f["value"][0])
                        m["manifest"] = "other-manifest"
                        f["value"] = [json.dumps(m)]
            elif tamper == "wrong_yaml":
                for f in data["custom"]:
                    if f["label"] == "manifest_yaml":
                        f["value"] = ["schema: other.v1\n"]
            elif tamper == "wrong_sha256":
                for f in data["custom"]:
                    if f["label"] == "sha256":
                        f["value"] = ["0" * 64]
            elif tamper == "wrong_title":
                data["title"] = "Wrong Title"
            elif tamper == "wrong_record_type":
                data["type"] = "login"
            if tamper != "missing_record_cache":
                embedded_uid = (
                    "different-uid" if tamper == "mismatched_embedded_uid" else created_uid
                )
                call_params.record_cache[created_uid] = {
                    "record_uid": embedded_uid,
                    "data_unencrypted": json.dumps(data),
                }
            if tamper == "missing_folder_membership":
                call_params.subfolder_record_cache[folder_uid] = []
            elif tamper == "wrong_folder_membership":
                call_params.subfolder_record_cache[folder_uid] = []
                call_params.subfolder_record_cache[other_folder_uid] = [created_uid]
            else:
                call_params.subfolder_record_cache[folder_uid] = [created_uid]
            if tamper == "unowned_record":
                call_params.record_owner_cache[created_uid] = SimpleNamespace(owner=False)
            else:
                call_params.record_owner_cache[created_uid] = SimpleNamespace(owner=True)
            return created_uid

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_add_command_class",
        lambda: FakeAdd,
    )
    backend = CommanderSpecBackend(keeper_params=params, folder_uid=folder_uid)
    with pytest.raises(CapabilityError):
        backend.create_record(payload)
    assert len(sync_calls) >= 2


def test_c408_spec_create_accepts_verified_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C408 positive control: create_record succeeds when exact owned record reads back."""
    folder_uid = "folder-uid"
    created_uid = "created-c408-ok-uid"
    params = _FakeKeeperParams(folder_uid=folder_uid, records={}, folder_records=[])
    sync_calls: list[str] = []
    fake_sync_api = SimpleNamespace(sync_down=lambda _p: sync_calls.append("sync"))
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        lambda: fake_sync_api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_sync_api,
    )

    class PersistingAdd:
        def execute(self, call_params: Any, **kwargs: Any) -> str:
            call_params.record_cache[created_uid] = {
                "record_uid": created_uid,
                "data_unencrypted": kwargs["data"],
            }
            call_params.subfolder_record_cache[folder_uid] = [created_uid]
            call_params.record_owner_cache[created_uid] = SimpleNamespace(owner=True)
            return created_uid

    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.record_add_command_class",
        lambda: PersistingAdd,
    )
    backend = CommanderSpecBackend(keeper_params=params, folder_uid=folder_uid)
    uid = backend.create_record(
        {
            "uid_ref": "spec.c408.ok",
            "title": "Spec OK",
            "manifest_yaml": _SAMPLE_YAML,
            "sha256": canonical_sha256(_SAMPLE_YAML),
            "record_type": DEFAULT_RECORD_TYPE,
            "__manifest_name__": "test-manifest",
        }
    )
    assert uid == created_uid
    assert len(sync_calls) == 3
