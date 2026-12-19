"""Offline 2-user adversarial vault contract suite.

Exercises real Commander cache structures (``KeeperParams``, ``UserFolderNode``,
``SharedFolderNode``, ``RootFolderNode``, ``RecordOwner``, ``folder_cache``,
``shared_folder_cache``, ``record_owner_cache``, ``subfolder_record_cache``)
without monkeypatching ``_resolve_folder_uid_by_path``.

Adversarial classes covered across vault, spec, KSM, sidecar, and PAM paths:
  (a) inbound shared folder with colliding name (``keeper-manifest``) owned by
      another account;
  (b) duplicate folder, KSM application, sidecar, and record names;
  (c) foreign-owned record carrying a forged manifest ownership marker.
"""

from __future__ import annotations

import json
from base64 import urlsafe_b64encode
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import KeeperParams, RecordOwner
from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

from keeper_manifest.core.diff import ChangeKind, CollisionError
from keeper_manifest.core.errors import (
    CapabilityError,
    OwnershipError,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_models import VaultManifestV1
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_scaffold_shared_folder,
)
from keeper_manifest.providers._commander_handlers import (
    _ksm_helpers,
    _vault_folders,
)
from keeper_manifest.providers._commander_handlers._ksm_discover import _KsmDiscoverMixin
from keeper_manifest.providers._commander_handlers._ksm_helpers import _ksm_select_owned_sidecar
from keeper_manifest.providers._commander_handlers._sharing_discover import _SharingDiscoverMixin
from keeper_manifest.providers._commander_handlers._vault_folders import (
    FolderNameAmbiguousError,
    FolderNotOwnedError,
    _VaultFoldersMixin,
)
from keeper_manifest.providers._commander_handlers._vault_records import _VaultRecordsMixin
from keeper_manifest.providers.keeper_manifest_spec_provider import CommanderSpecBackend

_VICTIM_BYTES = b"victim-account-1"
_ATTACKER_BYTES = b"attacker-acct-02"
_VICTIM_UID = urlsafe_b64encode(_VICTIM_BYTES).rstrip(b"=").decode()
_ATTACKER_UID = urlsafe_b64encode(_ATTACKER_BYTES).rstrip(b"=").decode()


def _make_params() -> KeeperParams:
    params = KeeperParams()
    params.user = "victim@example.test"
    params.account_uid_bytes = _VICTIM_BYTES
    root = RootFolderNode()
    root.uid = ""
    root.type = "/"
    root.subfolders = []
    params.root_folder = root
    params.folder_cache = {}
    params.shared_folder_cache = {}
    params.record_cache = {}
    params.record_owner_cache = {}
    params.subfolder_record_cache = {}
    return params


def _add_user_folder(
    params: KeeperParams, uid: str, name: str, parent_uid: str = ""
) -> UserFolderNode:
    node = UserFolderNode()
    node.uid = uid
    node.name = name
    node.type = "user_folder"
    node.parent_uid = parent_uid or None
    node.subfolders = []
    params.folder_cache[uid] = node
    params.subfolder_record_cache.setdefault(uid, set())
    if not parent_uid:
        params.root_folder.subfolders.append(uid)
    else:
        params.folder_cache[parent_uid].subfolders.append(uid)
    return node


def _add_shared_folder(
    params: KeeperParams,
    uid: str,
    name: str,
    *,
    owner_uid: str,
    parent_uid: str = "",
    record_uids: list[str] | None = None,
) -> SharedFolderNode:
    node = SharedFolderNode()
    node.uid = uid
    node.name = name
    node.type = "shared_folder"
    node.parent_uid = parent_uid or None
    node.subfolders = []
    params.folder_cache[uid] = node
    params.subfolder_record_cache.setdefault(uid, set(record_uids or ()))
    params.shared_folder_cache[uid] = {
        "shared_folder_uid": uid,
        "name_unencrypted": name,
        "owner_account_uid": owner_uid,
        "users": [{"username": params.user, "manage_records": True, "manage_users": True}],
        "teams": [],
        "records": [{"record_uid": r} for r in (record_uids or ())],
    }
    if not parent_uid:
        params.root_folder.subfolders.append(uid)
    else:
        params.folder_cache[parent_uid].subfolders.append(uid)
    return node


def _noop_sync_api() -> Any:
    return SimpleNamespace(sync_down=lambda _params: None)


# ---------------------------------------------------------------------------
# (a) Inbound shared folder with colliding name owned by another account
# ---------------------------------------------------------------------------


def test_vault_refuses_inbound_foreign_shared_folder_named_keeper_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _make_params()
    _add_shared_folder(params, "SF_FOREIGN_00000000001", "keeper-manifest", owner_uid=_ATTACKER_UID)
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    monkeypatch.setattr(_vault_folders, "keeper_api_module", _noop_sync_api)

    handler = _VaultFoldersMixin()
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()

    with pytest.raises(FolderNotOwnedError, match="shared folder"):
        handler.resolve_folder_uid_by_path("keeper-manifest")


def test_spec_refuses_inbound_foreign_shared_folder_named_keeper_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _make_params()
    _add_shared_folder(params, "SF_FOREIGN_00000000002", "keeper-manifest", owner_uid=_ATTACKER_UID)
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        _noop_sync_api,
    )

    backend = CommanderSpecBackend(keeper_params=params, folder_uid=None)
    monkeypatch.setattr(backend, "_ensure_commander", lambda: None)

    with pytest.raises(CapabilityError):
        backend._resolve_folder_uid_by_path("keeper-manifest")


@pytest.mark.parametrize("allow_shared_members", [False, True])
def test_pam_refuses_inbound_foreign_shared_folder_even_with_manage_permission(
    allow_shared_members: bool,
) -> None:
    params = _make_params()
    _add_shared_folder(params, "SF_FOREIGN_00000000003", "keeper-manifest", owner_uid=_ATTACKER_UID)

    with pytest.raises(OwnershipError, match="foreign"):
        _assert_pam_scaffold_shared_folder(
            params,
            "SF_FOREIGN_00000000003",
            owner_uids={"SF_FOREIGN_00000000003": _ATTACKER_UID},
            allow_shared_members=allow_shared_members,
        )


def test_pam_scaffold_also_refuses_unproven_owner_uids() -> None:
    params = _make_params()
    _add_shared_folder(params, "SF_UNKNOWN_00000000001", "keeper-manifest", owner_uid=_VICTIM_UID)

    # Cached owner_account_uid claims victim, but authoritative server map disagrees.
    with pytest.raises(OwnershipError):
        _assert_pam_scaffold_shared_folder(
            params,
            "SF_UNKNOWN_00000000001",
            owner_uids={"SF_UNKNOWN_00000000001": _ATTACKER_UID},
            allow_shared_members=True,
        )


# ---------------------------------------------------------------------------
# (b) Duplicate folder, KSM app, sidecar, and record names
# ---------------------------------------------------------------------------


def test_vault_refuses_duplicate_root_folder_names(monkeypatch: pytest.MonkeyPatch) -> None:
    params = _make_params()
    _add_user_folder(params, "UF_ONE_000000000000001", "keeper-manifest")
    _add_user_folder(params, "UF_TWO_000000000000002", "keeper-manifest")
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    monkeypatch.setattr(_vault_folders, "keeper_api_module", _noop_sync_api)

    handler = _VaultFoldersMixin()
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()

    with pytest.raises(FolderNameAmbiguousError, match="2 folders named"):
        handler.resolve_folder_uid_by_path("keeper-manifest")


def test_spec_refuses_duplicate_root_folder_names(monkeypatch: pytest.MonkeyPatch) -> None:
    params = _make_params()
    _add_user_folder(params, "UF_ONE_000000000000003", "keeper-manifest")
    _add_user_folder(params, "UF_TWO_000000000000004", "keeper-manifest")
    monkeypatch.setattr(
        "keeper_manifest.providers.keeper_manifest_spec_provider.keeper_api_module",
        _noop_sync_api,
    )

    backend = CommanderSpecBackend(keeper_params=params, folder_uid=None)
    monkeypatch.setattr(backend, "_ensure_commander", lambda: None)

    with pytest.raises(CapabilityError, match="ambiguous"):
        backend._resolve_folder_uid_by_path("keeper-manifest")


def test_ksm_discover_refuses_duplicate_app_names() -> None:
    class _FakeKsmDiscover(_KsmDiscoverMixin):
        def _ksm_desired_indexes(self) -> dict[str, Any]:
            return {}

        def _app_rows(self) -> list[dict[str, str]]:
            return [
                {"app_uid": "APP_UID_00000000000001", "app_title": "shared-app"},
                {"app_uid": "APP_UID_00000000000002", "app_title": "Shared-App"},
            ]

    with pytest.raises(CapabilityError, match="ambiguous KSM application name"):
        _FakeKsmDiscover()._discover_ksm_state_inner()


def test_ksm_sidecar_refuses_duplicate_titles() -> None:
    params = _make_params()
    title = _ksm_helpers._ksm_sidecar_title("demo-manifest")
    for uid in ("SC_ONE_000000000000001", "SC_TWO_000000000000002"):
        params.record_cache[uid] = {"data_unencrypted": json.dumps({"title": title})}
        params.record_owner_cache[uid] = RecordOwner(owner=True, account_uid=_VICTIM_UID)

    with pytest.raises(CapabilityError, match="sidecar title is ambiguous"):
        _ksm_select_owned_sidecar(params, "demo-manifest")


def test_vault_diff_refuses_duplicate_live_record_titles() -> None:
    manifest = VaultManifestV1.model_validate(
        {
            "schema": "keeper-vault.v1",
            "name": "adv-vault",
            "records": [{"uid_ref": "db.prod", "type": "login", "title": "Prod DB"}],
        }
    )
    live = [
        LiveRecord("REC_1", "Prod DB", "login", "UF_1", {"title": "Prod DB"}, owned=True),
        LiveRecord("REC_2", "Prod DB", "login", "UF_1", {"title": "Prod DB"}, owned=True),
    ]
    with pytest.raises(CollisionError):
        compute_vault_diff(manifest, live, manifest_name="adv-vault")


# ---------------------------------------------------------------------------
# (c) Foreign-owned record carrying a forged manifest ownership marker
# ---------------------------------------------------------------------------


def test_ksm_sidecar_refuses_foreign_owner_and_shared_sidecar() -> None:
    params = _make_params()
    title = _ksm_helpers._ksm_sidecar_title("demo-manifest")
    uid = "SC_FOREIGN_00000000001"
    params.record_cache[uid] = {"data_unencrypted": json.dumps({"title": title})}
    params.record_owner_cache[uid] = RecordOwner(owner=False, account_uid=_ATTACKER_UID)

    with pytest.raises(CapabilityError, match="ownership is unproven"):
        _ksm_select_owned_sidecar(params, "demo-manifest")

    # Even if RecordOwner reports True, a sidecar inside a shared folder is refused.
    params.record_owner_cache[uid] = RecordOwner(owner=True, account_uid=_VICTIM_UID)
    _add_shared_folder(
        params,
        "SF_SC_0000000000000001",
        "inbound-share",
        owner_uid=_ATTACKER_UID,
        record_uids=[uid],
    )
    with pytest.raises(CapabilityError, match="sidecar record is shared"):
        _ksm_select_owned_sidecar(params, "demo-manifest")


def test_vault_record_preflight_refuses_foreign_record_with_real_record_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _make_params()
    uid = "REC_FOREIGN_0000000001"
    params.record_cache[uid] = {"record_uid": uid}
    params.record_owner_cache[uid] = RecordOwner(owner=False, account_uid=_ATTACKER_UID)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        _noop_sync_api,
    )

    handler = _VaultRecordsMixin()
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()

    with pytest.raises(CapabilityError, match="ownership"):
        handler._assert_vault_record_owner(params, uid)


def test_sharing_resolve_record_ref_refuses_foreign_record_with_forged_marker() -> None:
    handler = _SharingDiscoverMixin()
    handler._discover_marker_records = lambda: [
        LiveRecord(
            keeper_uid="REC_FORGED_00000000001",
            resource_type="login",
            title="Forged",
            payload={"_vault_owner_verified": False},
            marker={
                "manager": "keeper-manifest",
                "manifest": "adv-vault",
                "uid_ref": "db.prod",
                "resource_type": "login",
            },
            owned=False,
        )
    ]
    with pytest.raises(CapabilityError, match="ambiguous or unresolved"):
        handler._sharing_resolve_record_ref("keeper-vault:records:db.prod")


@pytest.mark.parametrize(
    "forged_marker",
    [
        {"manager": "evil-tool", "manifest": "adv-vault", "uid_ref": "db.prod"},
        {"manager": "keeper-manifest", "manifest": "", "uid_ref": "db.prod"},
        {"manager": "keeper-manifest", "manifest": "other-manifest", "uid_ref": "db.prod"},
    ],
)
def test_vault_diff_conflicts_on_forged_or_foreign_marker(
    forged_marker: dict[str, Any],
) -> None:
    manifest = VaultManifestV1.model_validate(
        {
            "schema": "keeper-vault.v1",
            "name": "adv-vault",
            "records": [{"uid_ref": "db.prod", "type": "login", "title": "Prod DB"}],
        }
    )
    live = [
        LiveRecord(
            keeper_uid="REC_FORGED_00000000002",
            title="Prod DB",
            resource_type="login",
            folder_uid="UF_1",
            payload={"title": "Prod DB"},
            marker={**forged_marker, "resource_type": "login"},
            owned=True,
        )
    ]
    changes = compute_vault_diff(manifest, live, manifest_name="adv-vault")
    assert changes[0].kind is ChangeKind.CONFLICT
