"""Offline ownership boundary for sharing unit tests with symbolic folder UIDs.

Wire-level tests live in test_sharing_native_ownership. These unit fixtures mock
the raw-reader's UID map, independently of Commander's synthesized cache owners.
"""

from base64 import urlsafe_b64encode
from collections.abc import Iterable
from dataclasses import replace

from keepercommander.params import KeeperParams
from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

from keeper_manifest.providers.mock import MockProvider


def install_mock_sharing_native_proof(provider: MockProvider, created_uids: Iterable[str]) -> None:
    """Model independent mock-vault proof only for this test's successful creates.

    The marker and stored payload are not ownership evidence. This wraps discovery
    rather than persisting a forged proof key, and never proves seeded foreign rows.
    """
    proven = set(created_uids)
    discover = provider.discover

    def verified_discover():
        rows = discover()
        return [
            replace(
                row,
                payload={
                    **row.payload,
                    "_native_owner_verified": row.keeper_uid in proven,
                },
            )
            if row.resource_type in {"sharing_folder", "sharing_shared_folder"}
            else row
            for row in rows
        ]

    provider.discover = verified_discover


def share_folder_args_from_parsed(parsed):
    """Reconstruct the native fixture's wire-argv record from pinned parser fields."""
    args = ["share-folder", "-a", parsed.get("action") or "grant", "-f"]
    for user in parsed.get("user") or ():
        args.extend(["-e", user])
    for key, flag in (("manage_records", "-p"), ("manage_users", "-o")):
        if parsed.get(key):
            args.extend([flag, parsed[key]])
    for record in parsed.get("record") or ():
        args.extend(["-r", record])
    for key, flag in (("can_edit", "-d"), ("can_share", "-s")):
        if parsed.get(key):
            args.extend([flag, parsed[key]])
    if parsed.get("expire_at"):
        args.extend(["--expire-at", parsed["expire_at"]])
    args.extend(parsed["folder"])
    return args


def native_params():
    params = KeeperParams()
    params.root_folder = RootFolderNode()
    params.folder_cache = {}
    params.shared_folder_cache = {}
    params.account_uid_bytes = b"offline-sharing-account"
    params._test_server_owner_uids = {}
    return params


def own_shared_folder(params, uid):
    params.account_uid_bytes = b"offline-sharing-account"
    if not hasattr(params, "_test_server_owner_uids"):
        params._test_server_owner_uids = {}
    params._test_server_owner_uids[uid] = (
        urlsafe_b64encode(params.account_uid_bytes).rstrip(b"=").decode()
    )


def add_owned_folder(params, uid, name, *, shared=False):
    node = SharedFolderNode() if shared else UserFolderNode()
    node.uid, node.name, node.parent_uid = uid, name, ""
    params.folder_cache[uid] = node
    params.root_folder.subfolders.append(uid)
    if shared:
        params.shared_folder_cache[uid] = {"shared_folder_uid": uid}
        own_shared_folder(params, uid)


def install_owner_reader(monkeypatch):
    import pytest
    from keepercommander import api, rest_api

    monkeypatch.setattr(api, "sync_down", lambda params: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._sharing_discover._pam_shared_folder_owner_uids",
        lambda params, api: dict(getattr(params, "_test_server_owner_uids", {})),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._sharing_apply._pam_shared_folder_owner_uids",
        lambda params, api: dict(getattr(params, "_test_server_owner_uids", {})),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_cli_helpers._pam_shared_folder_owner_uids",
        lambda params, api=None: dict(getattr(params, "_test_server_owner_uids", {})),
    )

    def deny_transport(*args, **kwargs):
        pytest.fail("sharing test attempted live transport")

    monkeypatch.setattr(rest_api, "execute_rest", deny_transport)
