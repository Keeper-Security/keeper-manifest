"""Export a live tenant, import it, and plan it again, against an in-memory Commander session."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from click.testing import CliRunner
from keepercommander.params import KeeperParams, RecordOwner
from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode
from keepercommander.utils import base64_url_decode

from keeper_manifest.cli import main as cli
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_models import load_vault_manifest
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests.sharing_native_fixtures import install_owner_reader, own_shared_folder

# The part after "#" opens the record, so the link is as secret as a password.
SHARE_KEY = "Zk3vQw8LpT5nXy2BdR7mHc4JsF6gUa9E"  # pragma: allowlist secret
SHARE_LINK = f"https://keepersecurity.com/vault/share/#{SHARE_KEY}"
SECRET = "correct-horse-battery"  # pragma: allowlist secret


def _uid(tag: str) -> str:
    # The last character must leave the unused base64 bits at zero.
    return (tag + "x" * 21)[:21] + "A"


TEAM, NOTES = _uid("team"), _uid("notes")
SERVERS, LOGINS = _uid("-servers"), _uid("logins")


class Tenant:
    """The parts of a Keeper vault and enterprise that these commands read and write."""

    def __init__(self) -> None:
        self.params = KeeperParams()
        self.params.user = "admin@example.com"
        self.params.is_enterprise_admin = True
        self.params.root_folder = RootFolderNode()
        self.params.account_uid_bytes = b"offline-sharing-account"
        self.params.enterprise = {
            "enterprise_id": 77,
            "enterprise_name": "Acme",
            "nodes": [
                {"node_id": 1, "name": "Acme"},
                {"node_id": 2, "name": "Sales", "parent_id": 1},
            ],
            "roles": [
                {"role_id": 10, "name": "Keeper Administrator", "node_id": 1},
                {"role_id": 11, "name": "Helpdesk", "node_id": 2},
            ],
            "teams": [{"team_uid": TEAM, "name": "Ops", "node_id": 1}],
            "users": [{"enterprise_user_id": 20, "username": "sam@example.com", "node_id": 2}],
            "managed_companies": [
                {
                    "mc_enterprise_id": 501,
                    "mc_enterprise_name": "Northwind",
                    "product_id": 1,
                    "number_of_seats": 5,
                    "add_ons": [],
                },
                {
                    "mc_enterprise_id": 502,
                    "mc_enterprise_name": "Contoso",
                    "product_id": 1,
                    "number_of_seats": 2147483647,
                    "add_ons": [],
                },
            ],
        }
        self.updates: list[str] = []
        self._next = 0

    def folder(self, uid: str, name: str, *, shared: bool = False) -> None:
        node = SharedFolderNode() if shared else UserFolderNode()
        node.uid, node.name, node.parent_uid = uid, name, ""
        self.params.folder_cache[uid] = node
        self.params.root_folder.subfolders.append(uid)
        self.params.subfolder_record_cache.setdefault(uid, set())
        self.params.subfolder_cache[uid] = {"uid": uid, "parent_uid": None, "name": name}
        if shared:
            self.params.shared_folder_cache[uid] = {
                "shared_folder_uid": uid,
                "name_unencrypted": name,
                "default_manage_records": True,
                "default_manage_users": False,
                "default_can_edit": True,
                "default_can_share": False,
                "users": [
                    {"username": "sam@example.com", "manage_records": True, "manage_users": False}
                ],
                "teams": [
                    {"team_uid": TEAM, "name": "Ops", "manage_records": False, "manage_users": True}
                ],
                "records": [],
            }
            own_shared_folder(self.params, uid)

    def record(self, uid: str, folder: str | None, *, owned: bool = True, **data: Any) -> None:
        self.params.record_cache[uid] = {
            "record_uid": uid,
            "version": 3,
            "revision": 1,
            "shared": False,
            "record_key_unencrypted": b"0" * 32,
            "data_unencrypted": json.dumps({"type": "login", "fields": [], "custom": [], **data}),
        }
        self.params.record_owner_cache[uid] = RecordOwner(owned, "self")
        self.params.subfolder_record_cache.setdefault(folder or "", set()).add(uid)

    def data(self, uid: str) -> dict[str, Any]:
        return json.loads(self.params.record_cache[uid]["data_unencrypted"])

    def save(self, _params: Any, record: Any, *_args: Any, **_kwargs: Any) -> None:
        from keepercommander import vault_extensions

        if not record.record_uid:
            self._next += 1
            record.record_uid = _uid(f"new{self._next}")
        data = vault_extensions.extract_typed_record_data(record)
        folder = _args[0] if _args else None
        if record.record_uid in self.params.record_cache:
            self.updates.append(record.record_uid)
            self.params.record_cache[record.record_uid]["data_unencrypted"] = json.dumps(data)
        else:
            self.record(record.record_uid, folder, **data)


@pytest.fixture
def tenant(monkeypatch: pytest.MonkeyPatch) -> Tenant:
    from keepercommander import api, record_management

    install_owner_reader(monkeypatch)
    made = Tenant()
    made.folder(SERVERS, "Servers", shared=True)
    made.folder(LOGINS, "Private")
    made.folder(NOTES, "keeper-manifest")
    made.record(
        _uid("rec1"),
        SERVERS,
        title="Jump host",
        notes=f"old password was {SECRET}",
        fields=[
            {"type": "login", "value": ["root"]},
            {"type": "password", "value": [SECRET]},
            {"type": "url", "value": ["https://jump.example.com"]},
            {"type": "oneTimeCode", "value": [f"otpauth://totp/x?secret={SECRET}"]},
        ],
        custom=[
            {"type": "text", "label": "Owner", "value": ["platform"]},
            {"type": "text", "label": "API key", "value": [SECRET]},
            {"type": "secret", "label": "Recovery", "value": [SECRET]},
            {"type": "url", "label": "One-Time Share", "value": [SHARE_LINK]},
            {"type": "url", "label": "Hook", "value": [f"https://svc:{SECRET}@h.example.com"]},
        ],
    )
    made.record(_uid("rec2"), LOGINS, title="Same name", fields=[{"type": "login", "value": ["a"]}])
    made.record(_uid("rec3"), LOGINS, title="Same name", fields=[{"type": "login", "value": ["b"]}])
    made.record(
        _uid("card"),
        LOGINS,
        type="bankCard",
        title="Card",
        fields=[
            {
                "type": "paymentCard",
                "value": [
                    {
                        "cardNumber": "4111111111111111",
                        "cardExpirationDate": "",
                        "cardSecurityCode": "",
                    }
                ],
            }
        ],
    )
    made.record(
        _uid("custom"),
        LOGINS,
        type="Router",
        title="Edge router",
        fields=[{"type": "text", "label": "Model", "value": ["X1"]}],
    )
    made.record(_uid("foreign"), SERVERS, owned=False, title="Theirs")
    made.record(_uid("loose"), None, title="Loose")
    made.record(
        _uid("host"),
        SERVERS,
        type="pamMachine",
        title="web-1",
        fields=[{"type": "pamHostname", "value": [{"hostName": "10.0.0.5", "port": "22"}]}],
    )

    monkeypatch.setattr(api, "query_enterprise", lambda *a, **k: None)
    monkeypatch.setattr(api, "get_record_shares", lambda *a, **k: None)
    monkeypatch.setattr(record_management, "update_record", made.save)
    monkeypatch.setattr(record_management, "add_record_to_folder", made.save)
    monkeypatch.setattr(record_management, "get_records_update_request", None, raising=False)
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: made.params)
    monkeypatch.setattr(
        CommanderCliProvider, "_with_keeper_session_refresh", lambda self, fn, *a, **k: fn()
    )

    def run_cmd(self: Any, args: list[str]) -> str:
        self._keeper_params = made.params  # an in-process command leaves its session behind
        return _command(made, args)

    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", run_cmd)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_enterprise_info_cmd",
        lambda self, args, **_kwargs: _command(made, args),
    )
    for name in ("_enrich_pam_remote_browser_dag_options", "_enrich_pam_user_rotation_settings"):
        monkeypatch.setattr(CommanderCliProvider, name, lambda self, records: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_gateway"
        "._pam_shared_folder_owner_uids",
        lambda params, api=None: dict(params._test_server_owner_uids),
    )
    apps = [{"app_title": "Deploy", "app_uid": _uid("app")}]
    monkeypatch.setattr(CommanderCliProvider, "_ksm_app_rows", lambda self: apps)
    infos = [
        SimpleNamespace(
            appRecordUid=base64_url_decode(_uid("app")),
            shares=[
                SimpleNamespace(
                    shareType=0, secretUid=base64_url_decode(_uid("rec1")), editable=False
                ),
                SimpleNamespace(shareType=1, secretUid=base64_url_decode(SERVERS), editable=True),
            ],
        )
    ]
    monkeypatch.setattr(CommanderCliProvider, "_read_ksm_app_infos", lambda self, uids: infos)
    made.params.record_cache[_uid("rec1")] |= {
        "shared": True,
        "shares": {
            "user_permissions": [
                {"username": "admin@example.com", "owner": True, "editable": True},
                {"username": "kim@example.com", "editable": True, "shareable": False},
            ]
        },
    }
    made.params.record_owner_cache[_uid("app")] = RecordOwner(True, "self")
    made.params.record_cache[_uid("app")] = {"record_uid": _uid("app"), "version": 5}
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.ksm._ksm_command",
        lambda: SimpleNamespace(get_app_record=lambda params, uid: params.record_cache.get(uid)),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records._VaultRecordsMixin"
        ".vault_add_login_record",
        lambda self, after: _add_note(made, after),
    )
    return made


def _add_note(tenant: Tenant, after: dict[str, Any]) -> str:
    tenant._next += 1
    uid = _uid(f"side{tenant._next}")
    tenant.record(uid, NOTES, **after)
    return uid


def _command(tenant: Tenant, args: list[str]) -> str:
    params = tenant.params
    if args[0] == "ls":
        uids = params.subfolder_record_cache.get(args[1]) or ()
        return json.dumps([{"type": "record", "uid": uid} for uid in sorted(uids)])
    if args[0] == "get" and args[1] in params.shared_folder_cache:
        return json.dumps(params.shared_folder_cache[args[1]])
    if args[0] == "get":
        row = params.record_cache.get(args[1]) or {}
        if "data_unencrypted" not in row:
            return "{}"
        return json.dumps({"record_uid": args[1], **json.loads(row["data_unencrypted"])})
    if args[0] == "rm":
        params.record_cache.pop(args[-1], None)
        for uids in params.subfolder_record_cache.values():
            uids.discard(args[-1])
        return ""
    if args[0] == "enterprise-info":
        ent = params.enterprise
        names = {row["node_id"]: row["name"] for row in ent["nodes"]}
        blocks = {
            "-n": [{**r, "parent_node": names.get(r.get("parent_id"), "")} for r in ent["nodes"]],
            "-r": [{**r, "node": names[r["node_id"]]} for r in ent["roles"]],
            "-t": [{**r, "node": names[r["node_id"]]} for r in ent["teams"]],
            "-u": [
                {
                    "user_id": r["enterprise_user_id"],
                    "email": r["username"],
                    "status": "Active",
                    "node": names[r["node_id"]],
                }
                for r in ent["users"]
            ],
        }
        return json.dumps(next(rows for flag, rows in blocks.items() if flag in args))
    if args[:3] == ["secrets-manager", "app", "get"]:
        shares = [
            {"share_type": "RECORD", "uid": _uid("rec1"), "editable": False},
            {"share_type": "SHARED_FOLDER", "uid": SERVERS, "editable": True},
        ]
        return json.dumps({"app_uid": args[3], "app_name": "Deploy", "shares": shares})
    if args[:3] == ["secrets-manager", "client", "list"]:
        return json.dumps({"clients": []})
    if args[0] == "tree":
        return "[]"
    raise AssertionError(f"unexpected live command: {args}")


def _run(*args: str) -> Any:
    return CliRunner().invoke(cli, ["--provider", "commander", *args], catch_exceptions=False)


def _export(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    out = tmp_path / "tenant"
    result = _run("export", "--tenant", "-o", str(out))
    assert result.exit_code == 0, result.output
    return out, yaml.safe_load((out / "export-index.yaml").read_text())


def test_export_covers_every_family_and_writes_no_secret(tenant: Tenant, tmp_path: Path) -> None:
    out, index = _export(tmp_path)

    assert {row["schema"] for row in index["manifests"]} == {
        "keeper-vault.v1",
        "pam-environment.v1",
        "keeper-vault-sharing.v1",
        "keeper-ksm.v1",
        "keeper-enterprise.v1",
        "msp-environment.v1",
    }
    text = "".join(path.read_text() for path in out.iterdir())
    assert SECRET not in text
    assert SHARE_KEY not in text
    assert "4111" not in text
    assert tenant.updates == []
    reasons = {row["title"]: row["reason"] for row in index["not_exported"]}
    assert "another account" in reasons["Theirs"]
    assert "Loose" not in reasons
    assert "Card" in reasons


def test_round_trip_claims_everything_and_plans_clean(tenant: Tenant, tmp_path: Path) -> None:
    before = {uid: tenant.data(uid) for uid in (_uid("rec1"), _uid("card"), _uid("custom"))}
    out, index = _export(tmp_path)

    dry = _run("--folder-uid", NOTES, "import", str(out), "--dry-run")
    assert dry.exit_code == 0, dry.output
    assert "not found live" not in dry.output
    assert tenant.updates == []

    done = _run("--folder-uid", NOTES, "import", str(out), "--auto-approve")
    assert done.exit_code == 0, done.output
    assert "not found live" not in done.output

    for uid, old in before.items():
        new = tenant.data(uid)
        assert new["fields"] == old["fields"]
        marker = [c for c in new["custom"] if c.get("label") == "keeper_declarative_manager"]
        assert len(marker) == 1
        assert [c for c in new["custom"] if c not in marker] == old["custom"]
    for row in index["manifests"]:
        scope = row.get("folder_uid") or NOTES
        plan = _run("--folder-uid", scope, "plan", str(out / row["file"]))
        assert plan.exit_code == 0, f"{row['file']}: {plan.output}"

    again = _run("--folder-uid", NOTES, "import", str(out), "--auto-approve")
    assert again.exit_code == 0, again.output
    assert again.output.count("no records to adopt.") == len(index["manifests"])


def test_import_never_claims_the_root_node_or_admin_role(tenant: Tenant, tmp_path: Path) -> None:
    out, _ = _export(tmp_path)
    done = _run("import", str(out / "enterprise.yaml"), "--auto-approve")
    assert done.exit_code == 0, done.output

    notes = [
        json.loads(row["data_unencrypted"])
        for row in tenant.params.record_cache.values()
        if b"km_sidecar_index::enterprise" in str(row.get("data_unencrypted")).encode()
    ]
    managed = json.loads(notes[0]["notes"])["managed"]
    assert set(managed["nodes"]) == {"2"}
    assert set(managed["roles"]) == {"11"}


def test_msp_import_marks_by_id_and_other_manifests_conflict(
    tenant: Tenant, tmp_path: Path
) -> None:
    out, _ = _export(tmp_path)
    assert _run("import", str(out / "msp.yaml"), "--auto-approve").exit_code == 0

    other = tmp_path / "other.yaml"
    document = yaml.safe_load((out / "msp.yaml").read_text())
    other.write_text(yaml.safe_dump({**document, "name": "someone-else"}))
    clash = _run("import", str(other), "--auto-approve")
    assert clash.exit_code == 4, clash.output

    # A company that replaces the claimed one under the same name is not ours.
    tenant.params.enterprise["managed_companies"][0]["mc_enterprise_id"] = 999
    rows = CommanderCliProvider(manifest_name="msp").discover_managed_companies()
    assert {row["mc_enterprise_id"]: "marker" in row for row in rows} == {999: False, 502: True}


@pytest.mark.parametrize("name", ["enterprise", "ksm"])
def test_two_manifests_cannot_claim_the_same_object(
    tenant: Tenant, tmp_path: Path, name: str
) -> None:
    out, _ = _export(tmp_path)
    first = _run("--folder-uid", NOTES, "import", str(out / f"{name}.yaml"), "--auto-approve")
    assert first.exit_code == 0, first.output

    document = yaml.safe_load((out / f"{name}.yaml").read_text())
    if "name" in document:
        document["name"] = "copy"
    copy = tmp_path / "copy.yaml"
    copy.write_text(yaml.safe_dump(document))
    second = _run("--folder-uid", NOTES, "import", str(copy), "--auto-approve")
    assert second.exit_code == 4, second.output
    assert "already managed by" in second.output


def test_import_refuses_a_record_owned_by_someone_else(tenant: Tenant, tmp_path: Path) -> None:
    path = tmp_path / "theirs.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "records": [{"uid_ref": "rec.theirs", "type": "login", "title": "Theirs"}],
            }
        )
    )
    result = _run("--folder-uid", SERVERS, "import", str(path), "--auto-approve")

    assert result.exit_code == 4, result.output
    assert "not owned by the logged-in user" in result.output
    assert tenant.updates == []


def test_plan_reports_duplicate_titles_as_a_conflict(tenant: Tenant, tmp_path: Path) -> None:
    path = tmp_path / "logins.yaml"
    records = [{"uid_ref": "rec.x", "type": "login", "title": "Something else"}]
    path.write_text(yaml.safe_dump({"schema": "keeper-vault.v1", "records": records}))
    result = _run("--folder-uid", LOGINS, "plan", str(path))
    assert result.exit_code == 4, result.output
    assert "duplicate titles found" in result.output


def test_export_refuses_a_folder_that_has_files(tenant: Tenant, tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("mine")
    result = _run("export", "--tenant", "-o", str(tmp_path))
    assert result.exit_code != 0
    assert (tmp_path / "keep.txt").read_text() == "mine"


def test_export_tenant_needs_a_live_provider(tmp_path: Path) -> None:
    result = CliRunner().invoke(cli, ["export", "--tenant", "-o", str(tmp_path / "t")])
    assert result.exit_code == 5


def test_import_of_a_family_without_markers_only_checks(tmp_path: Path) -> None:
    path = tmp_path / "scim.yaml"
    path.write_text(
        yaml.safe_dump(
            {"schema": "keeper-scim.v1", "name": "scim", "endpoints": [{"node_id": "Acme"}]}
        )
    )
    result = CliRunner().invoke(cli, ["import", str(path), "--auto-approve"])
    assert result.exit_code == 0, result.output
    assert "Nothing was written" in result.output


def test_named_secret_custom_field_keeps_its_live_value() -> None:
    live = [{"type": "text", "label": "API key", "value": [SECRET]}]
    patch = [
        {"type": "text", "label": "API key", "value": []},
        {"type": "text", "label": "Owner", "value": ["platform"]},
    ]
    merged = CommanderCliProvider._vault_merge_custom_for_update(live, patch)
    assert merged[0]["value"] == [SECRET]
    assert merged[1]["value"] == ["platform"]


def test_keeper_uid_picks_one_of_two_records_with_the_same_title(tenant: Tenant) -> None:
    records = [
        {"uid_ref": ref, "type": "login", "title": "Same name", "keeper_uid": _uid(uid)}
        for ref, uid in (("rec.b", "rec3"), ("rec.a", "rec2"))
    ]
    manifest = load_vault_manifest({"schema": "keeper-vault.v1", "records": records})
    from keeper_manifest.providers._commander_mixins.adoption import cached_records

    live = [r for r in cached_records(tenant.params) if r.title == "Same name"]
    claimed = {c.uid_ref: c.keeper_uid for c in compute_vault_diff(manifest, live, adopt=True)}
    assert claimed == {"rec.b": _uid("rec3"), "rec.a": _uid("rec2")}


def test_a_share_link_named_without_a_value_keeps_the_live_link() -> None:
    from keeper_manifest.core._diff_fields import _vault_keep_live_custom_secrets
    from keeper_manifest.core.redact import holds_secret, redact

    live = [{"type": "url", "label": "One-Time Share", "value": [SHARE_LINK]}]
    named = [{"type": "url", "label": "One-Time Share", "value": []}]
    assert _vault_keep_live_custom_secrets(named, live) == live
    # An ordinary link named without a value still means "make it empty".
    plain = [{"type": "url", "label": "One-Time Share", "value": ["https://example.com/a#top"]}]
    assert _vault_keep_live_custom_secrets(named, plain) == named
    assert SHARE_KEY not in redact(f"see {SHARE_LINK}")
    assert not holds_secret(["AAAAAAAAAAAAAAAAAAAAAA", "https://example.com/#/route/settings"])
