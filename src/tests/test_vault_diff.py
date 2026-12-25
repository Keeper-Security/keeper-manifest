"""keeper-vault.v1 semantic diff (Commander flattening vs manifest fields[])."""

from __future__ import annotations

import pytest

from keeper_manifest.core import compute_vault_diff, load_vault_manifest
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker


def _manifest_one_login() -> dict:
    return {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.alpha",
                "type": "login",
                "title": "Alpha",
                "fields": [{"type": "login", "label": "Login", "value": ["user1"]}],
            }
        ],
    }


def _field_manifest(fields: list[dict[str, object]]) -> dict:
    return {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.alpha",
                "type": "login",
                "title": "Alpha",
                "fields": fields,
            }
        ],
    }


def _login_field(value: str = "user1") -> dict[str, object]:
    return {"type": "login", "label": "Login", "value": [value]}


def _password_field(value: str) -> dict[str, object]:
    return {"type": "password", "label": "Password", "value": [value]}


def _marked_live_with_fields(fields: list[dict[str, object]]) -> LiveRecord:
    marker = encode_marker(
        uid_ref="vault.login.alpha",
        manifest="demo",
        resource_type="login",
    )
    return LiveRecord(
        keeper_uid="uid-1",
        title="Alpha",
        resource_type="login",
        payload={"type": "login", "title": "Alpha", "fields": fields},
        marker=marker,
    )


def _single_update_for_fields(
    desired_fields: list[dict[str, object]],
    live_fields: list[dict[str, object]],
):
    manifest = load_vault_manifest(_field_manifest(desired_fields))
    changes = compute_vault_diff(
        manifest,
        [_marked_live_with_fields(live_fields)],
        manifest_name="demo",
    )
    updates = [change for change in changes if change.kind is ChangeKind.UPDATE]
    assert len(updates) == 1
    return updates[0]


def test_vault_diff_noop_when_live_flattens_fields() -> None:
    """Commander-style payload: no ``fields[]``, scalars lifted to top-level keys."""
    manifest = load_vault_manifest(_manifest_one_login())
    marker = encode_marker(
        uid_ref="vault.login.alpha",
        manifest="demo",
        resource_type="login",
    )
    live = LiveRecord(
        keeper_uid="uid-1",
        title="Alpha",
        resource_type="login",
        payload={
            "type": "login",
            "title": "Alpha",
            "Login": "user1",
        },
        marker=marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    kinds = [c.kind for c in changes if c.uid_ref == "vault.login.alpha"]
    assert kinds == [ChangeKind.NOOP]


def test_vault_diff_update_when_flattened_login_differs() -> None:
    manifest = load_vault_manifest(_manifest_one_login())
    marker = encode_marker(
        uid_ref="vault.login.alpha",
        manifest="demo",
        resource_type="login",
    )
    live = LiveRecord(
        keeper_uid="uid-1",
        title="Alpha",
        resource_type="login",
        payload={"type": "login", "title": "Alpha", "Login": "other-user"},
        marker=marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    row = next(c for c in changes if c.uid_ref == "vault.login.alpha")
    assert row.kind is ChangeKind.UPDATE
    assert "fields" in (row.after or {})


def test_vault_diff_case_insensitive_field_labels() -> None:
    """Flattened live keys may differ only by case from manifest ``fields[].label``."""
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.gamma",
                "type": "login",
                "title": "G",
                "fields": [
                    {"type": "password", "label": "password", "value": ["s3cr3t"]},
                ],
            }
        ],
    }
    manifest = load_vault_manifest(doc)
    marker = encode_marker(uid_ref="vault.login.gamma", manifest="demo", resource_type="login")
    live = LiveRecord(
        keeper_uid="uid-3",
        title="G",
        resource_type="login",
        payload={"type": "login", "title": "G", "Password": "s3cr3t"},
        marker=marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    kinds = [c.kind for c in changes if c.uid_ref == "vault.login.gamma"]
    assert kinds == [ChangeKind.NOOP]


def test_vault_diff_matches_keeper_type_label_flattened_field_names() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.delta",
                "type": "login",
                "title": "D",
                "fields": [
                    {"type": "secret", "label": "private_pem_key", "value": ["redacted"]},
                ],
            }
        ],
    }
    manifest = load_vault_manifest(doc)
    marker = encode_marker(uid_ref="vault.login.delta", manifest="demo", resource_type="login")
    live = LiveRecord(
        keeper_uid="uid-4",
        title="D",
        resource_type="login",
        payload={"type": "login", "title": "D", "$secret:privatePEMKey": "redacted"},
        marker=marker,
    )

    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    kinds = [c.kind for c in changes if c.uid_ref == "vault.login.delta"]
    assert kinds == [ChangeKind.NOOP]


def test_vault_diff_custom_ignores_marker_mismatch() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.beta",
                "type": "login",
                "title": "B",
                "fields": [],
                "custom": [{"type": "text", "label": "note", "value": ["x"]}],
            }
        ],
    }
    manifest = load_vault_manifest(doc)
    marker = encode_marker(uid_ref="vault.login.beta", manifest="demo", resource_type="login")

    live = LiveRecord(
        keeper_uid="uid-2",
        title="B",
        resource_type="login",
        payload={
            "type": "login",
            "title": "B",
            "custom": [
                {"type": "text", "label": "note", "value": ["x"]},
                {
                    "type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": [serialize_marker(marker)],
                },
            ],
        },
        marker=marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    kinds = [c.kind for c in changes if c.uid_ref == "vault.login.beta"]
    assert kinds == [ChangeKind.NOOP]


def test_vault_diff_custom_ignores_keeper_type_label_marker() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.marker",
                "type": "login",
                "title": "M",
                "fields": [],
                "custom": [],
            }
        ],
    }
    manifest = load_vault_manifest(doc)
    marker = encode_marker(uid_ref="vault.login.marker", manifest="demo", resource_type="login")
    live = LiveRecord(
        keeper_uid="uid-5",
        title="M",
        resource_type="login",
        payload={
            "type": "login",
            "title": "M",
            "custom": [
                {
                    "type": "text",
                    "label": f"$text:{MARKER_FIELD_LABEL}",
                    "value": [serialize_marker(marker)],
                },
            ],
        },
        marker=marker,
    )

    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    kinds = [c.kind for c in changes if c.uid_ref == "vault.login.marker"]
    assert kinds == [ChangeKind.NOOP]


def test_vault_diff_update_when_password_field_value_changes() -> None:
    before_fields = [_login_field(), _password_field("old-secret")]
    after_fields = [_login_field(), _password_field("new-secret")]

    row = _single_update_for_fields(after_fields, before_fields)

    assert row.before == {"fields": before_fields}
    assert row.after == {"fields": after_fields}


def test_vault_diff_update_when_password_field_is_added() -> None:
    before_fields = [_login_field()]
    after_fields = [_login_field(), _password_field("new-secret")]

    row = _single_update_for_fields(after_fields, before_fields)

    assert row.before == {"fields": before_fields}
    assert row.after == {"fields": after_fields}


def test_vault_diff_ignores_live_password_the_manifest_does_not_declare() -> None:
    manifest = load_vault_manifest(_field_manifest([_login_field()]))
    live = _marked_live_with_fields([_login_field(), _password_field("old-secret")])
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    assert [c.kind for c in changes if c.uid_ref == "vault.login.alpha"] == [ChangeKind.NOOP]


# ── vault_diff helper unit tests ──────────────────────────────────────────


def test_record_type_live_uid_fallback_keys() -> None:
    """_record_type_live_uid picks the first non-None among keeper_uid/record_type_id/id/uid."""
    from keeper_manifest.core.vault_diff import _record_type_live_uid

    assert _record_type_live_uid({"keeper_uid": "K1"}) == "K1"
    assert _record_type_live_uid({"record_type_id": "R1"}) == "R1"
    assert _record_type_live_uid({"id": "I1"}) == "I1"
    assert _record_type_live_uid({"uid": "U1"}) == "U1"
    assert _record_type_live_uid({}) is None


def test_attachment_name_from_source_path() -> None:
    """_attachment_name extracts filename from source_path when name is absent."""
    from keeper_manifest.core.vault_diff import _attachment_name

    result = _attachment_name({"source_path": "/tmp/report.pdf"})
    assert result == "report.pdf"


def test_attachment_name_raises_when_missing() -> None:
    """_attachment_name raises ValueError when no name or source_path."""
    import pytest

    from keeper_manifest.core.vault_diff import _attachment_name

    with pytest.raises(ValueError, match="missing name"):
        _attachment_name({})


def test_attachment_key_raises_without_record_uid_ref() -> None:
    """_attachment_key raises ValueError when record_uid_ref is absent."""
    import pytest

    from keeper_manifest.core.vault_diff import _attachment_key

    with pytest.raises(ValueError, match="missing record_uid_ref"):
        _attachment_key({"name": "file.txt"})


def test_defined_keeper_fill_false_for_none_and_empty() -> None:
    """_defined_keeper_fill returns False for None or empty dict."""
    from keeper_manifest.core.vault_diff import _defined_keeper_fill

    assert not _defined_keeper_fill(None)
    assert not _defined_keeper_fill({})


def test_defined_keeper_fill_true_for_non_empty() -> None:
    """_defined_keeper_fill returns True for non-empty dict."""
    from keeper_manifest.core.vault_diff import _defined_keeper_fill

    assert _defined_keeper_fill({"domain": "example.com"})


def test_vault_diff_marker_value_list_with_string() -> None:
    """_marker_value in vault_diff unwraps list and decodes JSON string."""
    import json

    from keeper_manifest.core.vault_diff import _marker_value

    m = json.dumps({"manager": "keeper-manifest", "uid_ref": "r.one"})
    result = _marker_value([m])
    assert result is not None
    assert result.get("uid_ref") == "r.one"


def test_keeper_fill_setting_key_uses_domain() -> None:
    """_keeper_fill_setting_key returns domain value as key."""
    from keeper_manifest.core.vault_diff import _keeper_fill_setting_key

    assert _keeper_fill_setting_key({"domain": "github.com"}) == "github.com"
    assert _keeper_fill_setting_key({"record_uid_ref": "r.ref"}) == "r.ref"
    assert _keeper_fill_setting_key({}) == ""


# ── vault_diff helper additional coverage ─────────────────────────────────


def test_attachment_payload_from_nested_dict() -> None:
    """_attachment_payload merges top-level keys into nested payload dict."""
    from keeper_manifest.core.vault_diff import _attachment_payload

    row = {
        "payload": {"name": "file.pdf"},
        "uid_ref": "att.ref",
        "size": 1024,
    }
    result = _attachment_payload(row)
    assert result["uid_ref"] == "att.ref"
    assert result["size"] == 1024


def test_attachment_payload_from_flat_row() -> None:
    """_attachment_payload builds from flat row when no nested 'payload' key."""
    from keeper_manifest.core.vault_diff import _attachment_payload

    row = {"name": "report.pdf", "size": 512, "marker": {"uid_ref": "att.ref"}}
    result = _attachment_payload(row)
    assert "marker" not in result  # stripped
    assert "size" in result


def test_attachment_uid_ref_from_marker_fallback() -> None:
    """_attachment_uid_ref falls back to marker uid_ref when payload lacks it."""
    from keeper_manifest.core.vault_diff import _attachment_uid_ref

    marker = {"uid_ref": "att.from_marker"}
    result = _attachment_uid_ref({}, marker)
    assert result == "att.from_marker"


def test_attachment_uid_ref_returns_none_when_absent() -> None:
    """_attachment_uid_ref returns None when neither payload nor marker has uid_ref."""
    from keeper_manifest.core.vault_diff import _attachment_uid_ref

    assert _attachment_uid_ref({}, None) is None


def test_attachment_keeper_uid_file_uid_fallback() -> None:
    """_attachment_keeper_uid uses file_uid as fallback."""
    from keeper_manifest.core.vault_diff import _attachment_keeper_uid

    assert _attachment_keeper_uid({"file_uid": "F123"}) == "F123"
    assert _attachment_keeper_uid({"attachment_uid": "A456"}) == "A456"
    assert _attachment_keeper_uid({}) is None


def test_attachment_title_from_name() -> None:
    """_attachment_title uses 'name' field when 'title' is absent."""
    from keeper_manifest.core.vault_diff import _attachment_title

    assert _attachment_title({"name": "report.pdf"}) == "report.pdf"
    assert _attachment_title({"title": "My File"}) == "My File"


def test_attachment_field_content_sha256_fallback() -> None:
    """_attachment_field uses content_sha256 as fallback for content_hash."""
    from keeper_manifest.core.vault_diff import _attachment_field

    result = _attachment_field({"content_sha256": "abc123"}, "content_hash")
    assert result == "abc123"


def test_keeper_fill_marker_from_custom_dict_uid_ref() -> None:
    """_keeper_fill_marker returns custom dict when it contains 'uid_ref'."""
    from keeper_manifest.core.vault_diff import _keeper_fill_marker

    marker = {"uid_ref": "kf.ref"}
    live_fill = {"custom": marker}
    result = _keeper_fill_marker(live_fill)
    assert result is not None
    assert result.get("uid_ref") == "kf.ref"


def test_keeper_fill_marker_from_custom_list_name() -> None:
    """_keeper_fill_marker extracts marker from custom list entry matching 'name' field."""
    import json

    from keeper_manifest.core.vault_diff import MARKER_FIELD_LABEL, _keeper_fill_marker

    m_str = json.dumps({"manager": "keeper-manifest", "uid_ref": "kf.name"})
    live_fill = {"custom": [{"name": MARKER_FIELD_LABEL, "value": m_str}]}
    result = _keeper_fill_marker(live_fill)
    assert result is not None


def test_index_keeper_fill_settings_duplicate_raises() -> None:
    """_index_keeper_fill_settings raises ValueError for duplicate keys."""
    import pytest as _pytest

    from keeper_manifest.core.vault_diff import _index_keeper_fill_settings

    settings = [
        {"domain": "example.com", "record_uid_ref": "r.1"},
        {"domain": "example.com", "record_uid_ref": "r.2"},
    ]
    with _pytest.raises(ValueError, match="duplicate"):
        _index_keeper_fill_settings(settings, side="desired")


def test_index_keeper_fill_settings_non_dict_skipped() -> None:
    """_index_keeper_fill_settings skips non-dict entries."""
    from keeper_manifest.core.vault_diff import _index_keeper_fill_settings

    settings = ["string", None, {"domain": "x.com"}]
    result = _index_keeper_fill_settings(settings, side="live")
    assert result.get("x.com") is not None


@pytest.mark.parametrize("marked", [False, True])
def test_vault_diff_unverified_owner_conflicts_even_with_adopt(marked):
    from dataclasses import replace

    live = _marked_live_with_fields([_login_field("other")])
    live = replace(
        live,
        marker=live.marker if marked else None,
        payload={**live.payload, "_vault_owner_verified": False},
    )
    changes = compute_vault_diff(
        load_vault_manifest(_manifest_one_login()), [live], manifest_name="demo", adopt=True
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "ownership" in changes[0].reason


def test_vault_diff_unverified_marker_cannot_authorize_orphan_delete():
    from dataclasses import replace

    live = _marked_live_with_fields([_login_field()])
    live = replace(live, payload={**live.payload, "_vault_owner_verified": False})
    changes = compute_vault_diff(
        load_vault_manifest({"schema": "keeper-vault.v1", "records": []}),
        [live],
        manifest_name="demo",
        allow_delete=True,
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "ownership" in changes[0].reason
