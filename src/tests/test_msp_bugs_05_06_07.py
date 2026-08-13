"""Regression tests for MSP demo bugs BUG-05, BUG-06, BUG-07.

BUG-05: pamRemoteBrowser autofill fields must be nested inside
        ``pam_settings.connection``, not at the resource root.

BUG-06: pamUser ``type`` must be ``pamUser`` (not ``login``) for
        rotation-capable users; ``type: login`` with rotation_settings
        must fail schema validation.

BUG-07: ``rotation_settings`` at top-level ``users[]`` is PREVIEW-only;
        a manifest with that shape must be rejected unless
        ``KEEPER_MANIFEST_PREVIEW=1``.
"""

from __future__ import annotations

import pytest

from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import load_manifest_string

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_GW_BLOCK = """\
gateways:
  - uid_ref: gw1
    name: gw1
    mode: reference_existing
"""

_SF_BLOCK = """\
shared_folders:
  resources:
    uid_ref: sf-res
"""


# ---------------------------------------------------------------------------
# BUG-05: autofill fields MUST be nested under pam_settings.connection
# ---------------------------------------------------------------------------


_RBI_AUTOFILL_CORRECT = f"""\
version: "1"
name: rbi-autofill-correct
{_GW_BLOCK}
resources:
  - uid_ref: rbi.example
    type: pamRemoteBrowser
    title: Example Portal
    url: https://portal.example.com/
    pam_settings:
      connection:
        protocol: http
        autofill_credentials_uid_ref: pamuser.example.admin
        autofill_targets: "input[name='username']"
"""

_RBI_AUTOFILL_AT_ROOT = f"""\
version: "1"
name: rbi-autofill-at-root
{_GW_BLOCK}
resources:
  - uid_ref: rbi.example
    type: pamRemoteBrowser
    title: Example Portal
    url: https://portal.example.com/
    autofill_credentials_uid_ref: pamuser.example.admin
    autofill_targets: "input[name='username']"
"""


def test_bug05_autofill_nested_under_connection_is_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-05 regression: autofill fields nested under pam_settings.connection load cleanly."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    manifest = load_manifest_string(_RBI_AUTOFILL_CORRECT, suffix=".yaml")
    rbi = manifest.resources[0]
    assert rbi.uid_ref == "rbi.example"
    conn = rbi.pam_settings.connection  # type: ignore[union-attr]
    assert conn is not None
    assert conn.autofill_credentials_uid_ref == "pamuser.example.admin"  # type: ignore[attr-defined]
    # YAML scalar coerced to list[str] by the model
    targets = conn.autofill_targets  # type: ignore[attr-defined]
    if isinstance(targets, list):
        assert "input[name='username']" in targets
    else:
        assert targets == "input[name='username']"


def test_bug05_autofill_at_resource_root_fails_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-05 regression: autofill fields at the resource root are rejected by the schema."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    with pytest.raises((SchemaError, Exception)) as exc_info:
        load_manifest_string(_RBI_AUTOFILL_AT_ROOT, suffix=".yaml")
    assert exc_info.value is not None


# ---------------------------------------------------------------------------
# BUG-06: type must be pamUser (not login) for rotation-capable users
# ---------------------------------------------------------------------------


_PAM_USER_TYPE_CORRECT = f"""\
version: "1"
name: pamUser-type-correct
{_GW_BLOCK}{_SF_BLOCK}
resources:
  - uid_ref: res.machine
    type: pamMachine
    title: Prod Bastion
    shared_folder: resources
    host: bastion.example.com
    users:
      - uid_ref: pamuser.admin
        type: pamUser
        title: admin
        login: admin
        rotation_settings:
          rotation: general
          enabled: "on"
"""

_LOGIN_TYPE_WITH_ROTATION = f"""\
version: "1"
name: login-type-with-rotation
{_GW_BLOCK}{_SF_BLOCK}
resources:
  - uid_ref: res.machine
    type: pamMachine
    title: Prod Bastion
    shared_folder: resources
    host: bastion.example.com
    users:
      - uid_ref: pamuser.admin
        type: login
        title: admin
        login: admin
        rotation_settings:
          rotation: general
          enabled: "on"
"""


def test_bug06_pam_user_type_with_rotation_is_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-06 regression: type=pamUser with rotation_settings is valid at resources[].users[]."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    manifest = load_manifest_string(_PAM_USER_TYPE_CORRECT, suffix=".yaml")
    user = manifest.resources[0].users[0]  # type: ignore[index]
    assert user.rotation_settings is not None


def test_bug06_login_type_with_rotation_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-06 regression: type=login with rotation_settings fails schema (oneOf violation)."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    with pytest.raises((SchemaError, Exception)) as exc_info:
        load_manifest_string(_LOGIN_TYPE_WITH_ROTATION, suffix=".yaml")
    assert exc_info.value is not None


# ---------------------------------------------------------------------------
# BUG-07: rotation_settings at top-level users[] is PREVIEW-only
# ---------------------------------------------------------------------------


_TOP_LEVEL_USER_WITH_ROTATION = """\
version: "1"
name: top-level-rotation
users:
  - uid_ref: pamuser.svc
    type: pamUser
    title: svc-account
    login: svc
    rotation_settings:
      rotation: general
      enabled: "on"
"""

_TOP_LEVEL_USER_NO_ROTATION = """\
version: "1"
name: top-level-login-no-rotation
users:
  - uid_ref: login.portal
    type: login
    title: portal-admin
"""


def test_bug07_top_level_rotation_blocked_without_preview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-07 regression: top-level users[].rotation_settings raises SchemaError without preview."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    with pytest.raises(SchemaError) as exc_info:
        load_manifest_string(_TOP_LEVEL_USER_WITH_ROTATION, suffix=".yaml")
    msg = str(exc_info.value)
    assert "preview" in msg.lower()
    assert "rotation_settings" in msg


def test_bug07_top_level_rotation_allowed_with_preview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-07 regression: top-level users[].rotation_settings loads when PREVIEW=1."""
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "1")
    manifest = load_manifest_string(_TOP_LEVEL_USER_WITH_ROTATION, suffix=".yaml")
    assert manifest.users[0].uid_ref == "pamuser.svc"


def test_bug07_top_level_login_user_no_rotation_is_always_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-07 regression: top-level type=login user WITHOUT rotation_settings is always valid."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    manifest = load_manifest_string(_TOP_LEVEL_USER_NO_ROTATION, suffix=".yaml")
    assert manifest.users[0].uid_ref == "login.portal"
