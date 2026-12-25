"""Live proof test for ``keeper-enterprise.v1`` online validate.

Runs ``keeper-manifest --provider commander validate --online`` against the enterprise
teams/roles fixture and asserts exit 0.

Skipped unless **both** of the following conditions hold:

  - ``KEEPER_LIVE_TENANT=1`` in env.
  - ``KEEPER_CONFIG`` or ``~/.keeper/config.json`` is present (Commander
    session with enterprise-info access).

The test does **not** print or log any credential env var or the contents of
``KEEPER_CONFIG``.  Only the last 400 chars of stderr are surfaced on failure.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

# Canonical fixture path (relative to repo root)
_FIXTURE = (
    Path(__file__).parent.parent / "fixtures" / "examples" / "enterprise-teams" / "environment.yaml"
)


@pytest.mark.live(
    requires=(),  # auth via ~/.keeper/config.json; KEEPER_LIVE_TENANT=1 is the gate
)
def test_enterprise_validate_online_exits_zero() -> None:
    """``keeper-manifest --provider commander validate --online`` exits 0 for enterprise fixture.

    Proof shape expected on stdout::

        ok: keeper-enterprise.v1 (<N> uid_refs); online: <M> enterprise objects
    """
    assert _FIXTURE.exists(), f"Enterprise fixture missing: {_FIXTURE}"

    config_path = Path(os.environ.get("KEEPER_CONFIG", "~/.keeper/config.json")).expanduser()

    env = os.environ.copy()
    env["KEEPER_CONFIG"] = str(config_path)
    # Do not echo secrets into subprocess output.
    env.pop("KEEPER_PASSWORD", None)
    helper_name = os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER", "").strip()
    if helper_name == "profile":
        from tests.live.conftest import _expanded, _load_profile

        profile = _load_profile(os.environ.get("KEEPER_MANIFEST_SMOKE_PROFILE", "default"))
        record_uid = str(profile.get("default_admin_record_uid") or "").strip()
        if not record_uid or record_uid.startswith("<"):
            pytest.skip("live profile does not define default_admin_record_uid")
        env["KEEPER_MANIFEST_LOGIN_HELPER"] = "ksm"
        env["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] = record_uid
        if profile.get("ksm_config"):
            env["KEEPER_MANIFEST_KSM_CONFIG"] = _expanded(profile.get("ksm_config"))
        if profile.get("admin_commander_config"):
            env["KEEPER_CONFIG"] = _expanded(profile.get("admin_commander_config"))
    elif not helper_name:
        # Device-token auth must not inherit KSM-helper env when no login helper is selected.
        env.pop("KEEPER_MANIFEST_LOGIN_HELPER", None)
        env.pop("KEEPER_MANIFEST_KSM_CONFIG", None)
        env.pop("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", None)

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest.cli",
            "--provider",
            "commander",
            "validate",
            str(_FIXTURE),
            "--online",
        ],
        capture_output=True,
        text=True,
        env=env,
    )

    assert result.returncode == 0, (
        f"keeper-manifest --provider commander validate --online exited {result.returncode}.\n"
        f"stderr (last 400 chars): {result.stderr[-400:]}"
    )

    stdout = result.stdout + result.stderr  # CLI may write to either stream
    assert "keeper-enterprise.v1" in stdout, (
        f"Expected 'keeper-enterprise.v1' in output but got:\n{stdout[:600]}"
    )
    assert "online:" in stdout, (
        f"Expected 'online:' summary token in output but got:\n{stdout[:600]}"
    )
    assert "ok:" in stdout, f"Expected 'ok:' prefix in output but got:\n{stdout[:600]}"
