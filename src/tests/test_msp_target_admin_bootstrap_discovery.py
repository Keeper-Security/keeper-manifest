"""G2 Block 3+4 - plan-time discovery for ``msp-target-admin-bootstrap.v1``.

The provider mixin exposes
``discover_target_admin_bootstrap_users(target_mc)`` which delegates to
:meth:`keeper_manifest.providers._commander_mixins.pam_core._PamCoreMixin.discover_enterprise_for_target_mc`
(Phase E framing fix) so plan-time discover sees the managed-company
tenant, not the MSP-parent scope.

These tests use a tiny fake provider that implements only the bootstrap
mixin plus a stub ``discover_enterprise_for_target_mc`` recorder, so we
can assert the dispatch contract without needing a live Commander
session.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import (
    compute_msp_target_admin_bootstrap_diff,
)
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap import (
    _MspTargetAdminBootstrapMixin,
)


class _RecordingProvider(_MspTargetAdminBootstrapMixin):
    """Minimal provider exposing only the mixin under test + a recorder for the discover call."""

    def __init__(self, *, users: list[dict[str, Any]] | None = None) -> None:
        self._discover_calls: list[tuple[Any, ...]] = []
        self._users = users or []

    def discover_enterprise_for_target_mc(  # noqa: D401
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Record the dispatched ``target_mc`` and return a faked enterprise tree."""
        self._discover_calls.append((target_mc, dry_run))
        return {"users": list(self._users)}


def _manifest(
    *rows: dict[str, Any], target_mc: str | int = 329108
) -> MspTargetAdminBootstrapManifestV1:
    return MspTargetAdminBootstrapManifestV1.model_validate(
        {
            "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
            "target_mc": target_mc,
            "admin_bootstraps": list(rows),
        }
    )


# ---------------------------------------------------------------------------
# Discovery scope contract
# ---------------------------------------------------------------------------


def test_discovery_uses_target_mc_scope() -> None:
    """target_mc=329108 → ``discover_enterprise_for_target_mc(329108)`` is called once."""
    provider = _RecordingProvider(
        users=[
            {"uid_ref": "user.42", "keeper_uid": "42", "email": "a@example.com"},
        ]
    )
    live = provider.discover_target_admin_bootstrap_users(329108)
    assert provider._discover_calls == [(329108, False)]
    assert isinstance(live, list)
    assert live[0]["email"] == "a@example.com"


def test_discovery_returns_user_email_list() -> None:
    """The discovered shape MUST include ``email`` on every row (diff engine contract)."""
    provider = _RecordingProvider(
        users=[
            {"uid_ref": "user.1", "keeper_uid": "1", "email": "alpha@acme.com"},
            {"uid_ref": "user.2", "keeper_uid": "2", "email": "beta@acme.com"},
        ]
    )
    live = provider.discover_target_admin_bootstrap_users(329108)
    emails = [u["email"] for u in live]
    assert emails == ["alpha@acme.com", "beta@acme.com"]
    # diff smoke - confirm the wire from discovery to diff is intact.
    manifest = _manifest({"uid_ref": "new-admin", "email": "admin+new@acme.com"})
    changes = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CREATE


def test_discovery_handles_empty_user_list() -> None:
    """Empty MC user list → all manifest rows feed into CREATE in the diff."""
    provider = _RecordingProvider(users=[])
    live = provider.discover_target_admin_bootstrap_users(329108)
    assert live == []
    manifest = _manifest(
        {"uid_ref": "alpha", "email": "alpha@acme.com"},
        {"uid_ref": "beta", "email": "beta@acme.com"},
    )
    changes = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=live)
    assert [c.kind for c in changes] == [ChangeKind.CREATE, ChangeKind.CREATE]


def test_discovery_handles_msp_string_target() -> None:
    """target_mc='msp' delegates to the same helper - discovery does not crash at MSP scope."""
    provider = _RecordingProvider(
        users=[
            {"uid_ref": "user.msp", "keeper_uid": "msp1", "email": "msp-admin@example.com"},
        ]
    )
    live = provider.discover_target_admin_bootstrap_users("msp")
    # delegate is unchanged - passes the literal 'msp' through.
    assert provider._discover_calls == [("msp", False)]
    assert live == [{"uid_ref": "user.msp", "keeper_uid": "msp1", "email": "msp-admin@example.com"}]


def test_discovery_passes_dry_run_flag_through() -> None:
    """Dry-run discover MUST be threaded through - falls back to legacy MSP scope (Phase E)."""
    provider = _RecordingProvider(users=[])
    provider.discover_target_admin_bootstrap_users(329108, dry_run=True)
    assert provider._discover_calls == [(329108, True)]


# ---------------------------------------------------------------------------
# CLI plan dispatch wiring
# ---------------------------------------------------------------------------


def test_cli_plan_dispatch_recognises_family(tmp_path) -> None:
    """The CLI's ``plan`` command recognises ``msp-target-admin-bootstrap.v1`` and routes to the new path.

    This is an integration-style test: it exercises the same code path the
    Block 9 live smoke will hit, but with the ``mock`` provider so no
    Commander session is required.
    """
    import textwrap

    from click.testing import CliRunner

    from keeper_manifest.cli import main as cli_main_cmd

    yaml_path = tmp_path / "bootstrap.yaml"
    yaml_path.write_text(
        textwrap.dedent(
            f"""\
            schema: {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY}
            target_mc: 329108
            admin_bootstraps:
              - uid_ref: g2-smoke
                email: admin+g2-smoke@example.com
                name: G2 Smoke
            """
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        cli_main_cmd,
        ["--provider", "mock", "plan", str(yaml_path), "--json"],
        catch_exceptions=False,
    )
    # Either an OK plan with a CREATE row, or a clear capability error - must
    # NOT bail with 'family unknown'.
    assert "unknown" not in result.output.lower() or result.exit_code != 1
    # The new family slug should appear somewhere in JSON or stderr.
    combined = (result.output or "") + (result.stderr_bytes or b"").decode("utf-8", "replace")
    assert MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY in combined or "msp_target_admin_bootstrap" in combined
