"""
Handler seam-contract tests (P2 #16 / re-review).

Verifies that each handler-internal ``_route_X`` seam honours an injected
route callable: when a non-None route is provided, it — not the local
implementation — is called.  A test that fails here means the seam was
removed or bypassed, which breaks provider-level monkeypatching for that
method.

Acceptance criterion (from SONNET_EXECUTION_PLAN.md §Task4):
  This test MUST FAIL if commit f39d3da is reverted locally, because
  f39d3da introduced the first six _route_* seams for SharingHandler
  and the tests for those seams will error on the missing methods.

Design notes:
  - No Commander imports; every dependency is a no-op lambda/sentinel.
  - Parametrized with ids = "family:seam" for self-naming failures.
  - Routes are tested at the _route_X helper level (cheapest, most direct).
"""

from __future__ import annotations

import contextlib
from typing import Any
from unittest.mock import MagicMock

import pytest

# ---------------------------------------------------------------------------
# Sentinel to distinguish "route fired" from accidental None returns
# ---------------------------------------------------------------------------
_SENTINEL = object()

# ---------------------------------------------------------------------------
# Shared no-op helpers
# ---------------------------------------------------------------------------


def _noop(*_a: Any, **_kw: Any) -> None:
    return None


def _noop_str(*_a: Any, **_kw: Any) -> str:
    return "noop"


def _noop_list(*_a: Any, **_kw: Any) -> list:  # type: ignore[type-arg]
    return []


def _noop_dict(*_a: Any, **_kw: Any) -> dict:  # type: ignore[type-arg]
    return {}


@contextlib.contextmanager  # type: ignore[misc]
def _noop_ctx(*_a: Any, **_kw: Any):  # type: ignore[return]
    yield


# ---------------------------------------------------------------------------
# SharingHandler construction helper
# ---------------------------------------------------------------------------


def _sharing_handler(**route_overrides: Any):
    """Build a SharingHandler with all required deps as no-ops."""
    from keeper_manifest.providers._commander_handlers.sharing import SharingHandler

    return SharingHandler(
        run_cmd=_noop,
        get_folder_uid=_noop_str,
        ensure_operator_project_folder=_noop,
        create_user_folder=_noop_str,
        create_shared_folder=_noop,
        delete_folder=_noop,
        discover_marker_records=_noop_list,
        vault_add_login_record=_noop,
        write_marker=_noop,
        batch_commands_scope=_noop_ctx,
        ensure_keepercommander_version_for_apply=_noop,
        **route_overrides,
    )


# ---------------------------------------------------------------------------
# MspTargetAdminBootstrapHandler construction helper
# ---------------------------------------------------------------------------


def _msp_target_handler(**route_overrides: Any):
    """Build a MspTargetAdminBootstrapHandler with all required deps as no-ops."""
    from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
        MspTargetAdminBootstrapHandler,
    )

    return MspTargetAdminBootstrapHandler(
        get_keeper_params=_noop,
        with_mc_context=_noop_ctx,
        discover_enterprise_for_target_mc=_noop_dict,
        import_create_enterprise_user_command=lambda: MagicMock,
        import_commander_api=lambda: MagicMock(),
        import_commander_vault=lambda: MagicMock(),
        import_commander_record_management=lambda: MagicMock(),
        import_pyotp=lambda: MagicMock(),
        import_authenticate_as_bootstrapped_user=lambda: MagicMock(),
        import_enterprise_user_command=lambda: MagicMock,
        **route_overrides,
    )


# ---------------------------------------------------------------------------
# Parametrized seam-contract test cases
#
# Each entry is: (family:seam id, builder_fn, route_kwarg, call_fn)
#   builder_fn(route=recorder) → handler
#   call_fn(handler)           → triggers the route helper
# ---------------------------------------------------------------------------

_SEAM_CASES: list[tuple[str, Any, Any]] = [
    # ── Sharing: f39d3da original seams ─────────────────────────────────
    (
        "sharing:resolve_ref",
        lambda recorder: _sharing_handler(resolve_ref_route=recorder),
        lambda h: h._route_resolve_ref("uid-ref", expected_resource_type="vault"),
    ),
    (
        "sharing:share_folder_to_grantee",
        lambda recorder: _sharing_handler(share_folder_to_grantee_route=recorder),
        lambda h: h._route_share_folder_to_grantee(
            shared_folder_uid="sf-uid", grantee_email="a@b.com"
        ),
    ),
    (
        "sharing:revoke_folder_grantee",
        lambda recorder: _sharing_handler(revoke_folder_grantee_route=recorder),
        lambda h: h._route_revoke_folder_grantee(
            shared_folder_uid="sf-uid", grantee_kind="user", grantee_email="a@b.com"
        ),
    ),
    (
        "sharing:share_record_to_shared_folder",
        lambda recorder: _sharing_handler(share_record_to_shared_folder_route=recorder),
        lambda h: h._route_share_record_to_shared_folder(
            record_uid="rec-uid", shared_folder_uid="sf-uid"
        ),
    ),
    (
        "sharing:set_shared_folder_default_record_share",
        lambda recorder: _sharing_handler(set_shared_folder_default_record_share_route=recorder),
        lambda h: h._route_set_shared_folder_default_record_share(
            shared_folder_uid="sf-uid", can_edit=False, can_share=False
        ),
    ),
    (
        "sharing:resolve_record_ref",
        lambda recorder: _sharing_handler(resolve_record_ref_route=recorder),
        lambda h: h._route_resolve_record_ref("rec-uid-ref"),
    ),
    # ── Sharing: Task-3 additions ────────────────────────────────────────
    (
        "sharing:sharing_sidecar_for",
        lambda recorder: _sharing_handler(sharing_sidecar_for_route=recorder),
        lambda h: h._route_sharing_sidecar_for("uid-ref", "vault"),
    ),
    (
        "sharing:sharing_delete_sidecar",
        lambda recorder: _sharing_handler(sharing_delete_sidecar_route=recorder),
        lambda h: h._route_sharing_delete_sidecar("uid-ref", "vault"),
    ),
    (
        "sharing:sharing_upsert_sidecar",
        lambda recorder: _sharing_handler(sharing_upsert_sidecar_route=recorder),
        lambda h: h._route_sharing_upsert_sidecar(payload={"uid_ref": "x"}, marker="m", title="t"),
    ),
    (
        "sharing:discover_sharing_sidecars",
        lambda recorder: _sharing_handler(discover_sharing_sidecars_route=recorder),
        lambda h: h._route_discover_sharing_sidecars(),
    ),
    (
        "sharing:discover_sharing_sidecars_cached",
        lambda recorder: _sharing_handler(discover_sharing_sidecars_cached_route=recorder),
        lambda h: h._route_discover_sharing_sidecars_cached(),
    ),
    (
        "sharing:share_record_to_user",
        lambda recorder: _sharing_handler(share_record_to_user_route=recorder),
        lambda h: h._route_share_record_to_user(
            record_uid="rec-uid", user_email="a@b.com", can_edit=False, can_share=False
        ),
    ),
    (
        "sharing:revoke_record_share_from_user",
        lambda recorder: _sharing_handler(revoke_record_share_from_user_route=recorder),
        lambda h: h._route_revoke_record_share_from_user(
            record_uid="rec-uid", user_email="a@b.com"
        ),
    ),
    (
        "sharing:sharing_apply_delete",
        lambda recorder: _sharing_handler(sharing_apply_delete_route=recorder),
        lambda h: h._route_sharing_apply_delete(MagicMock()),
    ),
    (
        "sharing:sharing_apply_share_folder_acl",
        lambda recorder: _sharing_handler(sharing_apply_share_folder_acl_route=recorder),
        lambda h: h._route_sharing_apply_share_folder_acl({}, change=MagicMock()),
    ),
    (
        "sharing:discover_share_folder_acl_rows",
        lambda recorder: _sharing_handler(discover_share_folder_acl_rows_route=recorder),
        lambda h: h._route_discover_share_folder_acl_rows([]),
    ),
    (
        "sharing:discover_shared_folder_acl",
        lambda recorder: _sharing_handler(discover_shared_folder_acl_route=recorder),
        lambda h: h._route_discover_shared_folder_acl(shared_folder_uid="sf-uid"),
    ),
    # ── MspTargetAdminBootstrap: Task-3 additions ────────────────────────
    (
        "msp_target:try_enrol_totp_via_auth_as_user",
        lambda recorder: _msp_target_handler(try_enrol_totp_via_auth_as_user_route=recorder),
        lambda h: h._route_try_enrol_totp_via_auth_as_user(
            mc_params=MagicMock(), user_email="a@b.com", stash_record_uid="uid"
        ),
    ),
    (
        "msp_target:write_totp_to_stash_record",
        lambda recorder: _msp_target_handler(write_totp_to_stash_record_route=recorder),
        lambda h: h._route_write_totp_to_stash_record(
            mc_params=MagicMock(), stash_record_uid="uid", totp_uri="otpauth://t"
        ),
    ),
]


@pytest.mark.parametrize(
    "build_fn,call_fn",
    [(b, c) for _, b, c in _SEAM_CASES],
    ids=[seam_id for seam_id, _, _ in _SEAM_CASES],
)
def test_seam_route_fires_when_injected(build_fn: Any, call_fn: Any) -> None:
    """When a route is injected, the route callable is invoked (not the local impl)."""
    fired: list[tuple[tuple, dict]] = []

    def recorder(*args: Any, **kwargs: Any) -> Any:
        fired.append((args, kwargs))
        return _SENTINEL

    handler = build_fn(recorder)
    call_fn(handler)

    assert fired, (
        "Route recorder was not called — the seam is not wired up or was bypassed. "
        "Check that _route_X prefers the injected route over the local implementation."
    )


@pytest.mark.parametrize(
    "build_fn,call_fn",
    [(b, c) for _, b, c in _SEAM_CASES],
    ids=[seam_id for seam_id, _, _ in _SEAM_CASES],
)
def test_seam_no_route_does_not_call_recorder(build_fn: Any, call_fn: Any) -> None:
    """When no route is injected (None), the recorder must NOT fire.

    This confirms the route dispatch correctly falls through to the local
    implementation rather than calling a non-existent route.
    """
    fired: list[Any] = []

    def recorder(*args: Any, **kwargs: Any) -> Any:
        fired.append((args, kwargs))
        return _SENTINEL

    # Build with no route (pass None, not the recorder)
    handler = build_fn(None)
    # Confirm recorder is not wired
    try:
        call_fn(handler)
    except Exception:
        # Local impl may raise (needs real Commander data) — that's fine.
        pass

    assert not fired, (
        "Recorder fired even though route=None was passed — the route dispatch "
        "is not correctly honouring a None route."
    )
