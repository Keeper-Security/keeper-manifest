"""Tests for teardown_orphans_rpc.py (TDD - Track 3).

These are unit tests with a stubbed RPC layer. They do NOT exercise the live
tenant. Live test is gated on ZZ landing confirmation (see status doc SIBLING-T
and evidence 520-*).

The tests verify:
1. discover_enterprise_user_id scans MSP-parent params.enterprise["users"] (legacy).
2. delete_enterprise_user_rpc issues the correct RPC shape.
3. run_teardown dry-run mode never calls delete (MC-scoped discover stubbed).
4. run_teardown success path: MC discover → delete(mc_p, …) → re-query → verified.
5. run_teardown failure path: delete raises → result.success=False, no crash.
6. run_teardown handles already-absent users gracefully.
7. run_teardown does NOT call EnterpriseUserCommand (regression guard for L074).
8. Main entrypoint dry-run exits 0.

See:
    the live-demo orphan cleanup helper
    the cross-scope read vs. owning-scope write rule
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import ANY, patch

import pytest
from keepercommander.commands.msp import SwitchToMcCommand, SwitchToMspCommand

# ---------------------------------------------------------------------------
# MSP switch stubs (run_teardown delete path calls real Commander switch)
# ---------------------------------------------------------------------------


def _clear_msp_globals() -> None:
    import keepercommander.commands.msp as msp_mod

    msp_mod.mc_params_dict.clear()
    msp_mod.current_mc_id = None


def _stub_switch_to_mc_execute(self: Any, params: Any, **kwargs: Any) -> None:
    import keepercommander.commands.msp as msp_mod

    mc_id = int(kwargs["mc"])
    msp_mod.mc_params_dict[mc_id] = FakeParams()
    msp_mod.current_mc_id = mc_id


def _stub_switch_to_msp_execute(self: Any, params: Any, **kwargs: Any) -> None:
    import keepercommander.commands.msp as msp_mod

    msp_mod.current_mc_id = None


@contextmanager
def _patched_msp_switch_for_unit_tests() -> Any:
    _clear_msp_globals()
    try:
        with (
            patch.object(SwitchToMcCommand, "execute", _stub_switch_to_mc_execute),
            patch.object(SwitchToMspCommand, "execute", _stub_switch_to_msp_execute),
        ):
            yield
    finally:
        _clear_msp_globals()


_SCRIPT_PATH = (
    Path(__file__).parent.parent.parent / ".internal" / "demo-helpers" / "teardown_orphans_rpc.py"
)

if not _SCRIPT_PATH.is_file():
    pytest.skip(
        "teardown_orphans_rpc helper is not in git: "
        f"{_SCRIPT_PATH.relative_to(Path(__file__).parent.parent.parent)} lives under "
        "`.internal/`, which is intentionally gitignored (see .gitignore). "
        "Tests require a local copy of the helper on the developer machine.",
        allow_module_level=True,
    )


def _load_module():
    """Load teardown_orphans_rpc as a module (not on sys.path by default)."""
    spec = importlib.util.spec_from_file_location("teardown_orphans_rpc", _SCRIPT_PATH)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    # Python 3.14+ dataclasses expect cls.__module__ to resolve in sys.modules
    # during class body processing; exec_module alone does not register early enough.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_mod = _load_module()


@pytest.fixture(autouse=True)
def _ensure_real_keepercommander_api_module() -> Iterator[None]:
    """Resync ``keepercommander.api`` when other tests leave a stub in ``sys.modules``.

    Some suites replace ``sys.modules[\"keepercommander.api\"]`` with a minimal
    object (for example ``SimpleNamespace`` exposing only ``sync_down``). If the
    parent package attribute and ``sys.modules`` get out of sync, subsequent
    ``from keepercommander import api`` imports can resolve an object that lacks
    ``communicate``, which breaks ``delete_enterprise_user_rpc`` even when tests
    patch ``keepercommander.api.communicate``.
    """
    import importlib

    import keepercommander as kc_pkg

    api_mod = sys.modules.get("keepercommander.api")
    if api_mod is None or not hasattr(api_mod, "communicate"):
        sys.modules.pop("keepercommander.api", None)
        importlib.import_module("keepercommander.api")
        api_mod = sys.modules["keepercommander.api"]
    if getattr(kc_pkg, "api", None) is not api_mod:
        kc_pkg.api = api_mod
    yield


# ---------------------------------------------------------------------------
# Fixtures / samples
# ---------------------------------------------------------------------------


def _make_enterprise_info_json(users: list[dict[str, Any]]) -> str:
    """Build JSON string analogous to Commander enterprise-info array output."""
    return json.dumps(users)


_SAMPLE_USERS_JSON = _make_enterprise_info_json(
    [
        {
            "enterprise_user_id": 1413508096851974,
            "username": "admin+acme-corp-admin@acme.com",
            "status": "invited",
        },
        {
            "enterprise_user_id": 1413516686786566,
            "username": "admin+acme-pam-admin@acme.com",
            "status": "invited",
        },
        {
            "enterprise_user_id": 1413520981753862,
            "username": "admin+acme-policy-admin@acme.com",
            "status": "invited",
        },
        {
            "enterprise_user_id": 1413512391819270,
            "username": "admin+acme-msp-child-admin@acme.com",
            "status": "invited",
        },
        {
            "enterprise_user_id": 1413503801884678,
            "username": "admin+acme-agents-admin@acme.com",
            "status": "invited",
        },
    ]
)


class FakeParams:
    """Minimal stub for KeeperParams (per-instance enterprise dict)."""

    def __init__(self) -> None:
        self.enterprise: dict[str, Any] = {"users": []}


# ---------------------------------------------------------------------------
# Tests: discover_enterprise_user_id (MSP-parent list - legacy helper)
# ---------------------------------------------------------------------------


class TestDiscoverEnterpriseUserId:
    """Legacy helper: MSP-parent cached users list only (does not invoke Commander)."""

    def test_resolves_invited_user_by_email(self) -> None:
        params = FakeParams()
        params.enterprise["users"] = json.loads(_SAMPLE_USERS_JSON)
        uid = _mod.discover_enterprise_user_id(params, "admin+acme-corp-admin@acme.com")
        assert uid == 1413508096851974

    def test_case_insensitive_email_match(self) -> None:
        params = FakeParams()
        params.enterprise["users"] = json.loads(_SAMPLE_USERS_JSON)
        uid = _mod.discover_enterprise_user_id(params, "ADMIN+ACME-PAM-ADMIN@acme.com")
        assert uid == 1413516686786566

    def test_absent_email_returns_none(self) -> None:
        params = FakeParams()
        params.enterprise["users"] = json.loads(_SAMPLE_USERS_JSON)
        uid = _mod.discover_enterprise_user_id(params, "nobody@example.com")
        assert uid is None

    def test_empty_user_list_returns_none(self) -> None:
        params = FakeParams()
        uid = _mod.discover_enterprise_user_id(params, "any@example.com")
        assert uid is None


# ---------------------------------------------------------------------------
# Tests: delete_enterprise_user_rpc
# ---------------------------------------------------------------------------


class TestDeleteEnterpriseUserRpc:
    def test_issues_correct_rpc_shape(self) -> None:
        """delete_enterprise_user_rpc calls api.communicate with the right payload."""
        params = FakeParams()
        communicated: list[dict[str, Any]] = []

        def fake_communicate(p: Any, rq: dict[str, Any]) -> None:
            communicated.append(rq)

        with patch("keepercommander.api.communicate", side_effect=fake_communicate):
            _mod.delete_enterprise_user_rpc(params, 1413508096851974)

        assert len(communicated) == 1
        rq = communicated[0]
        assert rq["command"] == "enterprise_user_delete"
        assert rq["enterprise_user_id"] == 1413508096851974

    def test_does_not_use_enterprise_user_command(self) -> None:
        """The RPC bypass MUST NOT call EnterpriseUserCommand.

        Regression guard for L074: the old approach used EnterpriseUserCommand
        which consulted View-B (sparse for invited users) and failed.
        """
        params = FakeParams()
        enterprise_user_cmd_called = {"n": 0}

        class FakeEnterpriseUserCommand:
            def execute(self, *args: Any, **kwargs: Any) -> None:
                enterprise_user_cmd_called["n"] += 1

        with (
            patch("keepercommander.api.communicate", lambda p, rq: None),
            patch(
                "keepercommander.commands.enterprise.EnterpriseUserCommand",
                FakeEnterpriseUserCommand,
            ),
        ):
            _mod.delete_enterprise_user_rpc(params, 1413508096851974)

        assert enterprise_user_cmd_called["n"] == 0, (
            "EnterpriseUserCommand must NOT be called by the RPC bypass helper. "
            "This is the core L074 regression guard."
        )

    def test_propagates_rpc_errors(self) -> None:
        """RPC errors propagate to the caller (run_teardown handles them)."""
        with patch(
            "keepercommander.api.communicate",
            side_effect=RuntimeError("RPC failed: enterprise_not_found"),
        ):
            with pytest.raises(RuntimeError, match="enterprise_not_found"):
                _mod.delete_enterprise_user_rpc(FakeParams(), 999)


# ---------------------------------------------------------------------------
# Tests: run_teardown (MC-scoped discovery stubbed - no SwitchToMcCommand)
# ---------------------------------------------------------------------------


class TestRunTeardown:
    def test_dry_run_never_calls_delete(self) -> None:
        """Dry-run discovers via MC stub but never calls delete_enterprise_user_rpc."""
        orphans = [("329108", "admin+acme-corp-admin@acme.com")]
        params = FakeParams()

        with (
            patch.object(
                _mod, "discover_enterprise_user_id_mc_scoped", return_value=1413508096851974
            ),
            patch.object(_mod, "delete_enterprise_user_rpc") as mock_delete,
        ):
            summary = _mod.run_teardown(params, orphans, dry_run=True)

        mock_delete.assert_not_called()
        assert len(summary.results) == 1
        assert summary.results[0].success is True

    def test_success_path_discover_delete_verify(self) -> None:
        """Happy path: MC discover ×2 → delete(mc_p,id) → success=True, verified=True."""
        orphans = [("329108", "admin+acme-corp-admin@acme.com")]
        uid = 1413508096851974
        params = FakeParams()

        mc_calls: list[tuple[int, str]] = []

        def fake_mc_discover(p: Any, mc_id: int, email: str) -> int | None:
            mc_calls.append((mc_id, email))
            return uid if len(mc_calls) == 1 else None

        with _patched_msp_switch_for_unit_tests():
            with (
                patch.object(
                    _mod, "discover_enterprise_user_id_mc_scoped", side_effect=fake_mc_discover
                ),
                patch.object(_mod, "delete_enterprise_user_rpc") as mock_delete,
                patch.object(_mod, "time") as mock_time,
            ):
                mock_time.sleep = lambda _: None
                mock_time.strftime = __import__("time").strftime
                summary = _mod.run_teardown(params, orphans, dry_run=False)

        mock_delete.assert_called_once_with(ANY, uid)
        assert summary.results[0].success is True
        assert summary.results[0].verified is True
        assert summary.results[0].enterprise_user_id == uid
        assert mc_calls == [(329108, "admin+acme-corp-admin@acme.com")] * 2

    def test_failure_path_delete_raises(self) -> None:
        """If delete raises, result.success=False, error captured, no crash."""
        orphans = [("329108", "admin+acme-corp-admin@acme.com")]
        params = FakeParams()

        with _patched_msp_switch_for_unit_tests():
            with (
                patch.object(
                    _mod, "discover_enterprise_user_id_mc_scoped", return_value=1413508096851974
                ),
                patch.object(
                    _mod, "delete_enterprise_user_rpc", side_effect=RuntimeError("api error")
                ),
                patch.object(_mod, "time") as mock_time,
            ):
                mock_time.sleep = lambda _: None
                summary = _mod.run_teardown(params, orphans, dry_run=False)

        assert summary.results[0].success is False
        assert "api error" in (summary.results[0].error or "")

    def test_already_absent_user_is_success(self) -> None:
        """MC discover returns none → absent → success=True, no RPC."""
        orphans = [("329108", "admin+acme-corp-admin@acme.com")]
        params = FakeParams()

        with (
            patch.object(_mod, "discover_enterprise_user_id_mc_scoped", return_value=None),
            patch.object(_mod, "delete_enterprise_user_rpc") as mock_delete,
        ):
            summary = _mod.run_teardown(params, orphans, dry_run=False)

        mock_delete.assert_not_called()
        assert summary.results[0].success is True
        assert summary.results[0].verified is True
        assert summary.results[0].enterprise_user_id is None

    def test_multi_orphan_all_succeed(self) -> None:
        """All 5 G4 orphans can be deleted in a single run."""
        uid_map = {
            "admin+acme-corp-admin@acme.com": 1413508096851974,
            "admin+acme-pam-admin@acme.com": 1413516686786566,
            "admin+acme-policy-admin@acme.com": 1413520981753862,
            "admin+acme-msp-child-admin@acme.com": 1413512391819270,
            "admin+acme-agents-admin@acme.com": 1413503801884678,
        }
        orphans = list(_mod._DEFAULT_ORPHANS)
        params = FakeParams()

        discover_counts: dict[str, int] = {}

        def fake_mc(p: Any, mc_id: int, email: str) -> int | None:
            discover_counts[email] = discover_counts.get(email, 0) + 1
            u = uid_map.get(email)
            return u if discover_counts[email] == 1 else None

        with _patched_msp_switch_for_unit_tests():
            with (
                patch.object(_mod, "discover_enterprise_user_id_mc_scoped", side_effect=fake_mc),
                patch.object(_mod, "delete_enterprise_user_rpc"),
                patch.object(_mod, "time") as mock_time,
            ):
                mock_time.sleep = lambda _: None
                summary = _mod.run_teardown(params, orphans, dry_run=False)

        assert len(summary.successes) == 5
        assert len(summary.failures) == 0

    def test_partial_failure_returns_non_zero(self) -> None:
        """If some orphans fail, failures list is non-empty."""
        orphans = [
            ("329108", "ok@example.com"),
            ("329110", "fail@example.com"),
        ]
        params = FakeParams()

        def fake_delete(p: Any, uid: int) -> None:
            if uid == 999:
                raise RuntimeError("delete failed")

        counts: defaultdict[str, int] = defaultdict(int)

        def fake_mc(p: Any, mc_id: int, email: str) -> int | None:
            counts[email] += 1
            if "fail" in email:
                return 999
            assert "ok" in email
            return 1234 if counts[email] == 1 else None

        with _patched_msp_switch_for_unit_tests():
            with (
                patch.object(_mod, "discover_enterprise_user_id_mc_scoped", side_effect=fake_mc),
                patch.object(_mod, "delete_enterprise_user_rpc", side_effect=fake_delete),
                patch.object(_mod, "time") as mock_time,
            ):
                mock_time.sleep = lambda _: None
                summary = _mod.run_teardown(params, orphans, dry_run=False)

        assert len(summary.failures) == 1
        assert summary.failures[0].email == "fail@example.com"


# ---------------------------------------------------------------------------
# Tests: CLI entrypoint
# ---------------------------------------------------------------------------


class TestMain:
    def test_dry_run_exits_zero(self) -> None:
        """--dry-run exits 0 without any login or RPC calls."""
        ret = _mod.main(["--dry-run"])
        assert ret == 0

    def test_dry_run_prints_would_lines(self, capsys: pytest.CaptureFixture[str]) -> None:
        """--dry-run prints 'would: enterprise_user_delete ...' lines."""
        _mod.main(["--dry-run"])
        out = capsys.readouterr().out
        assert "would: enterprise_user_delete" in out
        assert "DRY-RUN" in out
