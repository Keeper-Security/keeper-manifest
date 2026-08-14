"""Graceful empty-KSM-inventory handling in ``_ksm_app_rows``.

Closes the empty-state bootstrap gap surfaced when applying
``keeper-ksm.v1`` to a fresh MC: Commander's
``secrets-manager app list --format json`` returns ``rc=1`` with empty
stdout when the MC has zero KSM applications. The provider used to
propagate the failure as a ``CapabilityError`` and block discover.
With this patch, an empty payload + benign stderr is treated as the
empty list it actually represents; auth/permission failures still
propagate so safety isn't compromised.
"""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider() -> CommanderCliProvider:
    return CommanderCliProvider(folder_uid="folder-scope")


def test_valid_json_inventory_parses_to_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    """rc=0 + valid JSON → parsed list (regression)."""
    provider = _provider()
    payload = (
        '[{"app_uid": "APPUID1", "app_name": "alpha"}, {"app_uid": "APPUID2", "app_name": "beta"}]'
    )

    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: (
            payload
            if args == ["secrets-manager", "app", "list", "--format", "json"]
            else pytest.fail(f"unexpected _run_cmd: {args}")
        ),
    )

    rows = provider._ksm_app_rows()

    assert rows == [
        {"app_title": "alpha", "app_uid": "APPUID1"},
        {"app_title": "beta", "app_uid": "APPUID2"},
    ]


def test_empty_inventory_rc1_empty_stdout_returns_empty_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """rc=1 + empty stdout + empty stderr → treat as empty inventory."""
    provider = _provider()

    def fake_run(self: Any, args: list[str]) -> str:
        if args == ["secrets-manager", "app", "list", "--format", "json"]:
            raise CapabilityError(
                reason="keeper secrets-manager app list --format json failed (rc=1)",
                next_action="inspect the Commander output above and retry",
                context={"stdout": "", "stderr": ""},
            )
        pytest.fail(f"unexpected _run_cmd: {args}")
        return ""

    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)

    rows = provider._ksm_app_rows()

    assert rows == []
    assert provider._ksm_app_rows_cache == []


def test_empty_inventory_rc1_only_whitespace_stderr_returns_empty_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """rc=1 with whitespace-only stdout/stderr is still benign empty."""
    provider = _provider()

    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: (_ for _ in ()).throw(
            CapabilityError(
                reason="keeper secrets-manager app list --format json failed (rc=1)",
                next_action="inspect the Commander output above and retry",
                context={"stdout": "   \n", "stderr": "\n  "},
            )
        ),
    )

    rows = provider._ksm_app_rows()
    assert rows == []


@pytest.mark.parametrize(
    "stderr_text",
    [
        "Permission denied for KSM operation",
        "User is not authorized to perform this action",
        "Authentication failed: token expired",
        "permission denied",
    ],
)
def test_auth_error_stderr_propagates(monkeypatch: pytest.MonkeyPatch, stderr_text: str) -> None:
    """rc=1 with auth-error stderr → propagates CapabilityError (preserves safety)."""
    provider = _provider()

    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: (_ for _ in ()).throw(
            CapabilityError(
                reason="keeper secrets-manager app list --format json failed (rc=1)",
                next_action="inspect the Commander output above and retry",
                context={"stdout": "", "stderr": stderr_text},
            )
        ),
    )

    with pytest.raises(CapabilityError, match="secrets-manager app list"):
        provider._ksm_app_rows()
