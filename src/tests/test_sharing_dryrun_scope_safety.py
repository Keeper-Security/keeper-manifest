"""Read-only sharing apply must never bootstrap a Keeper folder."""

from __future__ import annotations

import pytest

from keeper_manifest.core.errors import CapabilityError
from tests.test_sharing_apply import _change, _plan, _provider


def test_unscoped_sharing_dry_run_does_not_create_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    provider._folder_uid = None

    def forbidden_create() -> str:
        pytest.fail("dry-run attempted to create the operator project folder")

    monkeypatch.setattr(provider, "_ensure_operator_project_folder", forbidden_create)
    monkeypatch.setattr(
        provider,
        "_resolve_folder_uid_by_path",
        lambda _path: (_ for _ in ()).throw(CapabilityError(reason="folder not found")),
    )

    with pytest.raises(CapabilityError, match="project folder uid"):
        provider._apply_sharing_plan(_plan(_change()), dry_run=True)
