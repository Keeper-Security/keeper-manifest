"""PAM discover shim API."""

from __future__ import annotations

from pathlib import Path

from keeper_manifest.shim._runtime import (
    _as_path,
    _capture_direct,
    _optional_path,
    _run_keeper_manifest_main,
)
from keeper_manifest.shim._types import ShimCommandResult


def discover(
    *,
    output: str | Path,
    provider: str | None = None,
    input_path: str | Path | None = None,
    name: str | None = None,
    folder_uid: str | None = None,
) -> ShimCommandResult:
    """Discover unmanaged PAM resources into a starter manifest."""
    output_path = _as_path(output)
    input_path_obj = _optional_path(input_path)
    args = ["discover", "--output", str(output_path)]
    if provider is not None:
        args.extend(["--provider", provider])
    if input_path_obj is not None:
        args.extend(["--input", str(input_path_obj)])
    if name is not None:
        args.extend(["--name", name])
    if folder_uid is not None:
        args.extend(["--folder-uid", folder_uid])

    main_args: list[str] = []
    if provider is not None:
        main_args.extend(["--provider", provider])
    if folder_uid is not None:
        main_args.extend(["--folder-uid", folder_uid])
    main_args.extend(["discover", "--output", str(output_path)])
    if input_path_obj is not None:
        main_args.extend(["--input", str(input_path_obj)])
    if name is not None:
        main_args.extend(["--name", name])
    return _capture_direct(args, lambda: _run_keeper_manifest_main(main_args))
