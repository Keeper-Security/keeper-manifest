"""PAM discover shim API."""

from __future__ import annotations

from pathlib import Path

from keeper_manifest.shim._runtime import (
    _as_path,
    _capture_direct,
    _optional_path,
    _run_keeper_manifest_main,
    _validate_shim_arg,
)
from keeper_manifest.shim._types import ShimCommandResult


def _validate_discover_arg(value: str, *, label: str) -> str:
    return _validate_shim_arg(value, label=label)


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
    output_str = _validate_discover_arg(str(output_path), label="output")
    input_path_obj = _optional_path(input_path)
    input_str = (
        _validate_discover_arg(str(input_path_obj), label="input_path")
        if input_path_obj is not None
        else None
    )
    if provider is not None:
        provider = _validate_discover_arg(provider, label="provider")
    if name is not None:
        name = _validate_discover_arg(name, label="name")
    if folder_uid is not None:
        folder_uid = _validate_discover_arg(folder_uid, label="folder_uid")
    args = ["discover", "--output", output_str]
    if provider is not None:
        args.extend(["--provider", provider])
    if input_str is not None:
        args.extend(["--input", input_str])
    if name is not None:
        args.extend(["--name", name])
    if folder_uid is not None:
        args.extend(["--folder-uid", folder_uid])

    main_args: list[str] = []
    if provider is not None:
        main_args.extend(["--provider", provider])
    if folder_uid is not None:
        main_args.extend(["--folder-uid", folder_uid])
    main_args.extend(["discover", "--output", output_str])
    if input_str is not None:
        main_args.extend(["--input", input_str])
    if name is not None:
        main_args.extend(["--name", name])
    return _capture_direct(args, lambda: _run_keeper_manifest_main(main_args))
