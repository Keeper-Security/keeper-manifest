"""Safe output helpers for migration bridges that materialize secret values."""

from __future__ import annotations

from pathlib import Path

from keeper_manifest.core.path_guard import atomic_write_text


def prepare_plaintext_output(output_dir: Path, *, allow_plaintext: bool) -> None:
    """Require an explicit opt-in before writing a value-bearing manifest.

    Migration bridges necessarily receive plaintext values from their source
    systems. Keeping the default fail-closed prevents an accidental command
    from creating a credential-bearing artifact on disk.
    """
    if not allow_plaintext:
        raise ValueError(
            "refusing to write plaintext migration artifacts; rerun with "
            "--allow-plaintext-output after reviewing the destination"
        )
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    output_dir.chmod(0o700)


def write_private_text(path: Path, content: str) -> None:
    """Atomically write a migration artifact with owner-only permissions."""
    atomic_write_text(path, content, mode=0o600)
