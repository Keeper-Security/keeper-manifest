"""Base transformer interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.resource_limits import read_text_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite
    from keeper_manifest.migrate.scanner import CredentialCandidate

DEFAULT_MIGRATE_MAX_FILE_BYTES = 10 * 1024 * 1024


def _read_text_limited(
    file_path: Path,
    *,
    max_bytes: int = DEFAULT_MIGRATE_MAX_FILE_BYTES,
    label: str = "migration source file",
) -> str:
    """Read a regular non-symlink migration source file under a byte cap."""
    is_junction = getattr(file_path, "is_junction", None)
    if file_path.is_symlink() or (callable(is_junction) and is_junction()):
        raise ValueError(f"Refusing symlink or junction {label}: {file_path}")
    return read_text_limited(
        file_path,
        max_bytes=max_bytes,
        label=label,
        limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
    )


def _read_lines_limited(
    file_path: Path,
    *,
    max_bytes: int = DEFAULT_MIGRATE_MAX_FILE_BYTES,
    label: str = "migration source file",
) -> list[str]:
    """Read lines from a regular non-symlink migration source file under a byte cap."""
    return _read_text_limited(file_path, max_bytes=max_bytes, label=label).splitlines()


class BaseTransformer(ABC):
    """Abstract base for per-file-type migration transformers."""

    file_type: str = "unknown"

    @abstractmethod
    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan: ...

    def apply_rewrite(
        self,
        file_path: Path,
        line_rewrites: list[Any],
        *,
        backup: bool = True,
    ) -> None:
        """Apply line-level rewrites to *file_path*.

        Writes a backup to <file_path>.ksm-backup before modifying.
        """
        from keeper_manifest.migrate.rewriter import _apply_file_rewrites  # noqa: PLC0415

        _apply_file_rewrites(file_path, line_rewrites, backup=backup)

    def sdk_snippet(self, env_vars: list[str], *, config_path: str = "ksm-config.json") -> str:
        return ""


# Import here to avoid circular - FileMigrationPlan lives in plan.py
def _import_plan() -> tuple[type[FileMigrationPlan], type[LineRewrite]]:
    from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

    return FileMigrationPlan, LineRewrite
