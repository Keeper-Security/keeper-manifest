"""Base transformer interface."""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite
    from keeper_manifest.migrate.scanner import CredentialCandidate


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
        if backup:
            shutil.copy2(file_path, str(file_path) + ".ksm-backup")

        lines = file_path.read_text(encoding="utf-8").splitlines(keepends=True)
        rewrite_map = {r["line_number"]: r["replacement"] for r in line_rewrites}

        new_lines: list[str] = []
        for i, line in enumerate(lines, start=1):
            if i in rewrite_map:
                new_lines.append(rewrite_map[i] + "\n")
            else:
                new_lines.append(line)

        file_path.write_text("".join(new_lines), encoding="utf-8")

    def sdk_snippet(self, env_vars: list[str], *, config_path: str = "ksm-config.json") -> str:
        return ""


# Import here to avoid circular — FileMigrationPlan lives in plan.py
def _import_plan() -> tuple[type[FileMigrationPlan], type[LineRewrite]]:
    from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

    return FileMigrationPlan, LineRewrite
