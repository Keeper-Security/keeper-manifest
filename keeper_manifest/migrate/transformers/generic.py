"""Fallback transformer for unsupported file types."""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.migrate.transformers._base import BaseTransformer

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class GenericTransformer(BaseTransformer):
    def __init__(self, file_type: str = "unknown") -> None:
        self.file_type = file_type

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        rewrites: list[LineRewrite] = []
        for c in candidates:
            rewrites.append(
                LineRewrite(
                    line_number=c.line_number,
                    original_preview=c.context,
                    replacement=f"# KSM-managed: {c.suggested_uid_ref} — manually replace {c.key_name}",
                    uid_ref=c.suggested_uid_ref,
                    ref_notation=f"env:{c.suggested_env_var}",
                    note=f"Manual migration required for {self.file_type} file",
                )
            )

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=textwrap.dedent("""\
                # Inject KSM credentials via:
                #   keeper-manifest run -- <your-command>
            """),
            extra_files={},
            notes=[f"File type '{self.file_type}' — comment annotations only (safe mode)"],
            manual_steps=[
                "Replace credential values manually using the KSM uid_refs listed in comments"
            ],
        )
