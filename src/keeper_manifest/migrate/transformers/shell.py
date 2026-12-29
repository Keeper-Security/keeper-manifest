"""Transformer for shell scripts (.sh, .bash, .zsh)."""

from __future__ import annotations

import textwrap
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.core.boundaries import env_export as km_env_export
from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited
from keeper_manifest.migrate.transformers.dotenv import (
    _render_ksm_env_sh,
    _tokenize_shell_assignments,
)

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class ShellTransformer(BaseTransformer):
    file_type = "shell"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        lines = _read_lines_limited(file_path, label="shell source file")
        rewrites: list[LineRewrite] = []

        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            km_env_export.validate_export_var_name(c.key_name, context="shell rewrite")
            km_env_export.validate_export_var_name(c.suggested_env_var, context="ksm-env.sh")
            by_line[c.line_number].append(c)

        for line_number, rows in sorted(by_line.items()):
            if line_number < 1 or line_number > len(lines):
                raise ValueError(f"shell finding line {line_number} is outside {file_path}")
            original = lines[line_number - 1]
            parsed = _tokenize_shell_assignments(original)
            if parsed is None:
                raise ValueError(
                    f"shell line {line_number} cannot be rewritten safely without exposing or "
                    "clobbering command arguments; migrate this line manually"
                )
            indent, tokens = parsed
            remaining = list(rows)
            rendered_chunks: list[str] = []
            substitutions: dict[str, str] = {}
            for has_export, key, raw_tok in tokens:
                match_idx = next(
                    (idx for idx, cand in enumerate(remaining) if cand.key_name == key),
                    None,
                )
                if match_idx is not None:
                    cand = remaining.pop(match_idx)
                    exp_kw = "export " if has_export else ""
                    rendered_chunks.append(
                        f"{indent}# KSM-managed: {cand.suggested_uid_ref}\n"
                        f'{indent}{exp_kw}{key}="${{{cand.suggested_env_var}:?Load credentials with ksm-env.sh first}}"'
                    )
                    substitutions["${" + cand.suggested_env_var + "}"] = cand.suggested_uid_ref
                else:
                    exp_kw = "export " if has_export and not raw_tok.startswith("export") else ""
                    rendered_chunks.append(f"{indent}{exp_kw}{raw_tok}")
            if remaining:
                raise ValueError(
                    f"shell line {line_number} could not match all credential candidates safely"
                )
            first = rows[0]
            keys_label = ", ".join(c.key_name for c in rows)
            rewrites.append(
                LineRewrite(
                    line_number=line_number,
                    original_preview=first.context,
                    replacement="\n".join(rendered_chunks),
                    uid_ref=first.suggested_uid_ref,
                    ref_notation=f"env:{first.suggested_env_var}",
                    note=f"Replaced {keys_label} with KSM fetch",
                    substitutions=substitutions,
                )
            )

        sdk = _shell_sdk_snippet([c.suggested_env_var for c in candidates])
        notes = [
            "Load credentials with the generated ksm-env.sh before running the rewritten script",
            "Set KEEPER_MANIFEST_UID_MAP to the completed uid-map.yaml; configure KSM_CONFIG if needed",
        ]
        manual_steps = [
            "Add `set -euo pipefail` at script top if not present (safety for credential fetch failures)",
            "Test the script in dry-run mode before replacing hardcoded values",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=sdk,
            extra_files={
                "ksm-env.sh": _render_ksm_env_sh(
                    [c.suggested_env_var for c in candidates],
                    [c.suggested_uid_ref for c in candidates],
                )
            },
            notes=notes,
            manual_steps=manual_steps,
        )


def _shell_sdk_snippet(env_vars: list[str]) -> str:
    return textwrap.dedent("""\
        # ── KSM credential fetch (generated by keeper-manifest migrate) ──
        # Complete uid-map.yaml and configure KEEPER_MANIFEST_UID_MAP first.
        # Load the generated exports before running the rewritten script:
        # exports="$(./ksm-env.sh)" && eval "$exports" && ./your-script.sh
    """)
