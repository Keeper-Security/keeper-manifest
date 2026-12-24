"""Transformer for Python source files.

Strategy: conservative comment-and-guide approach.
Direct AST rewriting is too risky without type information.
Instead we:
  1. Add a comment on the flagged line pointing to the KSM record
  2. Generate a ksm_init.py module that loads all env vars from KSM at import time
  3. Show the developer exactly what to change and why
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class PythonTransformer(BaseTransformer):
    file_type = "python"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import (  # noqa: PLC0415
            PRESERVE_SOURCE_LINE_SENTINEL,
            FileMigrationPlan,
            LineRewrite,
        )

        lines = _read_lines_limited(file_path, label="python source file")
        rewrites: list[LineRewrite] = []
        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            by_line[c.line_number].append(c)

        for line_number, rows in sorted(by_line.items()):
            if line_number < 1 or line_number > len(lines):
                continue
            original = lines[line_number - 1]
            indent = len(original) - len(original.lstrip())
            spaces = " " * indent
            comment_lines: list[str] = []
            substitutions: dict[str, str] = {}
            for c in rows:
                comment_lines.append(f"{spaces}# ⚠  MIGRATE TO KSM: {c.suggested_uid_ref}")
                comment_lines.append(
                    f'{spaces}# Replace {c.key_name} with: {c.key_name} = os.environ["{c.suggested_env_var}"]  # KSM-managed'
                )
                substitutions["${" + c.suggested_env_var + "}"] = c.suggested_uid_ref
            pending_refs = ", ".join(c.suggested_uid_ref for c in rows)
            replacement = (
                "\n".join(comment_lines)
                + f"\n{PRESERVE_SOURCE_LINE_SENTINEL}  # KSM-MIGRATION-PENDING: {pending_refs}"
            )
            first = rows[0]
            keys_label = ", ".join(c.key_name for c in rows)
            rewrites.append(
                LineRewrite(
                    line_number=line_number,
                    original_preview=first.context,
                    replacement=replacement,
                    uid_ref=first.suggested_uid_ref,
                    ref_notation=f"env:{first.suggested_env_var}",
                    note=f"Add os.environ read for {keys_label}; load via ksm_init.py",
                    substitutions=substitutions,
                    preserve_source_line=True,
                )
            )

        # Generate ksm_init.py for the project
        env_vars = [(c.suggested_env_var, c.suggested_uid_ref) for c in candidates]
        ksm_init = _render_ksm_init_py(env_vars)
        rel_init = str(file_path.parent.relative_to(source_root) / "ksm_init.py")

        notes = [
            "Python integration requires manual edits; annotations leave hardcoded literals in place",
            "ksm_init.py checks environment readiness; it does not fetch credentials or replace literals",
            "Run: keeper-manifest migrate inject-sdk . --language python for full injection",
        ]
        manual_steps = [
            f"Manually add this sibling-file loader at the top of {file_path.name}:\n"
            + _sibling_init_loader(),
            "Replace hardcoded strings with os.environ reads as shown in the comments",
            "Remove the KSM migration comments after migration is verified",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=ksm_init,
            extra_files={rel_init: ksm_init},
            notes=notes,
            manual_steps=manual_steps,
        )


def _sibling_init_loader() -> str:
    return (
        "import importlib.util as _ksm_importlib\n"
        "from pathlib import Path as _KsmPath\n"
        '_ksm_path = _KsmPath(__file__).resolve().with_name("ksm_init.py")\n'
        '_ksm_spec = _ksm_importlib.spec_from_file_location("_keeper_manifest_sibling_init", _ksm_path)\n'
        "if _ksm_spec is None or _ksm_spec.loader is None:\n"
        '    raise ImportError("Cannot load sibling ksm_init.py")\n'
        "_ksm_module = _ksm_importlib.module_from_spec(_ksm_spec)\n"
        "_ksm_spec.loader.exec_module(_ksm_module)\n"
    )


def _render_ksm_init_py(env_vars: list[tuple[str, str]]) -> str:
    """Render a generated ``ksm_init.py`` module string.

    Built from concrete string chunks so the template never has to embed
    nested triple-quoted Python literals inside another triple-quoted
    f-string (which is a recurring source of ``SyntaxError``).
    """
    env_block_lines = [f"    {var!r},  # KSM: {uid_ref}" for var, uid_ref in env_vars]
    env_block = "\n".join(env_block_lines) if env_block_lines else "    # (no env vars)"

    triple = '"""'
    parts: list[str] = []
    parts.append(triple + "KSM initialization module - generated by keeper-manifest migrate.\n")
    parts.append("\n")
    parts.append("Import this module BEFORE any other application imports to ensure\n")
    parts.append("KSM-managed environment variables are loaded.\n")
    parts.append("\n")
    parts.append("Usage::\n")
    parts.append("\n")
    parts.append("    # In your entry point (main.py / app.py / wsgi.py / manage.py):\n")
    parts.append("    # Add the sibling-file loader shown in MIGRATION-GUIDE.md.\n")
    parts.append("\n")
    parts.append("    # Then your normal imports:\n")
    parts.append("    from myapp import create_app\n")
    parts.append("    ...\n")
    parts.append("\n")
    parts.append("This module is a no-op if KSM_SKIP_INIT is set (useful for tests).\n")
    parts.append(triple + "\n")
    parts.append("from __future__ import annotations\n")
    parts.append("\n")
    parts.append("import os\n")
    parts.append("import sys\n")
    parts.append("\n")
    parts.append("_KSM_ENV_VARS = [\n")
    parts.append(env_block + "\n")
    parts.append("]\n")
    parts.append("\n")
    parts.append("def _load_from_ksm() -> None:\n")
    parts.append('    if os.environ.get("KSM_SKIP_INIT", "").lower() in ("1", "true", "yes"):\n')
    parts.append("        return  # tests / local dev bypass\n")
    parts.append("\n")
    parts.append("    missing = [v for v in _KSM_ENV_VARS if not os.environ.get(v)]\n")
    parts.append("    if not missing:\n")
    parts.append("        return  # all vars already set (e.g. injected by CI/CD)\n")
    parts.append("\n")
    parts.append(
        '    print("[ksm_init] Missing KSM-managed env vars: " + ", ".join(missing), file=sys.stderr)\n'
    )
    parts.append(
        '    print("[ksm_init]    Load these values before startup; see MIGRATION-GUIDE.md", file=sys.stderr)\n'
    )
    parts.append("\n")
    parts.append("\n")
    parts.append("_load_from_ksm()\n")
    return "".join(parts)
