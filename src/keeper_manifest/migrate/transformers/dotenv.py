"""Transformer for .env files - the highest-impact migration target."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.core.boundaries import env_export as km_env_export
from keeper_manifest.core.path_guard import is_symlink_or_junction
from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class DotenvTransformer(BaseTransformer):
    file_type = "dotenv"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        source_lines = (
            _read_lines_limited(file_path, label="dotenv source file")
            if is_symlink_or_junction(file_path) or file_path.exists()
            else None
        )
        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c.key_name) is None:
                raise ValueError("dotenv source key is not an environment identifier")
            km_env_export.validate_export_var_name(c.suggested_env_var, context="ksm-env.sh")
            by_line[c.line_number].append(c)

        rewrites: list[LineRewrite] = []
        for line_number, rows in sorted(by_line.items()):
            raw_line = (
                source_lines[line_number - 1]
                if source_lines is not None and 1 <= line_number <= len(source_lines)
                else None
            )
            parsed = _tokenize_shell_assignments(raw_line) if raw_line is not None else None
            if len(rows) == 1 and (parsed is None or len(parsed[1]) == 1):
                if raw_line is not None and parsed is None:
                    raise ValueError(
                        f"dotenv line {line_number} uses unsupported syntax for automatic rewrite"
                    )
                c = rows[0]
                rewrites.append(
                    LineRewrite(
                        line_number=line_number,
                        original_preview=c.context,
                        replacement=f"{c.key_name}=  # KSM-managed: {c.suggested_uid_ref}",
                        uid_ref=c.suggested_uid_ref,
                        ref_notation=f"env:{c.suggested_env_var}",
                        note=f"Moved {c.key_name} to KSM record {c.suggested_uid_ref}",
                    )
                )
                continue

            if parsed is None:
                raise ValueError(
                    f"dotenv line {line_number} contains multiple credentials or unsupported compound syntax"
                )
            indent, tokens = parsed
            remaining = list(rows)
            rendered_lines: list[str] = []
            substitutions: dict[str, str] = {}
            for _has_exp, key, raw_tok in tokens:
                match_idx = next(
                    (idx for idx, cand in enumerate(remaining) if cand.key_name == key),
                    None,
                )
                if match_idx is not None:
                    cand = remaining.pop(match_idx)
                    rendered_lines.append(
                        f"{indent}{key}=  # KSM-managed: {cand.suggested_uid_ref}"
                    )
                    substitutions["${" + cand.suggested_env_var + "}"] = cand.suggested_uid_ref
                else:
                    rendered_lines.append(f"{indent}{raw_tok}")
            if remaining:
                raise ValueError(
                    f"dotenv line {line_number} could not match all credential candidates safely"
                )
            first = rows[0]
            keys_label = ", ".join(c.key_name for c in rows)
            rewrites.append(
                LineRewrite(
                    line_number=line_number,
                    original_preview=first.context,
                    replacement="\n".join(rendered_lines),
                    uid_ref=first.suggested_uid_ref,
                    ref_notation=f"env:{first.suggested_env_var}",
                    note=f"Moved {keys_label} to KSM records",
                    substitutions=substitutions,
                )
            )

        # Generate ksm-env.sh alongside the .env file
        env_vars = [c.suggested_env_var for c in candidates]
        uid_refs = [c.suggested_uid_ref for c in candidates]
        ksm_env_sh = _render_ksm_env_sh(env_vars, uid_refs)

        eval_hint = km_env_export.render_ksm_env_eval_hint()
        notes = [
            f"Original .env backed up as {file_path.name}.ksm-backup",
            f"Load environment via: {eval_hint} after configuring the UID map",
            "Add .env to .gitignore after migration - it now contains only placeholders",
        ]
        manual_steps = [
            f"Add `{eval_hint}` to your app startup script",
            "Set KEEPER_MANIFEST_UID_MAP to the completed uid-map.yaml path; configure KSM_CONFIG if needed",
            "Update .gitignore to exclude .env if not already present",
            "Rotate all credentials in KSM after confirming access works",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=ksm_env_sh,
            extra_files={"ksm-env.sh": ksm_env_sh},
            notes=notes,
            manual_steps=manual_steps,
        )


def _render_ksm_env_sh(env_vars: list[str], uid_refs: list[str]) -> str:
    if len(env_vars) != len(uid_refs):
        raise ValueError("invalid generated environment identifiers")
    validated_names = [
        km_env_export.validate_export_var_name(name, context="ksm-env.sh") for name in env_vars
    ]
    refs = dict(zip(validated_names, uid_refs))
    return f"""#!/usr/bin/env bash
# Generated by keeper-manifest migrate. This prints shell-quoted exports.
# Usage: exports="$(./ksm-env.sh)" && eval "$exports"
# Set KEEPER_MANIFEST_UID_MAP to your completed UID map. KSM_CONFIG is optional.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${{BASH_SOURCE[0]}}")" && pwd)"
python3 -I - "${{KEEPER_MANIFEST_UID_MAP:-$SCRIPT_DIR/uid-map.yaml}}" <<'KEEPER_MANIFEST_PY'
import os
import sys
from pathlib import Path
from keeper_manifest.core.boundaries.env_export import render_posix_export_line
from keeper_manifest.core.credential_refs import CredentialResolver, KsmRef
from keeper_manifest.migrate.rewriter import load_uid_map

REFERENCES = {refs!r}
try:
    uid_map = load_uid_map(Path(sys.argv[1]))
    resolver = CredentialResolver(ksm_config_path=os.environ.get("KSM_CONFIG") or None)
    exports = []
    for name, reference in REFERENCES.items():
        uid = uid_map.get(reference)
        if not uid or uid.startswith("<") or uid == "PASTE_UID_HERE":
            raise ValueError("complete the UID map before loading credentials")
        value = resolver.resolve(KsmRef(uid=uid))
        exports.append(render_posix_export_line(name, value, context="ksm-env.sh"))
except Exception:
    print("KSM credential loading failed; check the UID map and KSM configuration", file=sys.stderr)
    sys.exit(1)
print("\\n".join(exports))
KEEPER_MANIFEST_PY
"""


_ASSIGN_TOKEN_RE = re.compile(
    r"(export\s+)?([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)"
    r'(?:"(?:\\.|[^"\\])*"|\x27[^\x27]*\x27|[^\s#\x27";]*)'
)


def _tokenize_shell_assignments(line: str) -> tuple[str, list[tuple[bool, str, str]]] | None:
    """Parse a line composed solely of one or more ``[export] KEY=VALUE`` assignments."""
    indent_len = len(line) - len(line.lstrip(" \t"))
    indent = line[:indent_len]
    pos = indent_len
    n = len(line)
    tokens: list[tuple[bool, str, str]] = []
    inherited_export = False
    while pos < n:
        while pos < n and line[pos] in " \t;":
            if line[pos] == ";":
                inherited_export = False
            pos += 1
        if pos >= n or line[pos] == "#":
            break
        m = _ASSIGN_TOKEN_RE.match(line, pos)
        if m is None:
            return None
        explicit_exp = bool(m.group(1))
        if explicit_exp:
            inherited_export = True
        key = m.group(2)
        raw_tok = line[m.start() : m.end()].strip()
        tokens.append((explicit_exp or inherited_export, key, raw_tok))
        pos = m.end()
        if pos < n and line[pos] not in " \t;#":
            return None
    return (indent, tokens) if tokens else None
