"""Fallback transformer for structured simple key-value config files."""

from __future__ import annotations

import re
import textwrap
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.core.path_guard import is_symlink_or_junction
from keeper_manifest.core.resource_limits import read_text_limited
from keeper_manifest.migrate.transformers._base import BaseTransformer

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate

_SUPPORTED_SIMPLE_KV_TYPES = frozenset({"properties", "ini", "toml", "unknown"})
_UNSUPPORTED_CODE_SUFFIXES = frozenset(
    {
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".jsx",
        ".tsx",
        ".go",
        ".rb",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".rs",
        ".php",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".swift",
        ".lua",
        ".pl",
        ".pm",
        ".r",
        ".sql",
        ".xml",
        ".html",
        ".css",
    }
)
_SIMPLE_KV_RE = re.compile(r"^([ \t]*)([A-Za-z_][\w_.\-]*)([ \t]*(?:=|:)[ \t]*)(.+)$")
_UNSAFE_UNQUOTED_CHARS = frozenset({" ", "\t", ";", ",", '"', "'", "#", "{", "}", "[", "]", "\\"})


def _parse_simple_kv_line(line: str, *, file_type: str) -> tuple[str, str, str]:
    clean = line.rstrip("\r\n")
    stripped = clean.lstrip(" \t")
    if not stripped or stripped[0] in ("#", ";", "["):
        raise ValueError(f"{file_type} line is not a key-value assignment")
    match = _SIMPLE_KV_RE.match(clean)
    if match is None:
        raise ValueError(f"{file_type} line uses unsupported syntax and cannot be safely rewritten")
    indent, key, sep, val_part = match.groups()
    if file_type in ("toml", "unknown") and ":" in sep:
        raise ValueError(f"{file_type} assignment must use '='")

    val_part = val_part.rstrip(" \t")
    if not val_part:
        raise ValueError(f"{file_type} assignment has an empty value")

    if val_part[0] in ('"', "'"):
        quote = val_part[0]
        if val_part.startswith(quote * 3):
            raise ValueError(f"{file_type} multiline string cannot be rewritten line-by-line")
        idx = 1
        allow_escape = not (file_type == "toml" and quote == "'")
        closed_at = -1
        while idx < len(val_part):
            ch = val_part[idx]
            if allow_escape and ch == "\\":
                idx += 2
                continue
            if ch == quote:
                closed_at = idx
                break
            idx += 1
        if closed_at < 0:
            raise ValueError(f"{file_type} assignment has an unclosed quoted string")
        trailing = val_part[closed_at + 1 :].strip(" \t")
        if trailing:
            raise ValueError(
                f"{file_type} assignment has trailing or compound syntax after quoted value"
            )
    elif any(ch in _UNSAFE_UNQUOTED_CHARS for ch in val_part):
        raise ValueError(f"{file_type} assignment contains compound or non-scalar unquoted syntax")

    return indent, key, sep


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

        if candidates and (
            self.file_type not in _SUPPORTED_SIMPLE_KV_TYPES
            or file_path.suffix.lower() in _UNSUPPORTED_CODE_SUFFIXES
        ):
            raise ValueError(
                f"Automatic rewrite plan generation is not supported for {self.file_type!r} "
                f"file {file_path}; migrate credentials manually"
            )

        rewrites: list[LineRewrite] = []
        if candidates:
            if not file_path.is_file() or is_symlink_or_junction(file_path):
                raise ValueError(
                    f"Cannot read {self.file_type} source file for rewrite planning: {file_path}"
                )
            lines = read_text_limited(
                file_path,
                max_bytes=10 * 1024 * 1024,
                label="migration source file",
                limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            ).splitlines()

            by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
            for c in candidates:
                by_line[c.line_number].append(c)

            for line_number, rows in sorted(by_line.items()):
                if len(rows) > 1:
                    raise ValueError(
                        f"{self.file_type} line {line_number} contains multiple credentials on a "
                        "single line; split onto separate lines before migrating"
                    )
                if line_number < 1 or line_number > len(lines):
                    raise ValueError(
                        f"{self.file_type} finding line {line_number} is outside {file_path}"
                    )
                c = rows[0]
                indent, key, sep = _parse_simple_kv_line(
                    lines[line_number - 1], file_type=self.file_type
                )
                if key != c.key_name:
                    raise ValueError(
                        f"{self.file_type} line {line_number} key {key!r} does not match "
                        f"detected key {c.key_name!r}"
                    )
                uid_ref = c.suggested_uid_ref
                env_var = c.suggested_env_var
                placeholder = "${" + env_var + "}"
                if self.file_type == "toml":
                    replacement = (
                        f'{indent}# KSM-managed: {uid_ref}\n{indent}{key} = "{placeholder}"'
                    )
                else:
                    replacement = (
                        f"{indent}# KSM-managed: {uid_ref}\n{indent}{key}{sep}{placeholder}"
                    )
                rewrites.append(
                    LineRewrite(
                        line_number=line_number,
                        original_preview=c.context,
                        replacement=replacement,
                        uid_ref=uid_ref,
                        ref_notation=f"env:{env_var}",
                        note=f"Replace {key} with env-var reference {placeholder}",
                        substitutions={placeholder: uid_ref},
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
            notes=[f"File type '{self.file_type}' - single-key scalar assignments rewritten"],
            manual_steps=[
                "Ensure your runtime expands ${ENV_VAR} placeholders or apply with --mode keeper-uri"
            ],
        )
