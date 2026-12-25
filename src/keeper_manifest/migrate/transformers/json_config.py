"""JSON-preserving migration replacements for scalar credential values."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_text_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class JsonTransformer(BaseTransformer):
    file_type = "json"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite

        text = _read_text_limited(file_path, label="json source file")
        json.loads(text)  # Refuse to rewrite already malformed JSON.
        lines = text.splitlines()
        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for candidate in candidates:
            by_line[candidate.line_number].append(candidate)
        rewrites = []
        rendered = list(lines)
        for line_number, rows in sorted(by_line.items()):
            if not 1 <= line_number <= len(lines):
                raise ValueError("JSON finding line is outside the document")
            replacement = lines[line_number - 1]
            substitutions = {}
            for candidate in rows:
                key = re.escape(json.dumps(candidate.key_name, ensure_ascii=False))
                pattern = re.compile(
                    r"("
                    + key
                    + r"\s*:\s*)(\"(?:\\.|[^\"\\])*\"|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
                )
                matches = list(pattern.finditer(replacement))
                if len(matches) != 1:
                    raise ValueError(
                        "JSON finding does not identify one scalar key on its source line"
                    )
                match = matches[0]
                placeholder = "${" + candidate.suggested_env_var + "}"
                replacement = (
                    replacement[: match.start(2)]
                    + json.dumps(placeholder)
                    + replacement[match.end(2) :]
                )
                substitutions[placeholder] = candidate.suggested_uid_ref
            rendered[line_number - 1] = replacement
            first = rows[0]
            rewrites.append(
                LineRewrite(
                    line_number,
                    "[credential values redacted]",
                    replacement,
                    first.suggested_uid_ref,
                    f"env:{first.suggested_env_var}",
                    "Replace JSON scalar values with environment placeholders",
                    substitutions,
                )
            )
        json.loads("\n".join(rendered))
        return FileMigrationPlan(
            file_path,
            self.file_type,
            rewrites,
            "",
            {},
            ["JSON remains valid; the application must resolve ${ENV_VAR} placeholders."],
            ["Verify environment interpolation in the consuming application."],
        )
