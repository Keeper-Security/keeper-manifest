"""Transformer for generic YAML / JSON config files."""

from __future__ import annotations

import json
import re
import textwrap
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.core.boundaries.env_export import render_ksm_env_eval_hint
from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate

_YAML_SCALAR_LINE_RE = re.compile(r"^(\s*)(?:['\"]?[\w_.\-]+['\"]?)\s*:\s*(?![{\[|>]).+$")


class YamlTransformer(BaseTransformer):
    file_type = "yaml"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        lines = _read_lines_limited(file_path, label="yaml source file")
        rewrites: list[LineRewrite] = []

        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            by_line[c.line_number].append(c)

        for line_number, rows in sorted(by_line.items()):
            if len(rows) > 1:
                raise ValueError(
                    f"YAML line {line_number} contains multiple credentials on a single line; "
                    "split onto separate scalar lines before migrating"
                )
            c = rows[0]
            if line_number < 1 or line_number > len(lines):
                raise ValueError(f"YAML finding line {line_number} is outside {file_path}")
            original = lines[line_number - 1]
            if _YAML_SCALAR_LINE_RE.match(original) is None or "{" in original:
                raise ValueError(
                    f"YAML line {line_number} uses inline flow syntax that cannot be safely rewritten"
                )
            uid_ref = c.suggested_uid_ref
            env_var = c.suggested_env_var

            indent_n = len(original) - len(original.lstrip())
            spaces = " " * indent_n

            replacement = (
                f"{spaces}# KSM-managed: {uid_ref} (inject via env: {env_var})\n"
                f'{spaces}{json.dumps(c.key_name)}: "${{{{ {env_var} }}}}"  # or: ${{{env_var}}}'
            )

            rewrites.append(
                LineRewrite(
                    line_number=line_number,
                    original_preview=c.context,
                    replacement=replacement,
                    uid_ref=uid_ref,
                    ref_notation=f"env:{env_var}",
                    note=f"Replace with env-var interpolation; set {env_var} from KSM",
                )
            )

        notes = [
            "Values replaced with env-var references (${ENV_VAR} / ${{{{ ENV_VAR }}}}})",
            "Inject env vars via: keeper-manifest run -- your-process",
            "Framework-specific: Spring Boot, Rails, and most frameworks support env interpolation",
        ]
        manual_steps = [
            "Verify the env-var interpolation syntax for your framework",
            "Spring Boot: use ${ENV_VAR} or @Value annotation",
            "Rails: use ERB <%= ENV['ENV_VAR'] %> or Credentials",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=_yaml_sdk_snippet(candidates),
            extra_files={},
            notes=notes,
            manual_steps=manual_steps,
        )


def _yaml_sdk_snippet(candidates: list[CredentialCandidate]) -> str:
    return textwrap.dedent(f"""\
        # Inject KSM credentials as env vars before starting your app:
        #   keeper-manifest run -- java -jar app.jar
        #   keeper-manifest run -- rails server
        #   keeper-manifest run -- uvicorn app:main
        #
        # Or export and run:
        #   {render_ksm_env_eval_hint()} && java -jar app.jar
    """)
