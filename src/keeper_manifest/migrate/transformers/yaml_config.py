"""Transformer for generic YAML / JSON config files."""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import TYPE_CHECKING

from keeper_manifest.migrate.transformers._base import BaseTransformer

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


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

        lines = file_path.read_text(encoding="utf-8").splitlines()
        rewrites: list[LineRewrite] = []

        for c in candidates:
            if c.line_number < 1 or c.line_number > len(lines):
                continue
            original = lines[c.line_number - 1]
            uid_ref = c.suggested_uid_ref
            env_var = c.suggested_env_var

            indent_n = len(original) - len(original.lstrip())
            spaces = " " * indent_n

            # Replace value with env-var interpolation (works for Spring Boot, Rails, etc.)
            # or a comment pointing to KSM
            replacement = (
                f"{spaces}# KSM-managed: {uid_ref} (inject via env: {env_var})\n"
                f'{spaces}{c.key_name}: "${{{{ {env_var} }}}}"  # or: ${{{env_var}}}'
            )

            rewrites.append(
                LineRewrite(
                    line_number=c.line_number,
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
    return textwrap.dedent("""\
        # Inject KSM credentials as env vars before starting your app:
        #   keeper-manifest run -- java -jar app.jar
        #   keeper-manifest run -- rails server
        #   keeper-manifest run -- uvicorn app:main
        #
        # Or export and run:
        #   eval "$(./ksm-env.sh)" && java -jar app.jar
    """)
