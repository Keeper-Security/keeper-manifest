"""Transformer for Docker Compose files."""

from __future__ import annotations

import re
import textwrap
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from keeper_manifest.core.boundaries.env_export import render_ksm_env_eval_hint
from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class DockerComposeTransformer(BaseTransformer):
    file_type = "docker_compose"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        lines = _read_lines_limited(file_path, label="docker-compose source file")
        rewrites: list[LineRewrite] = []

        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c.key_name) is None:
                raise ValueError("Compose environment key is not an identifier")
            by_line[c.line_number].append(c)

        for line_number, rows in sorted(by_line.items()):
            if len(rows) > 1:
                raise ValueError(
                    f"Docker Compose line {line_number} contains multiple credentials on one line"
                )
            c = rows[0]
            if line_number < 1 or line_number > len(lines):
                continue
            original = lines[line_number - 1]
            if "{" in original and not original.lstrip().startswith("-"):
                raise ValueError(
                    f"Docker Compose line {line_number} uses inline flow mapping syntax"
                )
            uid_ref = c.suggested_uid_ref
            env_var = c.suggested_env_var

            # Replace value with env-var reference: KEY=value → KEY=${KEY}
            indent_n = len(original) - len(original.lstrip())
            spaces = " " * indent_n
            if original.lstrip().startswith("-"):
                replacement = f"{spaces}- {c.key_name}=${{{env_var}}}"
            else:
                replacement = f"{spaces}{c.key_name}: ${{{env_var}}}"

            rewrites.append(
                LineRewrite(
                    line_number=c.line_number,
                    original_preview=c.context,
                    replacement=replacement,
                    uid_ref=uid_ref,
                    ref_notation=f"env:{env_var}",
                    note=(
                        f"Replaced hardcoded value with env-var reference. "
                        f"Inject {env_var} via: docker run --env-file .env.ksm ..."
                    ),
                )
            )

        env_file_snippet = _render_docker_env_snippet(candidates)
        override_compose = _render_compose_override(candidates)

        notes = [
            "Values replaced with ${ENV_VAR} references (Docker Compose env-var substitution)",
            "Create a .env file (or pass --env-file) with KSM-injected values",
            "Use `keeper-manifest run -- docker-compose up` to inject from KSM automatically",
        ]
        manual_steps = [
            "Add a `secrets:` block to docker-compose.yml for Docker Swarm / production deployments",
            "Consider using the docker-compose-override.yml generated in the migration folder",
            "Add .env to .gitignore after migration",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=env_file_snippet,
            extra_files={
                "docker-compose.ksm-override.yml": override_compose,
                ".env.ksm-template": _render_env_template(candidates),
            },
            notes=notes,
            manual_steps=manual_steps,
        )


def _render_docker_env_snippet(candidates: list[CredentialCandidate]) -> str:
    vars_list = "\n".join(f"  # {c.key_name} → KSM: {c.suggested_uid_ref}" for c in candidates)
    return textwrap.dedent(f"""\
        # Docker Compose KSM integration snippet
        # Run your compose stack with KSM credentials:
        #
        #   keeper-manifest run -- docker-compose up
        #
        # Or generate a .env file from KSM:
        #   {render_ksm_env_eval_hint()} && docker-compose --env-file /dev/stdin up < <(env)
        #
        # KSM-managed variables:
        {vars_list}
    """)


def _render_compose_override(candidates: list[CredentialCandidate]) -> str:
    return (
        "# Generated environment extension. Attach it to the intended services before use.\n"
        + yaml.safe_dump(
            {
                "x-ksm-managed": {
                    "environment": [f"{c.key_name}=${{{c.suggested_env_var}}}" for c in candidates]
                }
            },
            sort_keys=False,
        )
    )


def _render_env_template(candidates: list[CredentialCandidate]) -> str:
    lines = ["# .env.ksm-template - fill from KSM or use keeper-manifest run"]
    for c in candidates:
        lines.append(f"# KSM record: {c.suggested_uid_ref}")
        lines.append(f"{c.key_name}=")
    return "\n".join(lines) + "\n"
