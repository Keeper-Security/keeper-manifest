"""Transformer for GitHub Actions workflow files."""

from __future__ import annotations

import json
import textwrap
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class GitHubActionsTransformer(BaseTransformer):
    file_type = "github_actions"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        lines = _read_lines_limited(file_path, label="github-actions source file")
        allowed_lines = _step_mapping_lines("\n".join(lines))
        rewrites: list[LineRewrite] = []

        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            if (c.line_number, c.key_name) not in allowed_lines:
                raise ValueError(
                    "GitHub Actions migration supports step env/with mappings only; "
                    "workflow/job or script scopes require manual migration"
                )
            by_line[c.line_number].append(c)

        for line_number, rows in sorted(by_line.items()):
            if len(rows) > 1:
                raise ValueError(
                    f"GitHub Actions line {line_number} contains multiple credentials on one line"
                )
            c = rows[0]
            if line_number < 1 or line_number > len(lines):
                continue
            original = lines[line_number - 1]
            if "{" in original:
                raise ValueError(
                    f"GitHub Actions line {line_number} uses inline flow mapping syntax"
                )
            uid_ref = c.suggested_uid_ref
            env_var = c.suggested_env_var

            indent_n = len(original) - len(original.lstrip())
            spaces = " " * indent_n

            # Replace hardcoded value with GitHub Actions secret reference
            replacement = f"{spaces}{json.dumps(c.key_name)}: ${{{{ env.{env_var} }}}}"

            rewrites.append(
                LineRewrite(
                    line_number=c.line_number,
                    original_preview=c.context,
                    replacement=replacement,
                    uid_ref=uid_ref,
                    ref_notation=f"env:{env_var}",
                    note=(
                        f"Replaced hardcoded value with GitHub Actions secret reference. "
                        f"Load {env_var} with the generated Keeper Action before this step."
                    ),
                )
            )

        ksm_action_step = _render_ksm_action_step(candidates)
        rotate_script = _render_rotate_script(candidates)

        notes = [
            "Values replaced with ${{ env.VAR_NAME }} for subsequent workflow steps",
            "The generated Keeper Action exports values through GitHub's environment file",
        ]
        manual_steps = [
            "Add KSM_CONFIG as a GitHub Actions secret (base64-encoded ksm-config.json)",
            "Replace logical record references in ksm-action-step.yml with real UIDs from uid-map.yaml",
            "Insert the generated Keeper Action before every step that needs these values in each job",
            "Optional: run scripts/rotate-github-secrets.sh in a later step to copy the loaded environment to repository secrets",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=ksm_action_step,
            extra_files={
                "ksm-action-step.yml": ksm_action_step,
                "scripts/rotate-github-secrets.sh": rotate_script,
            },
            notes=notes,
            manual_steps=manual_steps,
        )


def _step_mapping_lines(text: str) -> set[tuple[int, str]]:
    """Locate only workflow positions where GitHub permits the env context."""
    from keeper_manifest.core.resource_limits import check_yaml_alias_budget

    check_yaml_alias_budget(text)
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    found: set[tuple[int, str]] = set()

    def visit(node: yaml.Node, path: tuple[object, ...]) -> None:
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if not isinstance(key, yaml.ScalarNode):
                    continue
                location = (*path, key.value)
                if (
                    len(location) == 6
                    and location[0] == "jobs"
                    and location[2] == "steps"
                    and isinstance(location[3], int)
                    and location[4] in {"env", "with"}
                ):
                    found.add((key.start_mark.line + 1, key.value))
                visit(value, location)
        elif isinstance(node, yaml.SequenceNode):
            for index, value in enumerate(node.value):
                visit(value, (*path, index))

    if root is not None:
        visit(root, ())
    return found


def _render_ksm_action_step(candidates: list[CredentialCandidate]) -> str:
    secrets_block = "\n".join(
        f"{c.suggested_uid_ref}/field/password > env:{c.suggested_env_var}" for c in candidates
    )
    header = (
        "# Insert before steps needing these variables, in each job.\n"
        "# Replace logical record references with real UIDs from uid-map.yaml.\n"
        "# https://docs.keeper.io/keeperpam/secrets-manager/integrations/github-actions\n"
        "# env: destinations persist into subsequent steps and values are masked.\n"
    )
    return header + yaml.safe_dump(
        [
            {
                "name": "Load secrets from KSM",
                "uses": "Keeper-Security/ksm-action@v2",
                "with": {
                    "keeper-secret-config": "${{ secrets.KSM_CONFIG }}",
                    "secrets": secrets_block,
                },
            }
        ],
        sort_keys=False,
    )


def _render_rotate_script(candidates: list[CredentialCandidate]) -> str:
    checks = "\n        ".join(
        f': "${{{c.suggested_env_var}:?Load this value with the Keeper Action in an earlier step}}"'
        for c in candidates
    )
    set_commands = "\n        ".join(
        f'printf %s "${{{c.suggested_env_var}}}" | gh secret set {c.suggested_env_var} --repo "$REPO"'
        for c in candidates
    )
    return textwrap.dedent(f"""\
        #!/usr/bin/env bash
        # rotate-github-secrets.sh - generated by keeper-manifest migrate
        # Syncs KSM credentials -> GitHub repository secrets.
        # Run after rotating credentials in KSM to keep GitHub in sync.
        #
        # Prerequisites: gh CLI authenticated and Keeper Action run in this job
        #
        set -euo pipefail
        REPO="${{GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}}"
        echo "Syncing KSM credentials to GitHub secrets for: $REPO"

        # The Keeper Action persists these variables for subsequent steps.
        {checks}

        # Push to GitHub
        {set_commands}

        echo "[OK] All secrets updated"
    """)
