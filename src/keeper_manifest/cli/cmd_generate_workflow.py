"""Generate CI workflow snippets for Keeper Manifest drift checks."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import click

_GITHUB_WORKFLOW = """name: Keeper Manifest Drift Check
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  drift-check:
    if: ${{ github.ref_protected && github.ref == 'refs/heads/main' }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - name: Set up Python
        uses: actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97
        with: {python-version: '3.11'}
      - name: Install keeper-manifest
        run: |
          test -f keeper-manifest-requirements.lock || { echo "Hash-locked requirements required"; exit 1; }
          pip install --isolated --only-binary=:all: --require-hashes -r keeper-manifest-requirements.lock
      - name: Materialize scoped KSM config
        env:
          KSM_CONFIG: ${{ secrets.KSM_CONFIG }}
        run: |
          test -n "$KSM_CONFIG" || { echo "Scoped KSM config required"; exit 1; }
          umask 077
          printf '%s' "$KSM_CONFIG" > "$RUNNER_TEMP/km-ksm-config.json"
          echo "KEEPER_MANIFEST_KSM_CONFIG=$RUNNER_TEMP/km-ksm-config.json" >> "$GITHUB_ENV"
      - name: Check for drift
        env:
          KEEPER_MANIFEST_LOGIN_HELPER: ksm
          KEEPER_MANIFEST_KSM_CREDS_RECORD_UID: ${{ secrets.KEEPER_MANIFEST_KSM_CREDS_RECORD_UID }}
          KEEPER_DECLARATIVE_FOLDER: ${{ secrets.KEEPER_DECLARATIVE_FOLDER }}
        run: |
          test -n "$KEEPER_DECLARATIVE_FOLDER" || { echo "Pinned folder UID required"; exit 1; }
          test -f "$KEEPER_MANIFEST_KSM_CONFIG" && test -n "$KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" || { echo "Scoped KSM credentials required"; exit 1; }
          keeper-manifest ci-check __MANIFEST__ --provider commander
      - name: Remove scoped KSM config
        if: always()
        run: rm -f "$RUNNER_TEMP/km-ksm-config.json"
  # A skipped job looks healthy; fail visibly when the branch is not protected.
  drift-check-blocked:
    if: ${{ !(github.ref_protected && github.ref == 'refs/heads/main') }}
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - run: |
          echo "::error::Drift check did not run: protect the main branch"
          exit 1
"""

_GITLAB_WORKFLOW = """keeper-drift-check:
  stage: test
  # Pinned by multi-arch digest; replace with a freshly scanned digest as needed.
  image: python:3.11.11-slim-bookworm@sha256:081075da77b2b55c23c088251026fb69a7b2bf92471e491ff5fd75c192fd38e5
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true"'
  variables:
    KEEPER_MANIFEST_LOGIN_HELPER: ksm
  script:
    - |
      test -f keeper-manifest-requirements.lock || { echo "Hash-locked requirements required"; exit 1; }
      pip install --isolated --only-binary=:all: --require-hashes -r keeper-manifest-requirements.lock
    - |
      test -n "$KEEPER_DECLARATIVE_FOLDER" || { echo "Pinned folder UID required"; exit 1; }
      test -n "$KSM_CONFIG" && test -n "$KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" || { echo "Scoped KSM credentials required"; exit 1; }
      umask 077
      export KEEPER_MANIFEST_KSM_CONFIG="$(mktemp)"
      printf '%s' "$KSM_CONFIG" > "$KEEPER_MANIFEST_KSM_CONFIG"
      trap 'rm -f "$KEEPER_MANIFEST_KSM_CONFIG"' EXIT
      keeper-manifest ci-check __MANIFEST__ --provider commander
"""

_CIRCLECI_WORKFLOW = """version: 2.1
jobs:
  keeper-drift-check:
    docker:
      # Replace with your verified immutable multi-arch digest.
      - image: cimg/python:3.11@sha256:REPLACE_WITH_PINNED_CIMG_PYTHON_DIGEST
    steps:
      - checkout
      - run:
          name: Verify protected branch
          command: |
            # Configure `main` as a protected branch in your VCS and restrict the
            # `keeper-manifest-prod` CircleCI context to protected branches.
            if [ "${CIRCLE_BRANCH:-}" != "main" ] || [ -n "${CIRCLE_PULL_REQUEST:-}" ]; then
              echo "Drift check with scoped credentials is restricted to protected main builds"
              exit 1
            fi
      - run:
          name: Install keeper-manifest
          command: |
            test -f keeper-manifest-requirements.lock || { echo "Hash-locked requirements required"; exit 1; }
            pip install --isolated --only-binary=:all: --require-hashes -r keeper-manifest-requirements.lock
      - run:
          name: Check for drift
          command: |
            test -n "$KEEPER_DECLARATIVE_FOLDER" || { echo "Pinned folder UID required"; exit 1; }
            test -n "$KSM_CONFIG" && test -n "$KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" || { echo "Scoped KSM credentials required"; exit 1; }
            umask 077
            export KEEPER_MANIFEST_KSM_CONFIG="$HOME/.km-ksm-config.json"
            printf '%s' "$KSM_CONFIG" > "$KEEPER_MANIFEST_KSM_CONFIG"
            trap 'rm -f "$KEEPER_MANIFEST_KSM_CONFIG"' EXIT
            export KEEPER_MANIFEST_LOGIN_HELPER=ksm
            keeper-manifest ci-check __MANIFEST__ --provider commander
workflows:
  keeper-manifest:
    jobs:
      - keeper-drift-check:
          context:
            - keeper-manifest-prod
          filters:
            branches:
              only: main
"""


@click.command(name="generate-workflow")
@click.option(
    "--platform",
    type=click.Choice(["github", "gitlab", "circleci"]),
    required=True,
    help="CI platform to generate for.",
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write to a specific path instead of the platform default.",
)
@click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(path_type=Path),
    required=True,
    help="Repo-relative manifest path to check (required).",
)
@click.option("--dry-run", is_flag=True, help="Print workflow content without writing a file.")
def generate_workflow(
    platform: str, output_path: Path | None, manifest_path: Path, dry_run: bool
) -> None:
    """Generate a CI workflow file for Keeper Manifest drift checks."""
    if (
        manifest_path.is_absolute()
        or str(manifest_path).startswith("-")
        or ".." in manifest_path.parts
        or not re.fullmatch(r"[A-Za-z0-9_./-]+", str(manifest_path))
    ):
        raise click.ClickException("--manifest must be a safe repo-relative path without '..'")
    content = _workflow_content(platform).replace("__MANIFEST__", shlex.quote(str(manifest_path)))
    target = output_path or _default_output_path(platform)

    if dry_run:
        click.echo(content, nl=False)
        return

    if platform == "gitlab" and output_path is None and target.exists():
        _append_gitlab_job(target, content)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    click.echo(f"wrote {target}")


def _workflow_content(platform: str) -> str:
    if platform == "github":
        return _GITHUB_WORKFLOW
    if platform == "gitlab":
        return _GITLAB_WORKFLOW
    if platform == "circleci":
        return _CIRCLECI_WORKFLOW
    raise click.ClickException(f"unsupported platform: {platform}")


def _default_output_path(platform: str) -> Path:
    if platform == "github":
        return Path(".github/workflows/keeper-drift-check.yml")
    if platform == "gitlab":
        return Path(".gitlab-ci.yml")
    if platform == "circleci":
        return Path(".circleci/config.yml")
    raise click.ClickException(f"unsupported platform: {platform}")


def _append_gitlab_job(path: Path, content: str) -> None:
    existing = path.read_text(encoding="utf-8")
    if "keeper-drift-check:" in existing:
        return
    separator = "" if existing.endswith("\n") else "\n"
    path.write_text(f"{existing}{separator}\n{content}", encoding="utf-8")
