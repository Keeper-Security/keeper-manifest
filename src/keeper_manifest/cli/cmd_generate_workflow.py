"""Generate CI workflow snippets for Keeper Manifest drift checks."""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

import click

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.path_guard import (
    FORBIDDEN_REPO_WRITE_FILENAMES,
    FORBIDDEN_REPO_WRITE_SEGMENTS,
    atomic_write_text,
    expand_macos_root_alias,
    is_symlink_or_junction,
    normalize_path_name,
    reject_symlink_ancestors,
    validate_repo_write_target,
)
from keeper_manifest.core.resource_limits import ResourceLimitError, read_text_limited

_MAX_WORKFLOW_BYTES = 1 * 1024 * 1024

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
      KEEPER_MANIFEST_KSM_CONFIG="$(mktemp)"
      export KEEPER_MANIFEST_KSM_CONFIG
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
            KEEPER_MANIFEST_KSM_CONFIG="$HOME/.km-ksm-config.json"
            export KEEPER_MANIFEST_KSM_CONFIG
            printf '%s' "$KSM_CONFIG" > "$KEEPER_MANIFEST_KSM_CONFIG"
            trap 'rm -f "$KEEPER_MANIFEST_KSM_CONFIG"' EXIT
            KEEPER_MANIFEST_LOGIN_HELPER=ksm
            export KEEPER_MANIFEST_LOGIN_HELPER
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


def _normalize_manifest_path(manifest_path: PurePath) -> str:
    """Validate *manifest_path* as a safe repo-relative path and return POSIX spelling."""
    raw = os.fspath(manifest_path)
    win_path = PureWindowsPath(raw)
    posix_path = PurePosixPath(raw)
    normalized = win_path.as_posix()
    if (
        not raw
        or manifest_path.is_absolute()
        or win_path.is_absolute()
        or posix_path.is_absolute()
        or bool(win_path.drive)
        or bool(win_path.root)
        or raw.startswith(("/", "\\", "-"))
        or normalized.startswith(("/", "-"))
        or ".." in manifest_path.parts
        or ".." in win_path.parts
        or ".." in posix_path.parts
        or not re.fullmatch(r"[A-Za-z0-9_./-]+", normalized)
    ):
        raise click.ClickException("--manifest must be a safe repo-relative path without '..'")
    return normalized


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
    normalized_manifest = _normalize_manifest_path(manifest_path)
    content = _workflow_content(platform).replace("__MANIFEST__", shlex.quote(normalized_manifest))
    target = output_path or _default_output_path(platform)

    if dry_run:
        km_output.emit_terminal_raw(content, nl=False)
        return

    try:
        root_for_write = _validate_workflow_output_target(
            target,
            platform=platform,
            is_default_output=output_path is None,
        )
        if platform == "gitlab" and output_path is None and target.exists():
            _append_gitlab_job(target, content, root=root_for_write)
        else:
            atomic_write_text(target, content, mode=0o600, root=root_for_write)
    except (OSError, ResourceLimitError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    km_output.emit_terminal(f"wrote {target}")


def _validate_workflow_output_target(
    target: Path,
    *,
    platform: str,
    is_default_output: bool,
) -> Path | None:
    raw = os.fspath(target)
    if not raw or raw.startswith("-"):
        raise ValueError(f"unsafe workflow output path refused: {target!r}")
    cwd = Path.cwd()
    cwd_abs = cwd.absolute()
    cwd_res = cwd.resolve()
    allow_circleci_default = (
        is_default_output and platform == "circleci" and target == Path(".circleci/config.yml")
    )
    allow_dots = (
        frozenset({".gitlab-ci.yml"}) if is_default_output and platform == "gitlab" else frozenset()
    )
    if not target.is_absolute():
        if not allow_circleci_default:
            validate_repo_write_target(
                target,
                label="workflow output",
                allow_dot_filenames=allow_dots,
                allow_github_workflows=True,
            )
        reject_symlink_ancestors(target, cwd, label="workflow output")
        if is_symlink_or_junction(target) or is_symlink_or_junction(target.parent):
            raise ValueError(f"refusing to write symlink path: {target}")
        return cwd
    target_abs = target.absolute()
    target_alias = expand_macos_root_alias(target_abs)
    resolved = target.resolve(strict=False)
    if (
        target_abs.is_relative_to(cwd_abs)
        or target_alias.is_relative_to(cwd_res)
        or resolved.is_relative_to(cwd_res)
    ):
        rel = (
            target_abs.relative_to(cwd_abs)
            if target_abs.is_relative_to(cwd_abs)
            else (
                target_alias.relative_to(cwd_res)
                if target_alias.is_relative_to(cwd_res)
                else resolved.relative_to(cwd_res)
            )
        )
        validate_repo_write_target(
            rel,
            label="workflow output",
            allow_dot_filenames=allow_dots,
            allow_github_workflows=True,
        )
        reject_symlink_ancestors(target, cwd, label="workflow output")
        if is_symlink_or_junction(target) or is_symlink_or_junction(target.parent):
            raise ValueError(f"refusing to write symlink path: {target}")
        return cwd
    for part in (*target.parts, *resolved.parts):
        if normalize_path_name(part) in {
            normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
        }:
            raise ValueError(f"workflow output targets forbidden directory {part!r}: {target}")
    if normalize_path_name(target.name) in {
        normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_FILENAMES
    }:
        raise ValueError(f"workflow output targets forbidden filename {target.name!r}: {target}")
    if is_symlink_or_junction(target) or is_symlink_or_junction(target.parent):
        raise ValueError(f"refusing to write symlink path: {target}")
    return None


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


def _append_gitlab_job(path: Path, content: str, *, root: Path | None = None) -> None:
    existing = read_text_limited(
        path,
        max_bytes=_MAX_WORKFLOW_BYTES,
        label=str(path),
        limit_name="WORKFLOW_MAX_BYTES",
    )
    if "keeper-drift-check:" in existing:
        return
    separator = "" if existing.endswith("\n") else "\n"
    atomic_write_text(path, f"{existing}{separator}\n{content}", mode=0o600, root=root)
