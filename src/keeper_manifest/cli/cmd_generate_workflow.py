"""Generate CI workflow snippets for Keeper Manifest drift checks."""

from __future__ import annotations

from pathlib import Path

import click

_GITHUB_WORKFLOW = """name: Keeper Manifest Drift Check
on: [push, pull_request]
jobs:
  drift-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Set up Python
        uses: actions/setup-python@v5
        with: {python-version: '3.11'}
      - name: Install keeper-manifest
        run: pip install keeper-manifest
      - name: Check for drift
        env:
          KEEPER_CONFIG: ${{ secrets.KEEPER_CONFIG }}
        run: keeper-manifest ci-check --provider commander
"""

_GITLAB_WORKFLOW = """keeper-drift-check:
  stage: test
  image: python:3.11
  script:
    - pip install keeper-manifest
    - keeper-manifest ci-check --provider commander
  variables:
    KEEPER_CONFIG: $KEEPER_CONFIG
"""

_CIRCLECI_WORKFLOW = """version: 2.1
jobs:
  keeper-drift-check:
    docker:
      - image: cimg/python:3.11
    steps:
      - checkout
      - run:
          name: Install keeper-manifest
          command: pip install keeper-manifest
      - run:
          name: Check for drift
          command: keeper-manifest ci-check --provider commander
workflows:
  keeper-manifest:
    jobs:
      - keeper-drift-check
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
@click.option("--dry-run", is_flag=True, help="Print workflow content without writing a file.")
def generate_workflow(platform: str, output_path: Path | None, dry_run: bool) -> None:
    """Generate a CI workflow file for Keeper Manifest drift checks."""
    content = _workflow_content(platform)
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
