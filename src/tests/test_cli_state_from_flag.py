"""CLI `--state-from` (mock-provider seeding) regressions."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_CAPABILITY, EXIT_CHANGES

SEED_MANIFEST_YAML = """\
schema: keeper-vault.v1
records:
  - uid_ref: rec.demo.state-from.a
    title: "A"
    type: login
    fields:
      - type: login
        value: ["u"]
      - type: password
        value: ["p"]
  - uid_ref: rec.demo.state-from.b
    title: "B"
    type: login
    fields:
      - type: login
        value: ["u"]
      - type: password
        value: ["p"]
  - uid_ref: rec.demo.state-from.c
    title: "C"
    type: login
    fields:
      - type: login
        value: ["u"]
      - type: password
        value: ["p"]
"""

TARGET_TRIM_MANIFEST_YAML = """\
schema: keeper-vault.v1
records:
  - uid_ref: rec.demo.state-from.c
    title: "C"
    type: login
    fields:
      - type: login
        value: ["u"]
      - type: password
        value: ["p"]
"""

LOCKED_SEED_MANIFEST_YAML = """\
schema: keeper-vault.v1
lock:
  mode: enforce
  unlock: gitops
  reason: "release review fixture"
records:
  - uid_ref: rec.review.demo-locked-prod-cred
    title: "Locked production credential"
    type: login
    lock:
      mode: enforce
      reason: "release review fixture"
    fields:
      - type: login
        value: ["svc-prod"]
      - type: password
        value: ["p"]
  - uid_ref: rec.review.demo-locked-signing-key
    title: "Locked signing key"
    type: login
    lock:
      mode: enforce
      reason: "release review fixture"
    fields:
      - type: login
        value: ["signer"]
      - type: password
        value: ["p"]
  - uid_ref: rec.review.demo-unlocked-example
    title: "Mutable companion"
    type: login
    lock:
      mode: "off"
    fields:
      - type: login
        value: ["mutable"]
      - type: password
        value: ["p"]
"""

LOCKED_DELETE_ATTEMPT_YAML = """\
schema: keeper-vault.v1
lock:
  mode: enforce
  unlock: gitops
  reason: "release review fixture"
records:
  - uid_ref: rec.review.demo-unlocked-example
    title: "Mutable companion"
    type: login
    lock:
      mode: "off"
    fields:
      - type: login
        value: ["mutable"]
      - type: password
        value: ["p"]
"""


@pytest.fixture()
def state_from_fixture_pair(tmp_path: Path) -> tuple[Path, Path]:
    seed = tmp_path / "seed-manifest.yaml"
    target = tmp_path / "trim-target.yaml"
    seed.write_text(SEED_MANIFEST_YAML)
    target.write_text(TARGET_TRIM_MANIFEST_YAML)
    return seed, target


def test_state_from_flag_accepts_manifest_path(
    state_from_fixture_pair: tuple[Path, Path],
) -> None:
    runner = CliRunner()
    seed, target = state_from_fixture_pair
    result = runner.invoke(
        main,
        [
            "plan",
            "--state-from",
            str(seed),
            "--allow-delete",
            str(target),
            "--provider",
            "mock",
        ],
        catch_exceptions=False,
    )
    assert "No such option" not in result.output
    assert "Error: No such option" not in result.output


def test_state_from_seeds_mock_provider_before_target_plan(
    state_from_fixture_pair: tuple[Path, Path],
) -> None:
    runner = CliRunner()
    seed, target = state_from_fixture_pair
    result = runner.invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            "--state-from",
            str(seed),
            "--allow-delete",
            str(target),
        ],
        env={"COLUMNS": "140"},
        catch_exceptions=False,
    )
    assert result.exit_code == EXIT_CHANGES, result.output
    assert "-2 delete" in result.output
    assert "rec.demo.state-from.a" in result.output
    assert "rec.demo.state-from.b" in result.output


def test_state_from_with_lock_gate_fires_locked_resource_error(tmp_path: Path) -> None:
    locked = tmp_path / "locked-records-demo.yaml"
    attempt = tmp_path / "attempt-delete-locked.yaml"
    locked.write_text(LOCKED_SEED_MANIFEST_YAML)
    attempt.write_text(LOCKED_DELETE_ATTEMPT_YAML)

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "plan",
            "--state-from",
            str(locked),
            "--allow-delete",
            str(attempt),
            "--provider",
            "mock",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == EXIT_CAPABILITY
    stderrish = result.output + (getattr(result, "stderr", "") or "")
    assert "lock error:" in stderrish
    assert "rec.review.demo-locked-prod-cred" in stderrish
    assert "rec.review.demo-locked-signing-key" in stderrish


def test_state_from_only_applies_with_mock_provider(tmp_path: Path) -> None:
    seed = tmp_path / "s.yaml"
    target = tmp_path / "t.yaml"
    seed.write_text(SEED_MANIFEST_YAML)
    target.write_text(TARGET_TRIM_MANIFEST_YAML)
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "plan",
            "--state-from",
            str(seed),
            str(target),
            "--provider",
            "commander",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == EXIT_CAPABILITY
    out = result.output.lower()
    assert "mock-only" in out or "mock only" in out


def test_state_from_path_must_exist(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.yaml"
    runner = CliRunner()
    tgt = tmp_path / "t.yaml"
    tgt.write_text(TARGET_TRIM_MANIFEST_YAML)
    result = runner.invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            "--state-from",
            str(missing),
            str(tgt),
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == EXIT_CAPABILITY
    assert "traceback" not in result.output.lower()


def test_apply_state_from_works_same_as_plan(tmp_path: Path) -> None:
    locked = tmp_path / "locked-records-demo.yaml"
    attempt = tmp_path / "attempt-delete-locked.yaml"
    locked.write_text(LOCKED_SEED_MANIFEST_YAML)
    attempt.write_text(LOCKED_DELETE_ATTEMPT_YAML)

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "apply",
            "--state-from",
            str(locked),
            "--allow-delete",
            "--yes",
            "--allow-plaintext-credentials",
            str(attempt),
            "--provider",
            "mock",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == EXIT_CAPABILITY
    combined = result.output + (getattr(result, "stderr", "") or "")
    assert "rec.review.demo-locked-prod-cred" in combined
    assert "rec.review.demo-locked-signing-key" in combined
