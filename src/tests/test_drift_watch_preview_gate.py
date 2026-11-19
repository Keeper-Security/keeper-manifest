"""Drift-watch CLI: KEEPER_MANIFEST_PREVIEW substring gate (``drift-watch`` token)."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.cmd_drift_watch import _PREVIEW_GATE_ERROR


def _manifest_file(tmp_path: Path) -> Path:
    path = tmp_path / "pam.yaml"
    path.write_text("schema: pam-environment.v1\nname: drift-gate-test\n", encoding="utf-8")
    return path


def test_drift_watch_unset_preview_refuses_with_gate_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(main, ["drift-watch", str(mf)], catch_exceptions=False)
    assert result.exit_code != 0
    combined = (result.stdout or "") + (result.stderr or "")
    assert _PREVIEW_GATE_ERROR in combined


def test_drift_watch_generic_preview_still_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "1")
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(main, ["drift-watch", str(mf)], catch_exceptions=False)
    assert result.exit_code != 0
    combined = (result.stdout or "") + (result.stderr or "")
    assert _PREVIEW_GATE_ERROR in combined


def test_drift_watch_preview_token_passes_gate_and_calls_watch_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The drift-watch verb dispatches into the sibling distribution
    # `keeper-manifest-drift-watch`. Skip when it's not on the import path
    # (CI's main test job does not install sibling distributions by default).
    pytest.importorskip("keeper_manifest_drift_watch")

    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    seen: list[object] = []

    def fake_watch_loop(cfg: object) -> None:
        seen.append(cfg)

    monkeypatch.setattr("keeper_manifest_drift_watch.drift_watch.watch_loop", fake_watch_loop)
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(main, ["drift-watch", str(mf)], catch_exceptions=False)
    assert result.exit_code == 0
    assert len(seen) == 1
    cfg = seen[0]
    assert getattr(cfg, "manifest_paths", None) == [str(mf)]
    assert getattr(cfg, "dry_run", None) is False


# ---------------------------------------------------------------------------
# --git-poll flag
# ---------------------------------------------------------------------------


def test_drift_watch_git_poll_flag_rejected_without_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--git-poll is still blocked by the preview gate if the token is absent."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(
        main, ["drift-watch", "--git-poll", str(mf)], catch_exceptions=False
    )
    assert result.exit_code != 0
    combined = (result.stdout or "") + (result.stderr or "")
    assert _PREVIEW_GATE_ERROR in combined


def test_drift_watch_git_poll_default_is_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without --git-poll, no TypeError is raised and the daemon loop runs."""
    pytest.importorskip("keeper_manifest_drift_watch")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    seen: list[object] = []

    def fake_watch_loop(cfg: object) -> None:
        seen.append(cfg)

    monkeypatch.setattr("keeper_manifest_drift_watch.drift_watch.watch_loop", fake_watch_loop)
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(main, ["drift-watch", str(mf)], catch_exceptions=False)
    assert result.exit_code == 0, (
        f"expected exit 0, got {result.exit_code}: {result.stdout or ''}{result.stderr or ''}"
    )
    assert len(seen) == 1
    # git_poll defaults to False; may or may not be present on the config object
    # depending on keeper-manifest-drift-watch version.
    assert getattr(seen[0], "git_poll", False) is False


def test_drift_watch_git_poll_flag_accepted_by_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--git-poll is accepted by the CLI and does not raise TypeError.

    When the installed keeper-manifest-drift-watch does not yet accept
    git_poll on WatchConfig, the CLI degrades gracefully (exits 0).
    """
    pytest.importorskip("keeper_manifest_drift_watch")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    seen: list[object] = []

    def fake_watch_loop(cfg: object) -> None:
        seen.append(cfg)

    monkeypatch.setattr("keeper_manifest_drift_watch.drift_watch.watch_loop", fake_watch_loop)
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(
        main, ["drift-watch", "--git-poll", str(mf)], catch_exceptions=False
    )
    assert result.exit_code == 0, (
        f"--git-poll should not crash the CLI; got exit {result.exit_code}: "
        f"{result.stdout or ''}{result.stderr or ''}"
    )
    assert len(seen) == 1


# ---------------------------------------------------------------------------
# KM-27 Stage 1 RED: --state-file & --dedup-ttl-seconds CLI forwarding + gate
# ---------------------------------------------------------------------------


def test_drift_watch_state_flags_still_blocked_without_preview_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    mf = _manifest_file(tmp_path)
    state_file = tmp_path / "health.json"
    result = CliRunner().invoke(
        main,
        [
            "drift-watch",
            "--state-file",
            str(state_file),
            "--dedup-ttl-seconds",
            "1200",
            str(mf),
        ],
        catch_exceptions=False,
    )
    assert result.exit_code != 0
    combined = (result.stdout or "") + (result.stderr or "")
    assert _PREVIEW_GATE_ERROR in combined


def test_drift_watch_cli_forwards_state_file_and_dedup_ttl_flags_and_envvars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("keeper_manifest_drift_watch")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    seen: list[object] = []

    def fake_watch_loop(cfg: object) -> None:
        seen.append(cfg)

    monkeypatch.setattr("keeper_manifest_drift_watch.drift_watch.watch_loop", fake_watch_loop)
    mf = _manifest_file(tmp_path)
    explicit_state = tmp_path / "explicit-state.json"

    res_cli = CliRunner().invoke(
        main,
        [
            "drift-watch",
            "--state-file",
            str(explicit_state),
            "--dedup-ttl-seconds",
            "1800",
            str(mf),
        ],
        catch_exceptions=False,
    )
    assert res_cli.exit_code == 0, res_cli.output
    assert len(seen) == 1
    assert getattr(seen[0], "state_file", None) == str(explicit_state)
    assert getattr(seen[0], "dedup_ttl_seconds", None) == 1800

    # Envvar forwarding when CLI flags are omitted.
    seen.clear()
    env_state = tmp_path / "env-state.json"
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", str(env_state))
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS", "3600")
    res_env = CliRunner().invoke(main, ["drift-watch", str(mf)], catch_exceptions=False)
    assert res_env.exit_code == 0, res_env.output
    assert len(seen) == 1
    assert getattr(seen[0], "state_file", None) == str(env_state)
    assert getattr(seen[0], "dedup_ttl_seconds", None) == 3600
