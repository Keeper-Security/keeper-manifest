"""Tests for .keeperignore support in the migration scanner."""

from __future__ import annotations


def test_keeperignore_loaded_from_root(tmp_path):
    """Patterns in .keeperignore are respected."""
    (tmp_path / ".keeperignore").write_text("*.log\nignored/\n# comment\n\n")
    from keeper_manifest.migrate.scanner import _load_keeperignore

    patterns = _load_keeperignore(tmp_path)
    assert "*.log" in patterns
    assert "ignored/" in patterns
    assert len(patterns) == 2


def test_scan_respects_keeperignore(tmp_path):
    """Files matching .keeperignore are not scanned."""
    ignored_dir = tmp_path / "ignored"
    ignored_dir.mkdir()
    (ignored_dir / "secrets.env").write_text("API_KEY=sk_test_DEMO_FAKE_NOT_A_REAL_KEY_00000000")
    (tmp_path / ".keeperignore").write_text("ignored/\n")
    from keeper_manifest.migrate.scanner import scan_path

    results = scan_path(tmp_path)
    assert all("ignored" not in str(r.file) for r in results)
