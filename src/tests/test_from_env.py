"""Tests for the direct .env migration bridge."""

from __future__ import annotations


def test_discover_env_entries_basic(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("DB_PASSWORD=secret123\nAPI_KEY=mykey456\n# comment\n\n")
    from keeper_manifest.migrate.from_env import discover_env_entries

    entries = discover_env_entries(env_file)
    assert len(entries) == 2
    assert any(e.key == "DB_PASSWORD" for e in entries)


def test_discover_env_entries_skips_placeholders(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("KEY=${KEY}\nOTHER=CHANGE_ME\nREAL=actual_value\n")
    from keeper_manifest.migrate.from_env import discover_env_entries

    entries = discover_env_entries(env_file)
    assert len(entries) == 1
    assert entries[0].key == "REAL"


def test_discover_env_entries_directory(tmp_path):
    (tmp_path / ".env").write_text("KEY1=val1\n")
    (tmp_path / ".env.local").write_text("KEY2=val2\n")
    from keeper_manifest.migrate.from_env import discover_env_entries

    entries = discover_env_entries(tmp_path)
    assert len(entries) == 2


def test_write_env_migration_creates_artifacts(tmp_path):
    from keeper_manifest.migrate.from_env import EnvEntry, write_env_migration

    entries = [EnvEntry(source=".env", key="SECRET_KEY", value="abc123")]
    out = tmp_path / "output"
    write_env_migration(entries, out, allow_plaintext=True)
    assert (out / "vault-import.yaml").exists()
    assert (out / "uid-map.yaml").exists()
    assert (out / "MIGRATION-GUIDE.md").exists()
