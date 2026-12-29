"""Tests for ``keeper-manifest migrate from-vault``."""

from __future__ import annotations

from pathlib import Path

import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main


def test_from_vault_mock_generates_manifest(tmp_path: Path) -> None:
    out = tmp_path / "vault"

    result = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-vault",
            "--mock",
            "--allow-plaintext-output",
            "--output",
            str(out),
        ],
    )

    assert result.exit_code == 0, result.output
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert manifest["schema"] == "keeper-vault.v1"
    assert {record["uid_ref"] for record in manifest["records"]} >= {
        "vault.secret.myapp.database",
        "vault.secret.myapp.api",
    }
    assert "Vault" in (out / "MIGRATION-GUIDE.md").read_text(encoding="utf-8")


def test_from_vault_kv2_path_listing(monkeypatch) -> None:
    import json

    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    from keeper_manifest.migrate import from_vault

    calls: list[str] = []

    class Response:
        def __init__(self, keys: list[str]) -> None:
            self._body = json.dumps({"data": {"keys": keys}}).encode("utf-8")

        def __enter__(self) -> Response:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, n: int = -1) -> bytes:
            return self._body if n < 0 else self._body[:n]

    def fake_urlopen(
        req,
        timeout: int,
        allow_localhost: bool = False,
        allow_private_targets: bool = False,
        allow_http: bool = False,
        **_kwargs: object,
    ) -> Response:
        del timeout
        assert allow_localhost is True
        assert allow_private_targets is True
        url = req.full_url
        calls.append(url)
        if url.endswith("/v1/secret/metadata/myapp?list=true"):
            return Response(["db", "nested/"])
        if url.endswith("/v1/secret/metadata/myapp/nested?list=true"):
            return Response(["api"])
        return Response([])

    monkeypatch.setattr(from_vault, "safe_urlopen", fake_urlopen)

    paths = from_vault._vault_list_recursive(
        from_vault.VaultHttpClient("https://vault.example", "token", kv_version=2),
        "secret/myapp",
    )

    assert paths == ["secret/myapp/db", "secret/myapp/nested/api"]
    assert calls == [
        "https://vault.example/v1/secret/metadata/myapp?list=true",
        "https://vault.example/v1/secret/metadata/myapp/nested?list=true",
    ]


def test_from_vault_handles_nested_paths(tmp_path: Path) -> None:
    from keeper_manifest.migrate.from_vault import VaultSecret, write_vault_migration

    out = tmp_path / "vault"
    write_vault_migration(
        [
            VaultSecret(path="secret/team/app/db", values={"password": "redacted"}),
            VaultSecret(path="secret/team/app/nested/api", values={"api_key": "redacted"}),
        ],
        out,
        allow_plaintext=True,
    )

    manifest = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert [record["uid_ref"] for record in manifest["records"]] == [
        "vault.secret.team.app.db",
        "vault.secret.team.app.nested.api",
    ]
