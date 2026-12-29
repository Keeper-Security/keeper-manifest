"""Regression tests for Wave D2 secret redaction and MCP ANSI/BiDi sanitization."""

from __future__ import annotations

import pytest

from keeper_manifest.core.redact import holds_secret, redact

_SYNTH_TOKEN = "Zk3vQw8LpT5nXy2BdR7m+c4/sF6g%2Ba9E"  # pragma: allowlist secret


@pytest.mark.parametrize(
    "url",
    [
        "postgres://admin:synthpw123@db.example.com:5432/app",  # pragma: allowlist secret
        "mysql://root:synthpw123@mysql.example.com/db",  # pragma: allowlist secret
        "mongodb+srv://app:synthpw123@cluster0.example.net/db",  # pragma: allowlist secret
        "redis://:synthpw123@cache.example.com:6379/0",  # pragma: allowlist secret
        "amqp://guest:synthpw123@mq.example.com:5672/vhost",  # pragma: allowlist secret
        "sftp://deploy:synthpw123@files.example.com/drop",  # pragma: allowlist secret
        "ssh://ops:synthpw123@bastion.example.com",  # pragma: allowlist secret
        "ldap://cn=admin:synthpw123@ldap.example.com:389",
    ],
)
def test_non_http_userinfo_urls_are_redacted(url: str) -> None:
    out = redact(url)
    assert "synthpw123" not in out
    assert holds_secret(url)


def test_pgp_private_key_block_is_redacted() -> None:
    block = (
        "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n"  # pragma: allowlist secret
        "Version: GnuPG\n"
        "synthetic-key-body-data\n"
        "-----END PGP PRIVATE KEY BLOCK-----"
    )
    out = redact(block)
    assert "synthetic-key-body-data" not in out
    assert holds_secret(block)


def test_share_link_fragment_allows_plus_slash_percent_and_custom_host_entropy() -> None:
    keeper_link = f"https://keepersecurity.com/vault/share/#{_SYNTH_TOKEN}"
    redacted = redact(f"link={keeper_link}")
    assert "+c4/sF6g%2Ba9E" not in redacted
    assert "Zk3vQw8L" not in redacted
    assert holds_secret(keeper_link)

    custom_high = f"https://vault.custom.example/share#{_SYNTH_TOKEN}"
    assert holds_secret(custom_high)

    # Low-entropy anchors, SPA routes, and bare 22-char Keeper UIDs stay clean.
    assert not holds_secret("https://example.com/page#anchor1234567890abcdef")
    assert not holds_secret("https://example.com/#/route/settings")
    assert not holds_secret("AbCdEfGhIjKlMnOpQrStUv")


def test_query_secret_params_redact_short_values_including_ksm_token() -> None:
    url = "https://example.com/cb?private_key=ab&totp=12&otp=34&session_token=s1&ksm_token=k123"
    out = redact(url)
    for leaked in ("=ab", "=12", "=34", "=s1", "=k123"):
        assert leaked not in out


def test_otpauth_secret_is_fully_masked_without_partial_leakage() -> None:
    uri = "otpauth://totp/Acme:svc?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
    out = redact(uri)
    assert out == "otpauth://totp/Acme:svc?secret=***&issuer=Acme"
    assert "JB" not in out.split("secret=", 1)[1]
    assert "XP" not in out.split("secret=", 1)[1]


def test_keeper_declarative_manager_value_is_scrubbed() -> None:
    payload = {
        "keeper_declarative_manager": (
            '{"manager":"keeper-manifest","note":"\x1b[31mhi\x1b[0m\u202e","token":"abcd123456"}'  # pragma: allowlist secret
        )
    }
    out = redact(payload)
    marker = out["keeper_declarative_manager"]
    assert "\x1b" not in marker
    assert "\u202e" not in marker
    assert "abcd123456" not in marker  # pragma: allowlist secret


def test_mcp_sanitize_structured_content_strips_ansi_and_bidi() -> None:
    import os
    import subprocess
    import sys
    from pathlib import Path

    mcp_root = str(Path(__file__).resolve().parents[2] / "keeper-manifest-mcp-server")
    env = dict(os.environ)
    env["PYTHONPATH"] = (
        f"{mcp_root}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else mcp_root
    )
    script = (
        "from types import SimpleNamespace\n"
        "from keeper_manifest_mcp_server.server import _sanitize_structured_value\n"
        "class _FakeModel(SimpleNamespace):\n"
        "    def model_copy(self, *, update):\n"
        "        data = dict(self.__dict__)\n"
        "        data.update(update)\n"
        "        return _FakeModel(**data)\n"
        "raw = _FakeModel(\n"
        "    content=[_FakeModel(text='ok\\x1b[31m\\u202e')],\n"
        "    structuredContent={\n"
        "        'bad\\x1b[32mkey': 'val\\u202e\\x1b[0m',\n"
        "        'badkey': 'plain',\n"
        "        'nested': [{'note': 'a\\u200bb\\x9b31mc'}],\n"
        "    },\n"
        ")\n"
        "clean = _sanitize_structured_value(raw)\n"
        "assert clean.content[0].text == 'ok'\n"
        "assert set(clean.structuredContent.keys()) == {'badkey', 'badkey (2)', 'nested'}\n"
        "assert clean.structuredContent['badkey'] == 'val'\n"
        "assert clean.structuredContent['badkey (2)'] == 'plain'\n"
        "assert clean.structuredContent['nested'][0]['note'] == 'abc'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
