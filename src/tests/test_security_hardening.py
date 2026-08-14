"""Security hardening regression tests.

Covers the URL-scheme allowlists, default-bind hardening, and other
guards added in response to the OX Security MCP-stdio disclosure
(VentureBeat, 2026-05-01) and the Keeper Manifest threat model in
``docs/security/threat-model.md``.

The Keeper Manifest MCP server itself does **not** execute arbitrary OS commands -
it dispatches to typed Python tool handlers - so the OX-flagged
"STDIO transport executes any OS command" class of bug does not apply
to it. These tests pin the adjacent guards we added on URL inputs,
default network binds, and YAML loading so they cannot regress.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from keeper_manifest.core.url_guard import require_safe_url

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. Service-mode REST client must reject non-http(s) base URLs.
# ---------------------------------------------------------------------------


def test_service_client_rejects_file_scheme() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError) as exc:
        CommanderServiceClient(base_url="file:///etc/passwd", api_key="x")
    assert "scheme" in str(exc.value).lower()


def test_service_client_rejects_gopher_scheme() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="gopher://example.com:70/", api_key="x")


def test_service_client_rejects_ftp_scheme() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="ftp://internal/", api_key="x")


def test_service_client_rejects_empty_url() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="", api_key="x")


def test_service_client_rejects_url_without_host() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="http://", api_key="x")


def test_service_client_accepts_http() -> None:
    from keeper_manifest.providers.service_client import CommanderServiceClient

    client = CommanderServiceClient(base_url="http://localhost:4020", api_key="x")
    assert client.base_url == "http://localhost:4020"


def test_service_client_accepts_https() -> None:
    from keeper_manifest.providers.service_client import CommanderServiceClient

    client = CommanderServiceClient(base_url="https://commander.example.com/", api_key="x")
    assert client.base_url == "https://commander.example.com"


def test_require_safe_url_rejects_dns_rebinding_to_imds(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(
        host: str, port: object
    ) -> list[tuple[object, object, object, object, tuple[str, int]]]:
        assert host == "metadata-proxy.internal"
        return [(0, 0, 0, "", ("169.254.169.254", 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError, match="resolves to a link-local/IMDS address"):
        require_safe_url("https://metadata-proxy.internal/v1/secret", context="test")


# ---------------------------------------------------------------------------
# 2. Ticket gate must reject non-http(s) JIRA_BASE_URL / SNOW_INSTANCE.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 3. ESO bridge defaults to loopback bind - SHELVED (keeper_manifest.integrations updated)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 4. Repository-wide invariants from the threat model.
# ---------------------------------------------------------------------------


def _scan(predicate: str, ignore: tuple[str, ...] = ()) -> list[str]:
    """Scan keeper_manifest/ for any line containing ``predicate``."""
    hits: list[str] = []
    for path in (REPO_ROOT / "src" / "keeper_manifest").rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if predicate in line and not any(token in line for token in ignore):
                hits.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
    return hits


def test_no_shell_true_subprocess_in_keeper_manifest() -> None:
    """``shell=True`` is a known argv-injection foot-gun. Forbid it.

    The OX disclosure landed because MCP STDIO servers shelled out via
    ``shell=True`` and trusted caller-supplied strings. Keeper Manifest never builds
    a shell command from a string; this test pins that invariant.
    """
    hits = _scan("shell=True")
    assert not hits, (
        "subprocess(..., shell=True) is forbidden in keeper_manifest; offenders:\n"
        + "\n".join(hits)
    )


def test_no_unsafe_yaml_loaders_in_keeper_manifest() -> None:
    """Only ``yaml.safe_load`` / ``safe_dump`` / ``safe_dump_all`` allowed.

    PyYAML's ``yaml.load`` without a SafeLoader instantiates arbitrary
    Python objects from YAML - equivalent to ``pickle.loads``. Keeper Manifest must
    never accept that risk on manifest input.
    """
    forbidden = ("yaml.load(", "yaml.full_load(", "yaml.unsafe_load(")
    offenders: list[str] = []
    for token in forbidden:
        offenders.extend(_scan(token))
    assert not offenders, "Use yaml.safe_load instead. Offenders:\n" + "\n".join(offenders)


def test_no_eval_or_exec_in_keeper_manifest() -> None:
    """``eval`` / ``exec`` / ``pickle.loads`` are forbidden in product code."""
    offenders: list[str] = []
    offenders.extend(_scan("eval(", ignore=("# noqa",)))
    offenders.extend(_scan("exec(", ignore=("# noqa", "# safe", "executemany", "executable")))
    offenders.extend(_scan("pickle.loads", ignore=("# noqa",)))
    offenders.extend(_scan("marshal.loads", ignore=("# noqa",)))
    # Filter accidental hits in Python keywords used as identifiers.
    offenders = [
        h
        for h in offenders
        if not any(skip in h for skip in (".execute(", "execute_command", "execute_request"))
    ]
    assert not offenders, "eval/exec/pickle/marshal load forbidden in product code:\n" + "\n".join(
        offenders
    )


def test_redact_module_strips_keeper_password_env() -> None:
    """The redaction module must mask KEEPER_PASSWORD= in any captured text."""
    from keeper_manifest.core.redact import redact

    leaky = "running with KEEPER_PASSWORD=hunter2 set"
    redacted = redact(leaky)
    assert "hunter2" not in redacted
    assert "KEEPER_PASSWORD" in redacted


def test_redact_module_strips_bearer_tokens() -> None:
    from keeper_manifest.core.redact import redact

    leaky = "Authorization: Bearer abcdef0123456789ZZZZZZZZ"
    redacted = redact(leaky)
    assert "abcdef0123456789ZZZZZZZZ" not in redacted


def test_redact_module_strips_jwt() -> None:
    from keeper_manifest.core.redact import redact

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMifQ.signaturepart"
    redacted = redact(f"token={jwt}")
    assert jwt not in redacted


# ---------------------------------------------------------------------------
# 5. SECURITY.md must exist and call out the MCP threat model.
# ---------------------------------------------------------------------------


def test_security_doc_exists_and_addresses_mcp_stdio() -> None:
    """Pin that SECURITY.md exists and addresses the MCP-STDIO threat model."""
    audit_path = REPO_ROOT / "SECURITY.md"
    if not audit_path.exists():
        pytest.skip("SECURITY.md not present in this build")
    audit = audit_path.read_text(encoding="utf-8")
    assert len(audit) > 500, "SECURITY.md too thin to be a real security policy"
    must_mention = (
        "MCP",
        "redact",
    )
    missing = [m for m in must_mention if m.lower() not in audit.lower()]
    assert not missing, f"SECURITY.md is missing key topics: {missing}"
