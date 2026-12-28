"""Level-2 AST/source-invariant ratchet and regression tests for authz, URL, redaction, and parsing families."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.identity import index_unique_by_key, select_unique_by_key
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.redact import _ARGV_REDACTED, _redact_argv
from keeper_manifest.core.safe_text import safe_csv_cell
from keeper_manifest.governance import proposals
from keeper_manifest.integrations import cspm_bridge, eso_bridge, secret_scanner_bridge
from keeper_manifest.policy.engine import _cedar_decision
from keeper_manifest.providers._commander.provider_helpers import _resolve_nested_pam_user_live
from keeper_manifest.shim import _discover, _runtime

_SRC_ROOT = Path(__file__).resolve().parents[2]
_SKIP_DIRS = {"tests", "__pycache__", ".venv", "typings"}

# Held module excluded from current HTTP migration batch.
_REQUESTS_SESSION_ALLOWLIST = frozenset({"keeper_manifest/secrets/_ksm_oidc_shim.py"})
_NET_BOUNDARY_PATH = "keeper_manifest/core/boundaries/net.py"
_RESOURCE_LIMITS_PATH = "keeper_manifest/core/resource_limits.py"


def _iter_prod_py_files() -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = []
    for pkg in ("keeper_manifest", "keeper-manifest-drift-watch", "keeper-manifest-mcp-server"):
        base = _SRC_ROOT / pkg
        if not base.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fn in sorted(filenames):
                if fn.endswith(".py"):
                    path = Path(dirpath) / fn
                    files.append((path, str(path.relative_to(_SRC_ROOT))))
    return files


# ---------------------------------------------------------------------------
# AST / source invariants (HTTP, TLS, deserialization, YAML)
# ---------------------------------------------------------------------------


def test_single_route_outbound_http_and_tls_invariants() -> None:
    http_violations: list[str] = []
    tls_violations: list[str] = []
    for path, rel in _iter_prod_py_files():
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_src = ast.get_source_segment(src, node.func) or ""
                if rel != _NET_BOUNDARY_PATH:
                    if func_src in {
                        "urlopen",
                        "urllib.request.urlopen",
                        "http.client.HTTPConnection",
                        "http.client.HTTPSConnection",
                        "aiohttp.ClientSession",
                    } or func_src.startswith(
                        (
                            "httpx.",
                            "requests.get",
                            "requests.post",
                            "requests.put",
                            "requests.patch",
                            "requests.delete",
                            "requests.head",
                            "requests.request",
                        )
                    ):
                        http_violations.append(f"{rel}:{node.lineno}: {func_src}")
                    if func_src == "requests.Session" and rel not in _REQUESTS_SESSION_ALLOWLIST:
                        http_violations.append(f"{rel}:{node.lineno}: {func_src}")
                if func_src in {"ssl._create_unverified_context", "_create_unverified_context"}:
                    tls_violations.append(f"{rel}:{node.lineno}: {func_src}")
                for kw in node.keywords:
                    if (
                        kw.arg == "verify"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    ):
                        tls_violations.append(f"{rel}:{node.lineno}: verify=False")
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == "check_hostname":
                        if isinstance(node.value, ast.Constant) and node.value.value is False:
                            tls_violations.append(f"{rel}:{node.lineno}: check_hostname=False")
    assert http_violations == [], f"Unguarded outbound HTTP calls: {http_violations}"
    assert tls_violations == [], f"TLS verification disabled: {tls_violations}"


def test_no_unsafe_deserialization_or_raw_yaml_loads() -> None:
    violations: list[str] = []
    banned_imports = {"pickle", "_pickle", "marshal", "shelve"}
    banned_yaml = {
        "yaml.load",
        "yaml.unsafe_load",
        "yaml.full_load",
        "yaml.load_all",
        "yaml.safe_load_all",
    }
    for path, rel in _iter_prod_py_files():
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in banned_imports:
                        violations.append(f"{rel}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in banned_imports:
                    violations.append(f"{rel}:{node.lineno}: from {node.module}")
            elif isinstance(node, ast.Call):
                func_src = ast.get_source_segment(src, node.func) or ""
                if func_src in banned_yaml:
                    violations.append(f"{rel}:{node.lineno}: {func_src}")
                if func_src == "yaml.safe_load" and rel != _RESOURCE_LIMITS_PATH:
                    violations.append(
                        f"{rel}:{node.lineno}: raw yaml.safe_load outside resource_limits"
                    )
    assert violations == [], f"Unsafe deserialization/YAML violations: {violations}"


def test_audited_modules_keep_unique_key_guards() -> None:
    must_contain = {
        "keeper_manifest/providers/_commander_handlers/_pam_core_helpers.py": "select_unique_by_key",
        "keeper_manifest/providers/_commander_handlers/_pam_core_gateway.py": "select_unique_by_key",
        "keeper_manifest/providers/_commander/provider_helpers.py": "select_unique_by_key",
        "keeper_manifest/providers/_commander_handlers/siem.py": "index_unique_by_key",
        "keeper_manifest/providers/_commander_handlers/integrations.py": "index_unique_by_key",
        "keeper_manifest/cli/msp_adoption.py": "index_unique_by_key",
        "keeper_manifest/core/domains/msp/msp_diff.py": "index_unique_by_key",
        "keeper_manifest/providers/_commander/msp.py": "index_unique_by_key",
        "keeper_manifest/providers/k8s_eso_provider.py": "select_unique_by_key",
        "keeper_manifest/cli/_plan_context_helpers.py": "index_unique_by_key",
        "keeper_manifest/providers/_commander_mixins/workflow_epm_epm.py": "index_unique_by_key",
        "keeper_manifest/providers/_commander_cli_builders.py": "select_unique_by_key",
        "keeper_manifest/core/domains/policy/models_policy.py": "duplicate live policy title",
        "keeper_manifest/core/adoption/engine.py": "safe_rich_text",
    }
    for rel, token in must_contain.items():
        text = (_SRC_ROOT / rel).read_text(encoding="utf-8")
        assert token in text, f"Expected invariant token {token!r} missing from {rel}"


# ---------------------------------------------------------------------------
# Family 4: Unique identity resolution
# ---------------------------------------------------------------------------


def test_identity_helpers_fail_closed_on_duplicates() -> None:
    rows = [
        {"name": "app-1", "id": "a"},
        {"name": "APP-1", "id": "b"},
        {"name": "other", "id": "c"},
    ]
    assert (
        select_unique_by_key(rows, key=lambda r: r["name"], target="other", casefold=True)
        == rows[2]
    )
    assert (
        select_unique_by_key(rows, key=lambda r: r["name"], target="missing", casefold=True) is None
    )
    with pytest.raises(OwnershipError, match="ambiguous"):
        select_unique_by_key(
            rows,
            key=lambda r: r["name"],
            target="app-1",
            casefold=True,
            error_factory=lambda msg: OwnershipError(reason=msg),
        )
    with pytest.raises(ValueError, match="duplicate key"):
        index_unique_by_key(rows, key=lambda r: r["name"], casefold=True)


def test_resolve_nested_pam_user_live_rejects_duplicate_uid_ref_and_title() -> None:
    dup_uid = [
        LiveRecord(
            keeper_uid="U1",
            resource_type="pamUser",
            title="alice",
            marker={"uid_ref": "u.a", "title": "alice"},
        ),
        LiveRecord(
            keeper_uid="U2",
            resource_type="pamUser",
            title="alice",
            marker={"uid_ref": "u.a", "title": "alice"},
        ),
    ]
    with pytest.raises(OwnershipError, match="ambiguous"):
        _resolve_nested_pam_user_live({"uid_ref": "u.a", "title": "alice"}, dup_uid)

    dup_title = [
        LiveRecord(
            keeper_uid="U1", resource_type="pamUser", title="alice", marker={"title": "alice"}
        ),
        LiveRecord(
            keeper_uid="U2", resource_type="pamUser", title="alice", marker={"title": "alice"}
        ),
    ]
    with pytest.raises(OwnershipError, match="ambiguous"):
        _resolve_nested_pam_user_live({"title": "alice"}, dup_title)


def test_pam_core_gateway_rejects_duplicate_ksm_app_titles() -> None:
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.planner import Plan
    from keeper_manifest.providers._commander_handlers._pam_core_gateway import _PamCoreGatewayMixin

    class _FakeHandler(_PamCoreGatewayMixin):
        def _ksm_app_rows(self) -> list[dict[str, str]]:
            return [
                {"app_uid": "A1", "app_title": "prod-gw"},
                {"app_uid": "A2", "app_title": "PROD-GW"},
            ]

        def _create_ksm_app(self, _name: str) -> None:
            raise AssertionError("must not create app on ambiguous duplicate")

        def _pam_gateway_new(self, *_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("must not create gateway on ambiguous duplicate")

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="gw.prod",
        resource_type="pamGateway",
        title="prod-gw",
        after={"name": "prod-gw", "ksm_application_name": "prod-gw"},
    )
    plan = Plan(manifest_name="test", changes=[change], order=["gw.prod"])
    with pytest.raises(OwnershipError, match="ambiguous"):
        _FakeHandler().apply_gateway_lifecycle_changes(
            plan, [change], dry_run=False, checkpoint=None
        )


# ---------------------------------------------------------------------------
# Family 6: Redaction, CSV whitespace, bidi logs, Unicode dash args
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("prefix", [" ", "  ", "\u00a0", "\u2000", "\u3000"])
def test_safe_csv_cell_blocks_leading_whitespace_formulas(prefix: str) -> None:
    assert safe_csv_cell(f"{prefix}=SUM(A1:A2)").startswith("'")
    assert safe_csv_cell(f"{prefix}+1").startswith("'")
    assert safe_csv_cell(f"{prefix}-1").startswith("'")
    assert safe_csv_cell(f"{prefix}@cmd").startswith("'")


def test_eso_bridge_sanitize_log_strips_bidi_and_ansi() -> None:
    cleaned = eso_bridge._sanitize_log("ok\u202eevil\u2066\x1b[31mred")
    assert "\u202e" not in cleaned
    assert "\u2066" not in cleaned
    assert "\x1b" not in cleaned
    assert "ok" in cleaned


def test_redact_argv_masks_additional_flags_and_underscores() -> None:
    argv = [
        "tool",
        "--pass",
        "s1",
        "--pwd=s2",
        "--api_token",
        "s3",
        "--client_secret=s4",
        "--ksm_config",
        "s5",
    ]
    redacted = _redact_argv(argv)
    for secret in ("s1", "s2", "s3", "s4", "s5"):
        assert secret not in " ".join(redacted)
    assert _ARGV_REDACTED in redacted


@pytest.mark.parametrize(
    "bad",
    [
        "\u2013json",
        "\u2014help",
        "\u2212v",
        "\uff0djson",
        " --flag",
        "\u00a0--flag",
        "ok\u202ename",
    ],
)
def test_shim_rejects_unicode_dashes_and_invisible_chars(bad: str) -> None:
    with pytest.raises(ValueError):
        _runtime._validate_shim_arg(bad, label="test")
    with pytest.raises(ValueError):
        _discover._validate_discover_arg(bad, label="test")


# ---------------------------------------------------------------------------
# Family 8: Fail-closed severity, Cedar decision, blast radius, repo binding
# ---------------------------------------------------------------------------


def test_cspm_severity_at_least_fails_closed_on_unknown_values() -> None:
    assert cspm_bridge._severity_at_least("high", "medium") is True
    assert cspm_bridge._severity_at_least("low", "high") is False
    assert cspm_bridge._severity_at_least("unknown_sev", "info") is False
    with pytest.raises(cspm_bridge.CspmBridgeError, match="Unknown min_severity"):
        cspm_bridge._severity_at_least("high", "hgih")


def test_cedar_decision_fails_closed_on_conflicts_or_invalid_candidates() -> None:
    assert _cedar_decision(json.dumps({"decision": "ALLOW", "Decision": "DENY"})) is None
    assert (
        _cedar_decision(json.dumps({"decision": "ALLOW", "response": {"decision": "DENY"}})) is None
    )
    assert _cedar_decision(json.dumps({"decision": "ALLOW", "Decision": "MAYBE"})) is None
    assert _cedar_decision(json.dumps({"decision": "ALLOW", "Decision": 123})) is None
    assert (
        _cedar_decision(json.dumps({"decision": "ALLOW", "response": {"Decision": "allow"}}))
        == "ALLOW"
    )
    assert _cedar_decision(json.dumps({"Decision": "DENY"})) == "DENY"


def test_proposals_summarise_blast_radius_flags_errors(caplog: pytest.LogCaptureFixture) -> None:
    with patch(
        "keeper_manifest.governance.blast_radius.blast_radius", side_effect=RuntimeError("boom")
    ):
        with caplog.at_level("WARNING"):
            summary = proposals._summarise_blast_radius("uid.1", {})
    assert summary["blast_radius_unavailable"] is True
    assert summary["error"] == "RuntimeError"
    assert any("blast_radius failed" in rec.message for rec in caplog.records)


def test_secret_scanner_repo_binding_blocks_foreign_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "test-secret-value-123"  # pragma: allowlist secret
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", secret)
    monkeypatch.delenv("SECRET_SCANNER_ALLOWED_REPOS", raising=False)
    payload = json.dumps(
        {
            "alert": {
                "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                "state": "open",
                "html_url": "https://example.test/1",
                "number": 1,
            },
            "repository": {"full_name": "attacker/foreign-repo"},
        }
    ).encode()
    sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    mappings = [
        {
            "secret_type": "aws_access_key_id",  # pragma: allowlist secret
            "keeper_uid_ref": "res.prod-aws",
            "auto_rotate": True,
            "repositories": ["acme/backend"],
        }
    ]
    with patch.object(secret_scanner_bridge, "trigger_rotation") as mock_rot:
        result = secret_scanner_bridge.handle_alert(
            payload,
            sig,
            mappings,
            dry_run=False,
            manifest_repos=["acme/backend", "attacker/foreign-repo"],
        )
    assert result["action"] == "skip"
    assert result["reason"] == "no_mapping"
    mock_rot.assert_not_called()

    payload_2 = json.dumps(
        {
            "alert": {
                "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                "state": "open",
                "html_url": "https://example.test/2",
                "number": 2,
            },
            "repository": {"full_name": "attacker/foreign-repo"},
        }
    ).encode()
    sig_2 = "sha256=" + hmac.new(secret.encode(), payload_2, hashlib.sha256).hexdigest()
    monkeypatch.setenv("SECRET_SCANNER_ALLOWED_REPOS", "acme/backend")
    with pytest.raises(
        secret_scanner_bridge.ScannerBridgeError, match="SECRET_SCANNER_ALLOWED_REPOS"
    ):
        secret_scanner_bridge.handle_alert(
            payload_2,
            sig_2,
            [
                {
                    "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                    "keeper_uid_ref": "res.prod-aws",
                },
            ],
            dry_run=False,
        )

    from keeper_manifest.core.domains.pam.models_secret_scanner import AlertPatternMapping

    validated = AlertPatternMapping(
        secret_type="aws_access_key_id",  # pragma: allowlist secret
        keeper_uid_ref="res.prod-aws",
        repositories=["acme/backend"],
    )
    assert validated.repositories == ["acme/backend"]
