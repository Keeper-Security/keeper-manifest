"""Tests for the km_describe_family MCP tool."""


def test_km_describe_family_importable():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

    assert callable(km_describe_family)


def test_km_describe_family_known_family():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

    result = km_describe_family("keeper-vault.v1")
    assert isinstance(result, dict)
    assert "family_id" in result or "schema" in result or "description" in result


def test_km_describe_family_unknown_family():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

    result = km_describe_family("nonexistent-family.v99")
    assert isinstance(result, dict)
    assert "error" in result or result.get("found") is False or "not found" in str(result).lower()


def test_km_describe_family_returns_dict():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

    result = km_describe_family("msp-environment.v1")
    assert isinstance(result, dict)


def test_km_describe_family_includes_family_id():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

    result = km_describe_family("rotation-policy.v1")
    assert isinstance(result, dict)
    assert len(result) > 0
    assert result.get("support_status") == "supported"


def test_km_describe_family_and_proposal_helpers_for_action_plan(tmp_path, monkeypatch):
    import json

    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    from keeper_manifest_mcp_server.tools.plan_propose import (
        propose_cyberark_import,
        propose_keeper_ss_migration,
    )

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    cspm_info = km_describe_family("cspm-remediation.v1")
    assert cspm_info["support_status"] == "supported"

    nhi_info = km_describe_family("nhi-agent.v1")
    assert nhi_info["support_status"] == "supported"

    sarif_path = tmp_path / "findings.sarif"
    sarif_path.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "aws_secret_access_key",
                                "level": "error",
                                "message": {"text": "key: AWS_SECRET_ACCESS_KEY"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": ".env"},
                                            "region": {"startLine": 1},
                                        }
                                    }
                                ],
                                "properties": {"liveness_verified": True, "confidence": 0.99},
                            }
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ss_res = propose_keeper_ss_migration(str(sarif_path), app_name="acme")
    assert ss_res["applied"] is False
    assert ss_res["plan_object"]["total_findings"] == 1
    assert ss_res["plan_object"]["bridge_manifest"]["source"] == "keeper_ss"

    denied = propose_cyberark_import("pvwa.acme.internal", folder="FOLDER123", safes="PROD-SAFE")
    assert "error" in denied
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    cy_res = propose_cyberark_import("pvwa.acme.internal", safes="PROD-SAFE")
    assert cy_res["applied"] is False
    assert cy_res["plan_object"]["action"] == "cyberark-import"
    assert (
        cy_res["plan_object"]["delegated_command"]
        == "keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand"
    )
    assert cy_res["plan_object"]["kwargs"]["dry_run"] is True


def test_b2_09_km_describe_family_uses_packaged_schemas_outside_repo_tree(
    tmp_path,
    monkeypatch,
) -> None:
    """B2-09: km_describe_family must load packaged schemas when _REPO_ROOT points outside the repo checkout."""
    import importlib

    mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_describe_family")

    fake_site_root = tmp_path / "nonexistent_repo_root"
    monkeypatch.setattr(mod, "_REPO_ROOT", fake_site_root)

    info = mod.km_describe_family("keeper-vault.v1")
    assert "error" not in info, info
    assert info["found"] is True
    assert info["family_id"] == "keeper-vault.v1"
    assert info["support_status"] == "live-proven"
    assert info["schema_resource"].endswith("keeper-vault.v1.schema.json")
    assert isinstance(info["schema_title"], str) and info["schema_title"]
    assert info["example_path"] is None
    assert info["descriptor_version"] == 1
    assert info["lane"] == "commander"
    assert info["public_tier"] == "supported"
    assert isinstance(info["operations"], dict)
    assert "mock" in info["operations"]


def test_km30_describe_family_structured_metadata_and_unknown_family_count() -> None:
    """KM-30: km_describe_family exposes structured descriptor metadata and exact 58-family error."""
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    from keeper_manifest_mcp_server.tools.km_list_families import km_list_families

    families = km_list_families()
    assert isinstance(families, list)
    assert len(families) == 58
    for fam in families:
        desc_res = km_describe_family(fam)
        assert desc_res["found"] is True
        assert isinstance(desc_res["schema_title"], str) and desc_res["schema_title"], f"missing schema_title for {fam}"

    vault = km_describe_family("keeper-vault.v1")
    assert vault["found"] is True
    assert vault["redacted"] is True
    assert vault["descriptor_version"] == 1
    assert isinstance(vault["schema_title"], str) and vault["schema_title"]
    assert vault["lane"] == "commander"
    assert vault["public_tier"] == "supported"
    assert vault["enforcement"] is True
    assert "commander" in vault["operations"]

    artifact = km_describe_family("mcp-server-allowlist.v1")
    assert artifact["found"] is True
    assert artifact["enforcement"] is False

    gap = km_describe_family("ai-agent.v1")
    assert gap["found"] is True
    assert gap["lane"] == "upstream_gap"
    assert gap["public_tier"] == "upstream-gap"
    assert gap["operations"]["commander"] == ["validate"]
    assert gap["operations"]["mock"] == ["validate", "plan", "diff", "apply"]

    unknown = km_describe_family("nonexistent-family.v99")
    assert unknown["found"] is False
    assert unknown["redacted"] is True
    assert "58" in unknown["error"]


def test_km30_mcp_server_subprocess_17_tools_signatures_and_blocked_commander_imports(
    tmp_path,
) -> None:
    """KM-30: Fresh subprocess proves 17 exact MCP tools, APPLY_BLOCKED=True, and zero SDK/provider imports."""
    import json
    import os
    import subprocess
    import sys

    expected_tool_signatures = {
        "keeper-manifest.list_records": (
            "(scope: 'str | None' = None, kind: 'str | None' = None, limit: 'int' = 50, "
            "offset: 'int' = 0, manifest_path: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.inspect_record": (
            "(record_uid: 'str', manifest_path: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.list_principals": (
            "(kind: 'str | None' = None, limit: 'int' = 50, offset: 'int' = 0, "
            "manifest_path: 'str | None' = None, scope: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.blast_radius": (
            "(record_uid: 'str', manifest_path: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.refusal_explain": ("(manifest_path: 'str')", "dict[str, Any]"),
        "keeper-manifest.propose_rotation": (
            "(record_uid: 'str', reason: 'str', manifest_path: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.propose_revoke": (
            "(principal_uid: 'str', reason: 'str', manifest_path: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.propose_offboard": (
            "(principal_uid: 'str', manifest_path: 'str | None' = None)",
            "dict[str, Any]",
        ),
        "keeper-manifest.policy_check": ("(manifest_path: 'str')", "dict[str, Any]"),
        "keeper-manifest.validate_manifest": ("(manifest_path: 'str')", "dict[str, Any]"),
        "keeper-manifest.plan_manifest": (
            "(manifest_path: 'str', provider: 'str' = 'mock')",
            "dict[str, Any]",
        ),
        "keeper-manifest.apply_manifest_dry": (
            "(manifest_path: 'str', provider: 'str' = 'mock')",
            "dict[str, Any]",
        ),
        "keeper-manifest.list_families": ("()", "list[str]"),
        "keeper-manifest.describe_family": ("(family_id: 'str')", "dict[str, Any]"),
        "keeper-manifest.propose_keeper_ss_migration": (
            "(findings_path: 'str', *, app_name: 'str' = 'my-app', require_liveness_verified: 'bool' = True)",
            "dict[str, Any]",
        ),
        "keeper-manifest.propose_cyberark_import": (
            "(pvwa_host: 'str', *, username: 'str' = 'admin', folder: 'str' = '', safes: 'str' = '')",
            "dict[str, Any]",
        ),
        "keeper-manifest.nhi_audit": (
            "(manifest_path: 'str' = '', *, tier_limit: 'int' = 0)",
            "dict[str, Any]",
        ),
    }

    probe_code = """
import asyncio
import importlib.abc
import inspect
import json
import sys

FORBIDDEN_PREFIXES = (
    "keepercommander",
    "keeper_manifest.providers.commander_version",
)

class _ForbiddenImportBlocker(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        for prefix in FORBIDDEN_PREFIXES:
            if fullname == prefix or fullname.startswith(prefix + "."):
                raise ImportError(f"forbidden MCP parent import: {fullname}")
        return None

sys.meta_path.insert(0, _ForbiddenImportBlocker())

from keeper_manifest_mcp_server.safety import APPLY_BLOCKED, assert_no_apply
from keeper_manifest_mcp_server.server import TOOL_SPECS, list_tool_metadata
from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
from keeper_manifest_mcp_server.tools.km_list_families import km_list_families

assert_no_apply()
families = km_list_families()
desc = km_describe_family("keeper-vault.v1")
unknown = km_describe_family("missing.v99")
meta = asyncio.run(list_tool_metadata())
assert_no_apply()

loaded_forbidden = [
    m for m in sys.modules
    if any(m == p or m.startswith(p + ".") for p in FORBIDDEN_PREFIXES)
]

sigs = {}
for name, fn, _doc in TOOL_SPECS:
    sig = inspect.signature(fn)
    params_only = sig.replace(return_annotation=inspect.Signature.empty)
    sigs[name] = [str(params_only), str(sig.return_annotation)]

print(json.dumps({
    "apply_blocked": APPLY_BLOCKED,
    "tool_count": len(TOOL_SPECS),
    "meta_tool_count": len(meta["tools"]),
    "family_count": len(families),
    "vault_descriptor_version": desc.get("descriptor_version"),
    "vault_lane": desc.get("lane"),
    "unknown_found": unknown.get("found"),
    "loaded_forbidden": loaded_forbidden,
    "signatures": sigs,
}))
"""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY": "0",
    }
    for win_key in ("SYSTEMROOT", "WINDIR"):
        if win_key in os.environ:
            env[win_key] = os.environ[win_key]
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe_code],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, f"subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload["apply_blocked"] is True
    assert payload["tool_count"] == 17
    assert payload["meta_tool_count"] == 17
    assert payload["family_count"] == 58
    assert payload["vault_descriptor_version"] == 1
    assert payload["vault_lane"] == "commander"
    assert payload["unknown_found"] is False
    assert payload["loaded_forbidden"] == []
    actual_sigs = {k: tuple(v) for k, v in payload["signatures"].items()}
    assert actual_sigs == expected_tool_signatures


def test_c2b_cap03_km_describe_family_gateway_ha_truthful_without_sdk_imports(tmp_path) -> None:
    """C2B-CAP-03: km_describe_family('gateway-ha.v1') reports bounded partial readback without SDK/provider imports."""
    import json
    import os
    import subprocess
    import sys

    probe_code = """
import importlib.abc
import json
import sys

FORBIDDEN_PREFIXES = (
    "keepercommander",
    "keeper_manifest.providers",
)

class _ForbiddenImportBlocker(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        for prefix in FORBIDDEN_PREFIXES:
            if fullname == prefix or fullname.startswith(prefix + "."):
                raise ImportError(f"forbidden MCP parent import: {fullname}")
        return None

sys.meta_path.insert(0, _ForbiddenImportBlocker())

from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

res = km_describe_family("gateway-ha.v1")
loaded_forbidden = [
    m for m in sys.modules
    if any(m == p or m.startswith(p + ".") for p in FORBIDDEN_PREFIXES)
]
print(json.dumps({"res": res, "loaded_forbidden": loaded_forbidden}))
"""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY": "0",
    }
    for win_key in ("SYSTEMROOT", "WINDIR"):
        if win_key in os.environ:
            env[win_key] = os.environ[win_key]
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe_code],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload["loaded_forbidden"] == []
    res = payload["res"]
    assert res["found"] is True
    assert res["discover_mode"] == "partial"
    assert res["support_status"] == "supported"
    notes = str(res.get("support_notes") or "")
    assert "max_instances" in notes
    assert "PAMController.maxInstanceCount" in notes or "discover_gateway_ha" in notes
    assert "intentionally blocked" not in notes.lower()
    assert "discover fails closed" not in notes.lower()
