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
    assert result.get("support_status") == "partial"


def test_km_describe_family_and_proposal_helpers_for_action_plan(tmp_path):
    import json

    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    from keeper_manifest_mcp_server.tools.plan_propose import (
        propose_cyberark_import,
        propose_keeper_ss_migration,
    )

    cspm_info = km_describe_family("cspm-remediation.v1")
    assert cspm_info["support_status"] == "wired"

    nhi_info = km_describe_family("nhi-agent.v1")
    assert nhi_info["support_status"] == "partial"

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

    cy_res = propose_cyberark_import("pvwa.acme.internal", folder="FOLDER123", safes="PROD-SAFE")
    assert cy_res["applied"] is False
    assert cy_res["plan_object"]["action"] == "cyberark-import"
    assert cy_res["plan_object"]["kwargs"]["dry_run"] is True
