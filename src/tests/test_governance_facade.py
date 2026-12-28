"""Tests for keeper_manifest.governance engine façade.

Verifies that the façade re-exports the expected public symbols and
that the governance package is importable without touching live tenant.
"""

from pathlib import Path
from typing import Any

import pytest


def test_governance_package_importable():
    from keeper_manifest import governance  # noqa: F401


def test_blast_radius_importable():
    from keeper_manifest.governance.blast_radius import blast_radius

    assert callable(blast_radius)


def test_policy_check_importable():
    from keeper_manifest.governance.policy_check import policy_check

    assert callable(policy_check)


def test_proposals_importable():
    from keeper_manifest.governance.proposals import (
        propose_offboard,
        propose_revoke,
        propose_rotation,
    )

    assert callable(propose_offboard)
    assert callable(propose_revoke)
    assert callable(propose_rotation)


def test_refusal_importable():
    from keeper_manifest.governance.refusal import RefusalRow, evaluate_refusal_pack

    assert RefusalRow is not None
    assert callable(evaluate_refusal_pack)


def test_audit_log_importable():
    from keeper_manifest.governance.audit_log import build_audit_entry

    assert callable(build_audit_entry)


def test_governance_docstring_distinguishes_from_core_model():
    """The façade __init__ must document the naming distinction."""
    import keeper_manifest.governance as gov

    assert gov.__doc__ is not None
    assert "core.governance" in gov.__doc__ or "ownership-transfer" in gov.__doc__.lower()


def test_no_apply_in_governance():
    """The governance package must not expose any apply/mutate entry."""
    import keeper_manifest.governance as gov

    public_api = [name for name in dir(gov) if not name.startswith("_")]
    for name in public_api:
        assert "apply" not in name.lower(), (
            f"governance façade exposes '{name}' which looks like a mutating op; "
            "governance is read+propose only"
        )


# ── KM-28 + S3C-CT-01 Stage 1 RED: governance.policy_check 4-state & aggregation ──


def test_km28_policy_check_unconfigured_never_claims_external_eval_on_clean_or_refused_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.policy.engine as policy_engine
    from keeper_manifest.governance.policy_check import policy_check

    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_PATH", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_ENGINE", raising=False)

    called_external: list[str] = []
    real_validate = policy_engine.validate_policy

    def spy_validate_policy(
        manifest_data: dict[str, Any], policy_path: str, *args: Any, **kwargs: Any
    ) -> Any:
        called_external.append(str(policy_path))
        return real_validate(manifest_data, policy_path, *args, **kwargs)

    monkeypatch.setattr(policy_engine, "validate_policy", spy_validate_policy)

    clean_res = policy_check({"schema": "pam-environment.v1", "resources": []})
    assert called_external == [], (
        "unconfigured policy_check must not invoke external validate_policy"
    )
    assert clean_res["mutation"] is False
    assert clean_res["status"] == "ok"
    assert clean_res.get("decision") == "allowed"
    assert clean_res["violations"] == []
    assert clean_res["opa_result"] is None
    assert clean_res["cedar_result"] is None
    ext_clean = clean_res.get("external_policy")
    assert isinstance(ext_clean, dict)
    assert ext_clean.get("configured") is False
    assert ext_clean.get("evaluated") is False
    assert ext_clean.get("decision") == "unavailable"

    violating_doc = {
        "schema": "pam-environment.v1",
        "resources": [
            {
                "uid_ref": "machine.bad",
                "type": "pamMachine",
                "otp": "*",
            }
        ],
    }
    refused_res = policy_check(violating_doc)
    assert called_external == []
    assert refused_res["mutation"] is False
    assert refused_res["status"] == "refused"
    assert refused_res.get("decision") == "refused"
    assert refused_res["count"] >= 1
    assert refused_res["opa_result"] is None
    ext_refused = refused_res.get("external_policy")
    assert isinstance(ext_refused, dict)
    assert ext_refused.get("configured") is False
    assert ext_refused.get("evaluated") is False
    assert ext_refused.get("decision") == "unavailable"


def test_km28_policy_check_configured_aggregates_fail_closed_precedence(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import json
    from unittest.mock import MagicMock

    from keeper_manifest.governance.policy_check import policy_check

    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_PATH", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_ENGINE", raising=False)

    rego = tmp_path / "policy.rego"
    rego.write_text("package keeper.pam\n", encoding="utf-8")

    clean_doc = {"schema": "pam-environment.v1", "resources": []}
    violating_doc = {
        "schema": "pam-environment.v1",
        "resources": [{"uid_ref": "machine.bad", "type": "pamMachine", "otp": "*"}],
    }

    def _stub_opa(eval_result: object) -> object:
        caps = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')

        def _run(cmd: object, *_a: object, **_k: object) -> object:
            if isinstance(cmd, list) and cmd[:2] == ["opa", "capabilities"]:
                return caps
            return eval_result

        return _run

    # 1. Local allowed + external OPA allowed -> allowed ("ok")
    opa_ok = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": []}]}]}),
    )
    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _stub_opa(opa_ok))
    res_allowed = policy_check(clean_doc, policy_path=str(rego), engine="opa")
    assert res_allowed["decision"] == "allowed"
    assert res_allowed["status"] == "ok"
    assert res_allowed["mutation"] is False
    assert res_allowed["external_policy"]["configured"] is True
    assert res_allowed["external_policy"]["evaluated"] is True
    assert res_allowed["external_policy"]["decision"] == "allowed"
    assert isinstance(res_allowed["opa_result"], dict)
    assert res_allowed["opa_result"]["passed"] is True
    assert isinstance(res_allowed["opa_result"].get("provenance"), dict)

    # 2. Local allowed + external OPA refused -> refused ("refused") via env var config too
    opa_deny = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": ["rego: missing approval"]}]}]}),
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _stub_opa(opa_deny))
    monkeypatch.setenv("KEEPER_MANIFEST_POLICY_PATH", str(rego))
    res_ext_refused = policy_check(clean_doc)
    assert res_ext_refused["decision"] == "refused"
    assert res_ext_refused["status"] == "refused"
    assert res_ext_refused["external_policy"]["configured"] is True
    assert res_ext_refused["external_policy"]["evaluated"] is True
    assert res_ext_refused["external_policy"]["decision"] == "refused"
    assert res_ext_refused["opa_result"]["passed"] is False

    # 3. Precedence: unavailable > refused > allowed
    def missing_opa(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError("opa binary missing")

    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", missing_opa)
    res_unavail_clean = policy_check(clean_doc)
    assert res_unavail_clean["decision"] == "unavailable"
    assert res_unavail_clean["status"] == "unavailable"
    assert res_unavail_clean["external_policy"]["evaluated"] is False
    assert res_unavail_clean["external_policy"]["decision"] == "unavailable"

    res_unavail_over_refused = policy_check(violating_doc)
    assert res_unavail_over_refused["decision"] == "unavailable"
    assert res_unavail_over_refused["status"] == "unavailable"

    # 4. Precedence: error > unavailable > refused > allowed
    opa_malformed = MagicMock(returncode=0, stderr="", stdout="{}")
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _stub_opa(opa_malformed)
    )
    res_err_over_refused = policy_check(violating_doc)
    assert res_err_over_refused["decision"] == "error"
    assert res_err_over_refused["status"] == "error"
    assert res_err_over_refused["external_policy"]["evaluated"] is False
    assert res_err_over_refused["external_policy"]["decision"] == "error"


def test_km28_policy_check_scrubs_secret_canaries_from_raised_exceptions_and_violations(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import json
    from unittest.mock import MagicMock

    import keeper_manifest.governance.refusal as refusal_mod
    from keeper_manifest.governance.policy_check import policy_check

    exc_canary = "km28-gov-exc-canary-77"
    viol_canary = "km28-gov-viol-canary-88"

    def explode(_manifest: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError(f"refusal engine crashed on password={exc_canary}")

    monkeypatch.setattr(refusal_mod, "evaluate_refusal_pack", explode)
    err_res = policy_check({"schema": "pam-environment.v1"})
    assert err_res["status"] == "error"
    assert err_res.get("decision") == "error"
    assert err_res["mutation"] is False
    assert exc_canary not in str(err_res)

    monkeypatch.undo()
    rego = tmp_path / "policy.rego"
    rego.write_text("package keeper.pam\n", encoding="utf-8")
    opa_deny_canary = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps(
            {"result": [{"expressions": [{"value": [f"blocked api_token={viol_canary}"]}]}]}
        ),
    )
    opa_caps = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run",
        lambda cmd, *a, **k: (
            opa_caps
            if isinstance(cmd, list) and cmd[:2] == ["opa", "capabilities"]
            else opa_deny_canary
        ),
    )
    deny_res = policy_check(
        {"schema": "pam-environment.v1", "resources": []},
        policy_path=str(rego),
        engine="opa",
    )
    assert deny_res["decision"] == "refused"
    assert viol_canary not in str(deny_res)
