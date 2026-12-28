"""Focused coverage for offline refusal and governance policy checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core.refusal import (
    RefusalRunner,
    refuse_env_var_secret,
    refuse_missing_class,
    refuse_pre_compromised,
    refuse_shared_credential,
    refuse_unrotated_age,
    refuse_wildcard_scope,
)
from keeper_manifest.governance.policy_check import policy_check


def _refusal_doc() -> dict[str, Any]:
    return {
        "resources": [
            {
                "uid_ref": "machine.1",
                "type": "pamMachine",
                "title": "Machine",
                "otp": "*",
                "pam_settings": {"options": {"scope": "all"}},
                "users": [
                    {
                        "uid_ref": "user.shared",
                        "type": "pamUser",
                        "login": "shared@example.com",
                        "notes": "token from $KEEPER_PASSWORD",
                        "rotation_settings": {"enabled": "off"},
                    }
                ],
            },
            {
                "uid_ref": "db.1",
                "type": "pamDatabase",
                "title": "Breached DB",
                "notes": "compromised during incident",
                "users": [{"uid_ref": "user.shared", "type": "pamUser"}],
            },
        ],
        "users": [
            {
                "uid_ref": "user.top",
                "type": "pamUser",
                "title": "KnownBad",
                "login": "top@example.com",
            }
        ],
    }


def test_refusal_predicates_report_shared_wildcard_age_breach_env_and_class() -> None:
    doc = _refusal_doc()

    assert [v.uid_ref for v in refuse_shared_credential(doc)] == ["user.shared"]

    wildcard = refuse_wildcard_scope(doc)
    assert wildcard[0].uid_ref == "machine.1"
    assert "otp is wildcard" in wildcard[0].reason
    assert "pam_settings.options.scope" in wildcard[0].reason

    unrotated = refuse_unrotated_age(doc, max_age_days=30)
    assert {v.uid_ref for v in unrotated} == {"user.shared", "user.top"}
    assert all("30 days" in v.reason for v in unrotated)

    breached = refuse_pre_compromised(doc, breach_corpus={"KnownBad"})
    assert {v.uid_ref for v in breached} == {"db.1", "user.top"}

    env_refs = refuse_env_var_secret(doc)
    assert env_refs[0].uid_ref == "user.shared"
    assert "notes" in env_refs[0].reason

    missing_class = refuse_missing_class(doc, required=True)
    assert {v.uid_ref for v in missing_class} == {"machine.1", "db.1"}


def test_refusal_runner_filters_predicate_kwargs_and_reads_manifest_path(tmp_path) -> None:
    path = tmp_path / "manifest.yaml"
    path.write_text(
        """
resources:
  - uid_ref: machine.1
    type: pamMachine
    users:
      - uid_ref: user.1
        type: pamUser
""",
        encoding="utf-8",
    )
    runner = RefusalRunner(
        [refuse_unrotated_age, refuse_missing_class],
        max_age_days=7,
        required=True,
        ignored="value",
    )

    violations = runner.check_manifest_path(str(path))

    assert [v.predicate for v in violations] == [
        "refuse_unrotated_age",
        "refuse_missing_class",
    ]
    assert violations[0].reason.endswith("7 days.")


def test_refusal_runner_rejects_non_mapping_manifest_path(tmp_path) -> None:
    path = tmp_path / "manifest.yaml"
    path.write_text("- not-a-dict\n", encoding="utf-8")

    with pytest.raises(TypeError, match="manifest must parse to a dict"):
        RefusalRunner([]).check_manifest_path(str(path))


def test_policy_check_surfaces_refusals_and_four_state_external_contract(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import json
    from unittest.mock import MagicMock

    import keeper_manifest.governance.refusal as refusal_module

    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_PATH", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_ENGINE", raising=False)
    monkeypatch.setattr(
        refusal_module,
        "evaluate_refusal_pack",
        lambda manifest: {
            "status": "refused",
            "violations": [{"uid_ref": "machine.1", "reason": "wildcard scope"}],
            "count": 1,
        },
    )

    unconfigured = policy_check({"schema": "pam-environment.v1"})
    assert unconfigured["status"] == "refused"
    assert unconfigured.get("decision") == "refused"
    assert unconfigured["violations"] == [{"uid_ref": "machine.1", "reason": "wildcard scope"}]
    assert unconfigured["count"] == 1
    assert unconfigured["opa_result"] is None
    assert unconfigured["cedar_result"] is None
    assert unconfigured["mutation"] is False
    assert unconfigured.get("external_policy", {}).get("configured") is False
    assert unconfigured.get("external_policy", {}).get("evaluated") is False
    assert unconfigured.get("external_policy", {}).get("decision") == "unavailable"

    rego = tmp_path / "policy.rego"
    rego.write_text("package keeper.pam\n", encoding="utf-8")
    opa_proc = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": []}]}]}),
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
            opa_caps if isinstance(cmd, list) and cmd[:2] == ["opa", "capabilities"] else opa_proc
        ),
    )
    monkeypatch.setenv("KEEPER_MANIFEST_POLICY_PATH", str(rego))

    configured = policy_check({"schema": "pam-environment.v1"})
    assert configured["status"] == "refused"
    assert configured.get("decision") == "refused"
    assert configured["mutation"] is False
    assert configured.get("external_policy", {}).get("configured") is True
    assert configured.get("external_policy", {}).get("evaluated") is True
    assert configured.get("external_policy", {}).get("decision") == "allowed"
    assert isinstance(configured["opa_result"], dict)
    assert configured["opa_result"].get("decision") == "allowed"
    assert configured["opa_result"].get("passed") is True


def test_policy_check_error_path_is_structured_and_redacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.governance.refusal as refusal_module

    canary = "km28-core-refusal-canary-91"

    def boom(manifest: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError(f"bad refusal config password={canary}")

    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_PATH", raising=False)
    monkeypatch.setattr(refusal_module, "evaluate_refusal_pack", boom)

    result = policy_check({"schema": "pam-environment.v1"})

    assert result["status"] == "error"
    assert result.get("decision") == "error"
    assert "bad refusal config" in result["error"]
    assert canary not in result["error"]
    assert result["violations"] == []
    assert result["mutation"] is False


@pytest.mark.parametrize(
    "rotation_settings",
    [
        {},
        {"enabled": False},
        {"enabled": "false"},
        {"enabled": "no"},
        {"enabled": "off"},
        {"enabled": None},
    ],
)
def test_refuse_unrotated_age_flags_empty_or_falsey_enabled(
    rotation_settings: dict[str, Any],
) -> None:
    from keeper_manifest.core.refusal import refuse_unrotated_age

    doc = {"users": [{"uid_ref": "u1", "type": "pamUser", "rotation_settings": rotation_settings}]}
    violations = refuse_unrotated_age(doc)
    assert len(violations) == 1
    assert violations[0].predicate == "refuse_unrotated_age"
