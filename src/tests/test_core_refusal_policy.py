"""Focused coverage for offline refusal and governance policy checks."""

from __future__ import annotations

from types import SimpleNamespace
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


def test_policy_check_surfaces_refusals_and_policy_engine_allowed(monkeypatch) -> None:
    import keeper_manifest.governance.refusal as refusal_module
    import keeper_manifest.policy.engine as policy_engine

    monkeypatch.setattr(
        refusal_module,
        "evaluate_refusal_pack",
        lambda manifest: {
            "status": "refused",
            "violations": [{"uid_ref": "machine.1"}],
            "count": 1,
        },
    )
    monkeypatch.setattr(
        policy_engine,
        "validate_policy",
        lambda manifest, policy_path: SimpleNamespace(allowed=False),
    )

    result = policy_check({"schema": "pam-environment.v1"})

    assert result == {
        "status": "refused",
        "violations": [{"uid_ref": "machine.1"}],
        "count": 1,
        "opa_result": {"allowed": False},
        "cedar_result": None,
        "mutation": False,
    }


def test_policy_check_error_path_is_structured(monkeypatch) -> None:
    import keeper_manifest.governance.refusal as refusal_module

    def boom(manifest: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("bad refusal config")

    monkeypatch.setattr(refusal_module, "evaluate_refusal_pack", boom)

    result = policy_check({"schema": "pam-environment.v1"})

    assert result["status"] == "error"
    assert result["error"] == "bad refusal config"
    assert result["violations"] == []
    assert result["mutation"] is False
