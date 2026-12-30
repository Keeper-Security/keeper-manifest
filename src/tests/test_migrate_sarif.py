"""SARIF output tests for ``keeper-manifest migrate scan``."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from keeper_manifest.migrate.sarif import format_sarif
from keeper_manifest.migrate.scanner import CredentialCandidate


def _candidate(tmp_path: Path, severity: str) -> CredentialCandidate:
    return CredentialCandidate(
        file=tmp_path / f"{severity.lower()}.env",
        line_number=5,
        key_name=f"{severity}_TOKEN",
        value_preview="abcd***",
        confidence=0.9,
        pattern_type="env_var",
        file_type="dotenv",
        context=f"{severity}_TOKEN=abcd***",
        severity=severity,
        col=2,
    )


def test_sarif_output_valid_structure(tmp_path: Path) -> None:
    payload = json.loads(format_sarif([_candidate(tmp_path, "CRITICAL")]))

    assert payload["version"] == "2.1.0"
    assert payload["$schema"].endswith("sarif-2.1.0-rtm.5.json")
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "keeper-manifest"
    assert run["results"][0]["ruleId"] == "KM001"
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["region"]["startLine"] == 5


def test_sarif_maps_severity_to_level(tmp_path: Path) -> None:
    payload = json.loads(
        format_sarif(
            [
                _candidate(tmp_path, "CRITICAL"),
                _candidate(tmp_path, "HIGH"),
                _candidate(tmp_path, "MEDIUM"),
            ]
        )
    )

    assert [result["level"] for result in payload["runs"][0]["results"]] == [
        "error",
        "warning",
        "note",
    ]


def _write_sarif_fixture(src_dir: Path, *, src_canary: str, verdict_canary: str) -> Path:
    (src_dir / "app.env").write_text(
        f"DB_PASSWORD={src_canary}\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "keeper-secrets-scanner"}},
                "results": [
                    {
                        "ruleId": "env_var",
                        "level": "error",
                        "message": {"text": "Detected hardcoded DB_PASSWORD"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app.env"},
                                    "region": {"startLine": 1, "startColumn": 1},
                                }
                            }
                        ],
                        "properties": {
                            "key_name": "DB_PASSWORD",
                            "secret_type": "env_var",  # pragma: allowlist secret
                            "liveness_verified": True,
                            "confidence": 0.95,
                            "ai_triage_verdict": f"AI raw note: {verdict_canary}",
                        },
                    }
                ],
            }
        ],
    }
    sarif_path = src_dir / "findings.sarif"
    sarif_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return sarif_path


def test_km38_migrate_plan_from_sarif_stages_bridge_in_receipt_and_scrubs_canaries(
    tmp_path: Path,
) -> None:
    import hashlib
    import stat

    import yaml
    from click.testing import CliRunner

    from keeper_manifest.cli.main import main
    from keeper_manifest.core.schema import validate_manifest

    src_canary = "CanarySarifSourceSecret_86420"  # pragma: allowlist secret
    verdict_canary = "CanarySarifVerdict_13579"  # pragma: allowlist secret
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    sarif_path = _write_sarif_fixture(src_dir, src_canary=src_canary, verdict_canary=verdict_canary)

    plan_out = tmp_path / "plan_out"
    apply_out = tmp_path / "apply_out"
    runner = CliRunner()

    res_plan = runner.invoke(
        main,
        [
            "migrate",
            "plan",
            str(src_dir),
            "--from-keeper-ss",
            str(sarif_path),
            "--output",
            str(plan_out),
        ],
    )
    assert res_plan.exit_code == 0, res_plan.output
    assert src_canary not in res_plan.output
    assert verdict_canary not in res_plan.output

    res_apply = runner.invoke(
        main,
        [
            "migrate",
            "apply",
            str(apply_out),
            "--from-keeper-ss",
            str(sarif_path),
            "--project-root",
            str(src_dir),
        ],
    )
    assert res_apply.exit_code == 0, res_apply.output
    assert src_canary not in res_apply.output
    assert verdict_canary not in res_apply.output

    for out_dir in (plan_out, apply_out):
        receipt_path = out_dir / "migration-receipt.json"
        assert receipt_path.is_file(), f"missing migration-receipt.json in {out_dir}"
        if os.name != "nt":
            assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600

        receipt_raw = receipt_path.read_text(encoding="utf-8")
        assert src_canary not in receipt_raw
        assert verdict_canary not in receipt_raw

        receipt = json.loads(receipt_raw)
        artifacts = {
            str(entry["path"]): entry
            for entry in receipt.get("artifacts", [])
            if isinstance(entry, dict) and isinstance(entry.get("path"), str)
        }
        for required_rel in (
            "vault-import.yaml",
            "rewrite-plan.json",
            "uid-map.yaml",
            "MIGRATION-GUIDE.md",
            "secret-scanner-bridge.yaml",
        ):
            assert required_rel in artifacts, f"{required_rel} missing from receipt in {out_dir}"
            disk_file = out_dir / required_rel
            assert disk_file.is_file()
            if os.name != "nt":
                assert stat.S_IMODE(disk_file.stat().st_mode) == 0o600
            file_text = disk_file.read_text(encoding="utf-8")
            assert src_canary not in file_text
            assert verdict_canary not in file_text
            assert (
                artifacts[required_rel].get("sha256")
                == hashlib.sha256(disk_file.read_bytes()).hexdigest()
            )

        bridge_doc = yaml.safe_load((out_dir / "secret-scanner-bridge.yaml").read_text("utf-8"))
        assert validate_manifest(bridge_doc) == "secret-scanner-bridge.v1"
        assert list(out_dir.parent.glob(".km-migrate-stage-*")) == []


def test_km38_migrate_plan_from_sarif_bridge_schema_failure_rolls_back_full_staged_set(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli.main import main
    from keeper_manifest.migrate import from_keeper_ss

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    sarif_path = _write_sarif_fixture(
        src_dir,
        src_canary="CanaryRollbackSrc_11111",  # pragma: allowlist secret
        verdict_canary="CanaryRollbackVerdict_22222",  # pragma: allowlist secret
    )

    # Inject an invalid secret-scanner-bridge.v1 manifest (missing required `name`, extra key).
    monkeypatch.setattr(
        from_keeper_ss,
        "build_scanner_bridge_manifest",
        lambda *_a, **_k: {
            "schema": "secret-scanner-bridge.v1",
            "rogue_invalid_key": True,
        },
    )
    monkeypatch.setattr(
        from_keeper_ss,
        "build_secret_scanner_bridge_manifest",
        from_keeper_ss.build_scanner_bridge_manifest,
    )

    new_out = tmp_path / "brand_new_sarif_out"
    runner = CliRunner()
    res_new = runner.invoke(
        main,
        [
            "migrate",
            "plan",
            str(src_dir),
            "--from-keeper-ss",
            str(sarif_path),
            "--output",
            str(new_out),
        ],
    )
    assert res_new.exit_code != 0
    assert not new_out.exists(), "partial vault-import.yaml must not survive bridge failure"
    assert list(tmp_path.glob(".km-migrate-stage-*")) == []

    existing_out = tmp_path / "existing_sarif_out"
    existing_out.mkdir()
    prior_sentinel = "schema: keeper-vault.v1\nrecords: []\n"
    (existing_out / "vault-import.yaml").write_text(prior_sentinel, encoding="utf-8")

    res_existing = runner.invoke(
        main,
        [
            "migrate",
            "plan",
            str(src_dir),
            "--from-keeper-ss",
            str(sarif_path),
            "--output",
            str(existing_out),
        ],
    )
    assert res_existing.exit_code != 0
    assert (existing_out / "vault-import.yaml").read_text(encoding="utf-8") == prior_sentinel
    assert not (existing_out / "secret-scanner-bridge.yaml").exists()
    assert not (existing_out / "migration-receipt.json").exists()
    assert list(tmp_path.glob(".km-migrate-stage-*")) == []
    assert list(tmp_path.glob(".km-migrate-backup-*")) == []
