from __future__ import annotations

import json
import textwrap
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli.main import main


def _write_envelope(path: Path, *, vault_title: str = "Vault note") -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            schema: keeper-manifest-apply-envelope.v1
            name: envelope-demo
            contexts:
              - name: msp
                manifest:
                  schema: msp-environment.v1
                  name: acme-msp
                  manager: keeper-manifest-example
                  managed_companies:
                    - name: Acme MSP
                      plan: Enterprise
                      seats: 5
              - name: vault
                manifest:
                  schema: keeper-vault.v1
                  records:
                    - uid_ref: demo-note
                      type: generalNote
                      title: "{vault_title}"
            """
        ),
        encoding="utf-8",
    )


def test_plan_json_includes_summary_by_context(tmp_path: Path) -> None:
    manifest_path = tmp_path / "envelope.yaml"
    _write_envelope(manifest_path)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(manifest_path),
            "--json",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["schema"] == "keeper-manifest-apply-envelope.v1"
    assert payload["context_order"] == ["msp", "vault"]
    assert payload["summary_by_context"]["msp"]["create"] == 1
    assert payload["summary_by_context"]["vault"]["create"] == 1


def test_apply_sets_context_details(tmp_path: Path) -> None:
    manifest_path = tmp_path / "envelope.yaml"
    _write_envelope(manifest_path)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--auto-approve",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "context=msp" in result.output
    assert "context=vault" in result.output


def test_plan_payload_uses_context_manifest_names(tmp_path: Path) -> None:
    manifest_path = tmp_path / "envelope.yaml"
    _write_envelope(manifest_path)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(manifest_path),
            "--json",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["plans"]["msp"]["manifest_name"] == "acme-msp"
    assert payload["plans"]["vault"]["manifest_name"].endswith("-vault")
