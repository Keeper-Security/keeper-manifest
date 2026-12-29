"""Differential regression tests for Codex C308 (and restored C242/C250/C253-C256/C259/C269/C270/C307).

Verifies full manifest-derived secret provenance scrubbing across all MCP tools
that read a manifest, including long, 1-char, 2-char, literal, numeric, and
sentinel-prefixed secrets embedded in record title / graph / metadata fields.
"""

from __future__ import annotations

import asyncio
import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest_mcp_server.mock_provider import MockProvider
from keeper_manifest_mcp_server.redact import (
    extract_manifest_secrets_checked,
    scrub_text_with_secrets,
    scrub_value_with_secrets,
)
from keeper_manifest_mcp_server.server import create_server
from keeper_manifest_mcp_server.tools import (
    blast_radius,
    km_apply_dry,
    km_plan,
    km_validate,
    manifest_inspect,
    plan_propose,
    refusal_explain,
)

gov_policy_check = importlib.import_module("keeper_manifest.governance.policy_check")


def _serialize_any(value: Any) -> str:
    chunks: list[str] = [repr(value)]
    try:
        chunks.append(json.dumps(value, default=str))
    except TypeError:
        pass
    if isinstance(value, (list, tuple)):
        for item in value:
            chunks.append(_serialize_any(item))
    elif hasattr(value, "model_dump"):
        chunks.append(json.dumps(value.model_dump(), default=str))
    return "\n".join(chunks)


def _assert_no_forbidden_in_strings_or_keys(
    node: Any,
    forbidden: tuple[str, ...],
    *,
    context: str,
    exempt_manifest_paths: frozenset[str] = frozenset(),
) -> None:
    if isinstance(node, str):
        for marker in forbidden:
            assert marker not in node, f"leak ({marker!r}) in {context} string: {node!r}"
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                for marker in forbidden:
                    assert marker not in key, f"leak ({marker!r}) in {context} key: {key!r}"
            # Temporary pytest basetemp directories can contain short canary characters.
            if key == "manifest_path" and isinstance(value, str) and value in exempt_manifest_paths:
                continue
            _assert_no_forbidden_in_strings_or_keys(
                value,
                forbidden,
                context=context,
                exempt_manifest_paths=exempt_manifest_paths,
            )
    elif isinstance(node, (list, tuple)):
        for item in node:
            _assert_no_forbidden_in_strings_or_keys(
                item,
                forbidden,
                context=context,
                exempt_manifest_paths=exempt_manifest_paths,
            )


def _write_manifest(
    tmp_path: Path,
    filename: str,
    *,
    password_yaml: str,
    marker: str,
    field_type: str = "password",
    record_uid: str = "rec.target",
    principal_uid: str | None = None,
) -> Path:
    path = tmp_path / filename
    grant_principal = principal_uid if principal_uid is not None else marker
    path.write_text(
        "schema: keeper-vault.v1\n"
        "principals:\n"
        "  - uid: p.safe\n"
        "    name: Safe Operator\n"
        "    kind: user\n"
        "records:\n"
        f"  - uid_ref: {json.dumps(record_uid)}\n"
        "    type: login\n"
        f"    title: {json.dumps(f'Service-{marker}')}\n"
        "    last_rotated: '2026-11-15'\n"
        "    fields:\n"
        "      - type: login\n"
        "        value:\n"
        "          - alice@example.com\n"
        f"      - type: {field_type}\n"
        "        value:\n"
        f"          - {password_yaml}\n"
        "    rotation_settings:\n"
        f"      note: {json.dumps(f'copied-{marker}')}\n"
        "      cadence_days: 30\n"
        "      port: 5432\n"
        "    refusals_active:\n"
        f"      - {json.dumps(f'reason-{marker}')}\n"
        "    grants:\n"
        "      users:\n"
        f"        - {json.dumps(grant_principal)}\n"
        "        - p.safe\n"
        "  - uid_ref: rec.control\n"
        "    type: login\n"
        "    title: Payments DB\n"
        "    last_rotated: '2026-11-15'\n"
        "    fields:\n"
        "      - type: login\n"
        "        value:\n"
        "          - svc-payments\n"
        "    rotation_settings:\n"
        "      cadence_days: 30\n"
        "      port: 5432\n"
        "    grants:\n"
        "      users:\n"
        "        - p.safe\n",
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(
    ("secret", "password_yaml", "forbidden"),
    [
        ("SYNTH_C308_LONG_SECRET_9481", '"SYNTH_C308_LONG_SECRET_9481"', ("SYNTH_C308_LONG_SECRET_9481",)),
        ("Q", '"Q"', ("Q",)),
        ("true", '"true"', ("true",)),
        ("false", '"false"', ("false",)),
        ("null", '"null"', ("null",)),
        ("false", "false", ("false", "False")),
        ("[REDACTED]TAIL_C308", '"[REDACTED]TAIL_C308"', ("TAIL_C308",)),
        ("<redacted>TAIL_C308", '"<redacted>TAIL_C308"', ("TAIL_C308",)),
        ("***redacted***TAIL_C308", '"***redacted***TAIL_C308"', ("TAIL_C308",)),
        ("***TAIL_C308", '"***TAIL_C308"', ("TAIL_C308",)),
    ],
    ids=[
        "long",
        "len1",
        "literal-true",
        "literal-false",
        "literal-null",
        "yaml-bool-false",
        "prefix-bracket-redacted",
        "prefix-angle-redacted",
        "prefix-core-redacted",
        "prefix-inline-stars",
    ],
)
def test_c308_secret_variants_scrubbed_across_core_mcp_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    secret: str,
    password_yaml: str,
    forbidden: tuple[str, ...],
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_TIMESTAMP", "2026-12-26T00:00:00Z")

    manifest = _write_manifest(
        tmp_path,
        "manifest.yaml",
        password_yaml=password_yaml,
        marker=secret,
        record_uid=secret,
    )

    outputs: dict[str, Any] = {
        "list_records": manifest_inspect.list_records(manifest_path=str(manifest)),
        "inspect_record": manifest_inspect.inspect_record(record_uid=secret, manifest_path=str(manifest)),
        "list_principals": manifest_inspect.list_principals(manifest_path=str(manifest)),
        "blast_radius": blast_radius.blast_radius(record_uid=secret, manifest_path=str(manifest)),
        "propose_rotation": plan_propose.propose_rotation(
            record_uid=secret, reason=f"rotate {secret}", manifest_path=str(manifest)
        ),
        "propose_revoke": plan_propose.propose_revoke(
            principal_uid=secret, reason=f"revoke {secret}", manifest_path=str(manifest)
        ),
        "propose_offboard": plan_propose.propose_offboard(principal_uid=secret, manifest_path=str(manifest)),
        "nhi_audit": plan_propose.nhi_audit(manifest_path=str(manifest)),
        "refusal_explain": refusal_explain.refusal_explain(manifest_path=str(manifest)),
        "policy_check": refusal_explain.policy_check(manifest_path=str(manifest)),
    }

    exempt_manifest_paths = frozenset({str(manifest), str(manifest.resolve())})
    for tool_name, payload in outputs.items():
        _assert_no_forbidden_in_strings_or_keys(
            payload,
            forbidden,
            context=tool_name,
            exempt_manifest_paths=exempt_manifest_paths,
        )
        assert payload.get("redacted") is True

    # Positive controls: non-secret metadata and typed booleans remain intact.
    control_row = next(r for r in outputs["list_records"]["records"] if r["uid"] == "rec.control")
    assert control_row["title"] == "Payments DB"
    assert outputs["blast_radius"]["redacted"] is True
    assert outputs["policy_check"]["mutation"] is False
    assert "input_sha256" not in json.dumps(outputs["policy_check"])


def test_c308_differential_title_and_graph_redaction_matches_across_secret_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_TIMESTAMP", "2026-12-26T00:00:00Z")

    variants = [
        ("long", '"SYNTH_LONG_A_991"', "SYNTH_LONG_A_991"),
        ("len1", '"Z"', "Z"),
        ("literal", '"true"', "true"),
        ("prefixed", '"[REDACTED]DIFF_TAIL_7"', "[REDACTED]DIFF_TAIL_7"),
    ]
    snapshots: dict[str, dict[str, Any]] = {}
    for label, pw_yaml, marker in variants:
        subdir = tmp_path / label
        subdir.mkdir()
        manifest = _write_manifest(
            subdir,
            "manifest.yaml",
            password_yaml=pw_yaml,
            marker=marker,
            record_uid="rec.target",
            principal_uid="p.holder",
        )
        snapshots[label] = {
            "list_records": manifest_inspect.list_records(manifest_path=str(manifest)),
            "inspect_record": manifest_inspect.inspect_record(record_uid="rec.target", manifest_path=str(manifest)),
            "blast_radius": blast_radius.blast_radius(record_uid="rec.target", manifest_path=str(manifest)),
            "propose_rotation": plan_propose.propose_rotation(
                record_uid="rec.target", reason="scheduled", manifest_path=str(manifest)
            ),
        }

    baseline = snapshots["long"]
    for label, snap in snapshots.items():
        assert snap["list_records"] == baseline["list_records"], f"list_records diverged for {label}"
        assert snap["inspect_record"] == baseline["inspect_record"], f"inspect_record diverged for {label}"
        assert snap["blast_radius"] == baseline["blast_radius"], f"blast_radius diverged for {label}"
        assert (
            snap["propose_rotation"]["receipt"]["plan_sha256"] == baseline["propose_rotation"]["receipt"]["plan_sha256"]
        ), f"receipt plan_sha256 diverged for {label}"


@pytest.mark.parametrize("secret", ["R", "E", "ED", "*"])
def test_c308_c259_short_secret_preserves_existing_sentinels(secret: str) -> None:
    value = {
        "title": f"Service-{secret}",
        "bracket": "[REDACTED]",
        "angle": "<redacted>",
        "core": "***redacted***",
        "inline": "***",
        "redacted": True,
        "exit_code": 0,
    }
    scrubbed = scrub_value_with_secrets(value, (secret,))
    assert scrubbed["title"] == "Service-[REDACTED]"
    assert scrubbed["bracket"] == "[REDACTED]"
    assert scrubbed["angle"] == "<redacted>"
    assert scrubbed["core"] == "[REDACTED]"
    assert scrubbed["inline"] == "***"
    assert scrubbed["redacted"] is True
    assert scrubbed["exit_code"] == 0


def test_c308_c259_short_secret_boundaries() -> None:
    out_num = scrub_text_with_secrets("id42 42abc port=42 keep 142 and 420", ("42",))
    assert "id[REDACTED]" in out_num
    assert "[REDACTED]abc" in out_num
    assert "port=[REDACTED]" in out_num
    assert "142" in out_num
    assert "420" in out_num

    out_up = scrub_text_with_secrets("PW123 tokPW PW_KEY APW PWord [REDACTED]", ("PW",))
    assert "[REDACTED]123" in out_up
    assert "tok[REDACTED]" in out_up
    assert "[REDACTED]_KEY" in out_up
    assert "APW" in out_up
    assert "PWord" in out_up
    assert "[REDACTED]" in out_up

    out_mix = scrub_text_with_secrets("key=ab ab! fab ab1", ("ab",))
    assert "key=[REDACTED]" in out_mix
    assert "[REDACTED]!" in out_mix
    assert "fab" in out_mix
    assert "ab1" in out_mix


def test_c308_c269_receipt_sha256_stable_across_low_entropy_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_TIMESTAMP", "2026-12-26T00:00:00Z")

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    m1 = _write_manifest(tmp_path / "a", "manifest.yaml", password_yaml='"42"', marker="42", principal_uid="p.alice")
    m2 = _write_manifest(tmp_path / "b", "manifest.yaml", password_yaml='"99"', marker="99", principal_uid="p.alice")

    for tool_fn, args in (
        (plan_propose.propose_rotation, {"record_uid": "rec.target", "reason": "rotate"}),
        (plan_propose.propose_revoke, {"principal_uid": "p.alice", "reason": "revoke"}),
        (plan_propose.propose_offboard, {"principal_uid": "p.alice"}),
        (plan_propose.nhi_audit, {}),
    ):
        r1 = tool_fn(manifest_path=str(m1), **args)
        r2 = tool_fn(manifest_path=str(m2), **args)
        assert r1["receipt"]["plan_sha256"] == r2["receipt"]["plan_sha256"]
        for payload, marker in ((r1, "42"), (r2, "99")):
            copy_payload = json.loads(json.dumps(payload))

            def _assert_no_secret_marker(node: object, *, _marker: str = marker) -> None:
                if isinstance(node, dict):
                    for key, value in node.items():
                        # SHA-256 hex digests randomly contain 2-digit substrings (e.g. "42"/"99").
                        if key in {"sha256", "plan_sha256"} and isinstance(value, str):
                            continue
                        # pytest tmp_path dirs (e.g. pytest-1422) can contain "42"/"99" substrings.
                        if key == "manifest_path" and value in {str(m1), str(m2)}:
                            continue
                        assert _marker not in str(key)
                        _assert_no_secret_marker(value)
                elif isinstance(node, list):
                    for item in node:
                        _assert_no_secret_marker(item)
                else:
                    assert _marker not in str(node)

            _assert_no_secret_marker(copy_payload)


def test_c308_c270_policy_check_omits_input_sha256_without_mutating_governance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    manifest = _write_manifest(
        tmp_path,
        "policy.yaml",
        password_yaml='"secret-value-123"',
        marker="secret-value-123",
        principal_uid="p.alice",
    )

    gov_out = gov_policy_check.policy_check({"schema": "keeper-vault.v1", "records": []})
    assert "input_sha256" in gov_out["provenance"]

    mcp_out = refusal_explain.policy_check(str(manifest))
    assert "input_sha256" not in (mcp_out.get("provenance") or {})
    assert "input_sha256" not in json.dumps(mcp_out)

    ext_prov = {"engine": "opa", "policy_sha256": "abc", "input_sha256": "deadbeef"}
    fake_result = {
        "status": "ok",
        "decision": "allowed",
        "violations": [],
        "external_policy": {
            "configured": True,
            "evaluated": True,
            "decision": "allowed",
            "provenance": ext_prov,
        },
        "provenance": {
            "baseline_pack": "baseline-2026",
            "input_sha256": "deadbeef",
            "external": ext_prov,
        },
    }
    monkeypatch.setattr(refusal_explain, "governance_policy_check", lambda _m: fake_result)
    mcp_ext = refusal_explain.policy_check(str(manifest))
    assert "input_sha256" not in mcp_ext["provenance"]
    assert "input_sha256" not in mcp_ext["provenance"]["external"]
    assert "input_sha256" not in mcp_ext["external_policy"]["provenance"]
    assert "deadbeef" not in json.dumps(mcp_ext)
    # Original governance dict must not be mutated.
    assert fake_result["provenance"]["input_sha256"] == "deadbeef"
    assert ext_prov["input_sha256"] == "deadbeef"


def test_c308_c256_numeric_yaml_and_json_lexical_secrets_extracted() -> None:
    yaml_raw = (
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: rec.pin\n"
        "    title: Service-0012\n"
        "    fields:\n"
        "      - type: pinCode\n"
        "        value: [0012, 0x1f, 12:34]\n"
    )
    y_res = extract_manifest_secrets_checked(yaml_raw, suffix=".yaml")
    assert y_res.parsed_ok is True
    for expected in ("0012", "10", "0x1f", "31", "12:34", "754"):
        assert expected in y_res.secrets

    json_raw = json.dumps(
        {
            "schema": "keeper-vault.v1",
            "records": [{"uid_ref": "rec.pin", "fields": [{"type": "pinCode", "value": [834205, 1.5]}]}],
        }
    ).replace("1.5", "1.50")
    j_res = extract_manifest_secrets_checked(json_raw, suffix=".json")
    assert j_res.parsed_ok is True
    for expected in ("834205", "1.50", "1.5"):
        assert expected in j_res.secrets

    scrubbed = scrub_value_with_secrets({"title": "Service-834205", "note": "raw-1.50"}, j_res.secrets)
    assert scrubbed == {"title": "Service-[REDACTED]", "note": "raw-[REDACTED]"}


def test_c308_c242_malformed_manifest_suppresses_secret_echo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    secret = "SYNTH_MALFORMED_SECRET_4419"  # pragma: allowlist secret
    bad = tmp_path / "broken.yaml"
    bad.write_text(f"records: [{secret}: [unclosed\n", encoding="utf-8")

    server = create_server()

    async def _run() -> tuple[Any, ...]:
        return await asyncio.gather(
            server.call_tool("keeper-manifest.list_records", {"manifest_path": str(bad)}),
            server.call_tool("keeper-manifest.refusal_explain", {"manifest_path": str(bad)}),
            server.call_tool("keeper-manifest.policy_check", {"manifest_path": str(bad)}),
        )

    results = asyncio.run(_run())
    for outcome in (
        *results,
        km_validate(str(bad)),
        km_plan(str(bad)),
        km_apply_dry(str(bad)),
        plan_propose.nhi_audit(str(bad)),
    ):
        serialized = _serialize_any(outcome)
        assert secret not in serialized
        assert "malformed manifest" in serialized.lower()


def test_c308_mock_provider_single_read_and_direct_dict_scrub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import keeper_manifest_mcp_server.mock_provider as mock_provider_mod

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    manifest = _write_manifest(
        tmp_path,
        "single.yaml",
        password_yaml='"834205"',
        marker="834205",
        field_type="pinCode",
        record_uid="834205",
    )
    reads = 0
    orig_read = mock_provider_mod.read_safe_manifest_text

    def counting_read(*args: Any, **kwargs: Any) -> tuple[Path, str]:
        nonlocal reads
        reads += 1
        return orig_read(*args, **kwargs)

    monkeypatch.setattr(mock_provider_mod, "read_safe_manifest_text", counting_read)
    provider = MockProvider.from_path(manifest)
    assert reads == 1
    assert "834205" in provider.manifest_secrets
    assert "834205" not in _serialize_any(provider.blast_radius("834205"))

    direct = MockProvider(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "rec.pin",
                    "title": "Service-834205",
                    "fields": [{"type": "pinCode", "value": [834205]}],
                }
            ],
        }
    )
    assert "834205" in direct.manifest_secrets
    assert "834205" not in _serialize_any(direct.list_records())
    with pytest.raises(ValueError) as exc_info:
        direct.inspect_record("834205")
    assert "834205" not in str(exc_info.value)
