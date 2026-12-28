"""Step 3b regression tests: B1 regex-work and JSON parse size/depth guards."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import agent_broker, spiffe_runtime
from keeper_manifest.core.domains.spiffe.models_spiffe import (
    SpiffeIdentityRule,
    SpiffeMatchMode,
)
from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.core.spiffe_runtime import (
    SpiffeRuleEvaluator,
    SpiffeRuntime,
    SpiffeRuntimeError,
    _decode_unverified_claims,
    _validate_regex_pattern,
)


def _load_tf_bridge() -> Any:
    path = (
        Path(__file__).resolve().parents[3]
        / "integrations"
        / "terraform"
        / "modules"
        / "keeper_pam_environment"
        / "scripts"
        / "keeper_manifest_tf_bridge.py"
    )
    spec = importlib.util.spec_from_file_location("km_tf_bridge_b1_test", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _nested_json(depth: int) -> str:
    return ("[" * depth) + "0" + ("]" * depth)


def _nested_json_obj(depth: int) -> str:
    return ('{"a":' * depth) + "1" + ("}" * depth)


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "(a+){1,10}",
        "(a*){2,}",
        "(a+){10}",
        "(a{1,10})+",
        "(a{2,}){2,}",
        "((a+))+",
        "(?:a+){2,}",
        "(a|b+)+",
        "(a|a)+",
        "(a|aa)+",
        "(|a)+",
        "(.*|a)+",
        "[a-z]{65}",
        r"(\w+)\1",
        "(((((((((a)))))))))",
        "(a",
        "[a",
        "(?=a)a",
        "a" * 513,
        "a?" * 33,
    ],
)
def test_spiffe_regex_guard_rejects_redos_and_structural_bypasses(bad_pattern: str) -> None:
    with pytest.raises(ValueError):
        _validate_regex_pattern(bad_pattern)


@pytest.mark.parametrize(
    ("pattern", "spiffe_id", "expected"),
    [
        (
            r"^spiffe://acme\.com/ns/(prod|staging)/sa/[a-z0-9-]{1,63}$",
            "spiffe://acme.com/ns/prod/sa/ci-runner",
            True,
        ),
        (
            r"spiffe://acme\.com/ns/prod/sa/ci-[a-z0-9-]+",
            "spiffe://acme.com/ns/prod/sa/ci-123",
            True,
        ),
        (
            r"spiffe://acme\.com/ns/prod/sa/[a-f0-9]{12}",
            "spiffe://acme.com/ns/prod/sa/deadbeef0123",
            True,
        ),
        (
            r"(a+){1,10}",
            "a" * 10,
            False,
        ),
    ],
)
def test_spiffe_regex_evaluator_allows_safe_patterns_and_blocks_bypasses(
    pattern: str, spiffe_id: str, expected: bool
) -> None:
    rule = SpiffeIdentityRule(
        spiffe_id=pattern,
        match=SpiffeMatchMode.regex,
        trust_domain="acme.com",
    )
    evaluator = SpiffeRuleEvaluator()
    matched, _granted, _jit = evaluator.match(spiffe_id, [rule])
    assert bool(matched) is expected


def test_spiffe_regex_evaluator_rejects_oversized_spiffe_id() -> None:
    rule = SpiffeIdentityRule(
        spiffe_id=r"spiffe://acme\.com/ns/prod/sa/[a-z]+",
        match=SpiffeMatchMode.regex,
        trust_domain="acme.com",
    )
    oversized = "spiffe://acme.com/ns/prod/sa/" + ("a" * 2050)
    matched, _granted, _jit = SpiffeRuleEvaluator().match(oversized, [rule])
    assert matched == []


def test_spiffe_fetch_jwks_rejects_deeply_nested_json(monkeypatch: pytest.MonkeyPatch) -> None:
    deep_payload = _nested_json_obj(100).encode("utf-8")

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    monkeypatch.setattr(spiffe_runtime, "require_safe_url", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        spiffe_runtime,
        "safe_urlopen",
        lambda *_a, **_kw: _FakeResp(deep_payload),
    )

    rt = SpiffeRuntime(jwks_url="http://127.0.0.1:8081", trust_domain="acme.com")
    with pytest.raises(SpiffeRuntimeError, match="depth limit"):
        rt._fetch_jwks()


def test_spiffe_decode_jwt_rejects_oversized_and_deep_payload() -> None:
    deep_b64 = (
        base64.urlsafe_b64encode(_nested_json_obj(50).encode("utf-8")).decode("ascii").rstrip("=")
    )
    token = f"e30.{deep_b64}.sig"
    with pytest.raises(SpiffeRuntimeError, match="size or depth limit"):
        _decode_unverified_claims(token)

    huge_token = "a." + ("b" * 70_000) + ".c"
    with pytest.raises(SpiffeRuntimeError, match="maximum allowed size"):
        _decode_unverified_claims(huge_token)


def test_agent_broker_rejects_deeply_nested_json_manifest(tmp_path: Path) -> None:
    bad = tmp_path / "deep.json"
    bad.write_text(_nested_json_obj(100), encoding="utf-8")
    with pytest.raises(ResourceLimitError):
        agent_broker._load_ai_token_manifest(bad)


def test_tf_bridge_enforces_depth_and_size_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bridge = _load_tf_bridge()

    # Depth 5000 must raise ResourceLimitError (no RecursionError).
    with pytest.raises(bridge.ResourceLimitError):
        bridge.json_loads_limited(
            _nested_json(5000),
            max_bytes=1_048_576,
            max_depth=64,
            label="test",
            byte_limit_name="MAX_BYTES",
            depth_limit_name="MAX_DEPTH",
        )

    # _infer_manifest_name must reject deeply nested JSON manifests.
    deep_manifest = tmp_path / "deep.json"
    deep_manifest.write_text(_nested_json_obj(100), encoding="utf-8")
    with pytest.raises(bridge.ResourceLimitError):
        bridge._infer_manifest_name(str(deep_manifest))

    # _infer_manifest_name must reject oversized files.
    monkeypatch.setenv("KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES", "128")
    big_manifest = tmp_path / "big.json"
    big_manifest.write_text(json.dumps({"name": "x" * 200}), encoding="utf-8")
    with pytest.raises(bridge.ResourceLimitError):
        bridge._infer_manifest_name(str(big_manifest))


def test_langchain_plan_tool_rejects_deeply_nested_plan_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keeper_manifest.integrations import langchain as lc

    manifest = tmp_path / "m.yaml"
    manifest.write_text("schema: pam-environment.v1\n", encoding="utf-8")
    monkeypatch.setattr(lc, "_require_langchain", lambda: None)
    monkeypatch.setattr(lc, "_validate_manifest_path", lambda p: str(manifest))
    monkeypatch.setattr(lc, "_resolve_km_bin", lambda: "/usr/bin/true")
    monkeypatch.setattr(lc, "_run_km_cmd", lambda *_a, **_kw: (0, _nested_json_obj(100), ""))
    result = lc.KeeperManifestPlanTool()._run(str(manifest))
    assert "PLAN ERROR" in result
    assert "invalid plan JSON" in result
