"""Regression tests for RT-48: LangChain tools env scrubbing, safe PATH, and private cwd."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.integrations import langchain as lc


@pytest.mark.parametrize(
    "tool_cls,kwargs",
    [
        (lc.KeeperManifestValidateTool, {}),
        (lc.KeeperManifestPlanTool, {}),
        (lc.KeeperManifestApplyTool, {"dry_run": True}),
    ],
)
def test_rt48_all_tools_scrub_env_resolve_safe_bin_and_use_private_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_cls: type,
    kwargs: dict[str, object],
) -> None:
    manifest = tmp_path / "m.yaml"
    manifest.write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("UNRELATED_HOST_SECRET", "SHOULD_NOT_PASS")
    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "/evil/helper")
    monkeypatch.setenv("SSL_CERT_FILE", "/evil/ca.pem")
    monkeypatch.setenv("PATH", os.pathsep.join([".", "/usr/bin", "/bin", str(tmp_path)]))

    captured: dict[str, object] = {}

    def fake_resolve(argv: list[str], *, cwd: str) -> tuple[list[str], str]:
        captured["cmd"] = argv
        captured["cwd"] = cwd
        return argv, cwd

    def fake_run(_resolved: object, **kw: object) -> MagicMock:
        captured["env"] = kw.get("env")
        return MagicMock(returncode=0, stdout='{"summary": {}}', stderr="")

    expected_bin = os.path.abspath("/usr/local/bin/keeper-manifest")
    with (
        patch.object(lc, "_require_langchain", lambda: None),
        patch.object(lc, "_resolve_km_bin", return_value=expected_bin),
        patch.object(lc.UserCommandExec, "resolve_and_audit", side_effect=fake_resolve),
        patch.object(lc.UserCommandExec, "run", side_effect=fake_run),
    ):
        tool_cls()._run(str(manifest), **kwargs)

    assert captured["cmd"][0] == expected_bin  # type: ignore[index]
    env = captured["env"]
    assert isinstance(env, dict)
    assert "UNRELATED_HOST_SECRET" not in env
    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in env
    assert "SSL_CERT_FILE" not in env
    assert "." not in env.get("PATH", "").split(os.pathsep)
    assert captured["cwd"] is not None
    assert Path(str(captured["cwd"])).resolve() != tmp_path.resolve()
