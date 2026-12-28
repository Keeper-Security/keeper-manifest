"""Regression tests for C136-1: MCP scanner proposal dirfd confinement on dir swaps."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_MCP_SRC = Path(__file__).resolve().parents[2] / "keeper-manifest-mcp-server"
_REPO_SRC = Path(__file__).resolve().parents[2]


def _run_mcp_child(code: str) -> str:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(_REPO_SRC), str(_MCP_SRC)])
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _setup_workspace(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    sources = ws / "sources"
    sources.mkdir()
    (sources / "source.env").write_text("INSIDE_KEY=inside-val\n", encoding="utf-8")
    (outside / "source.env").write_text(
        "OUTSIDE_KEY=outside-val\n",  # pragma: allowlist secret
        encoding="utf-8",  # pragma: allowlist secret
    )  # pragma: allowlist secret
    findings = ws / "findings.json"
    findings.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": "sources/source.env",
                        "line": 1,
                        "liveness_verified": True,
                        "secret_type": "generic_secret",  # pragma: allowlist secret
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return ws, outside, sources, findings


def test_c136_normal_mcp_proposal_reads_inside_key(tmp_path: Path) -> None:
    ws, _outside, _sources, findings = _setup_workspace(tmp_path)
    out = _run_mcp_child(
        "import json, os\n"
        f"os.environ['KEEPER_MANIFEST_WORKSPACE_ROOT'] = {str(ws)!r}\n"
        "from keeper_manifest_mcp_server.tools import plan_propose\n"
        f"print(json.dumps(plan_propose.propose_keeper_ss_migration({str(findings)!r})))\n"
    )
    res = json.loads(out)
    assert res.get("status") != "error"
    payload = json.dumps(res)
    assert "INSIDE_KEY" in payload
    assert "OUTSIDE_KEY" not in payload


def test_c136_source_dir_swap_never_reads_outside_key(tmp_path: Path) -> None:
    ws, outside, sources, findings = _setup_workspace(tmp_path)
    out = _run_mcp_child(
        "import json, os\n"
        "from pathlib import Path\n"
        "from unittest.mock import patch\n"
        f"os.environ['KEEPER_MANIFEST_WORKSPACE_ROOT'] = {str(ws)!r}\n"
        "from keeper_manifest.migrate import from_keeper_ss\n"
        "from keeper_manifest_mcp_server.tools import plan_propose\n"
        f"sources = Path({str(sources)!r})\n"
        f"outside = Path({str(outside)!r})\n"
        f"moved = Path({str(tmp_path / 'sources-moved')!r})\n"
        "orig = from_keeper_ss.read_bytes_confined\n"
        "swapped = {'done': False}\n"
        "def swap_and_read(root, path, **kw):\n"
        "    if not swapped['done']:\n"
        "        swapped['done'] = True\n"
        "        sources.rename(moved)\n"
        "        sources.symlink_to(outside)\n"
        "    return orig(root, path, **kw)\n"
        "with patch.object(from_keeper_ss, 'read_bytes_confined', side_effect=swap_and_read):\n"
        f"    res = plan_propose.propose_keeper_ss_migration({str(findings)!r})\n"
        "print(json.dumps(res))\n"
    )
    res = json.loads(out)
    assert res.get("status") == "error"
    assert "OUTSIDE_KEY" not in json.dumps(res)


def test_c136_findings_dir_swap_never_reads_outside_findings(tmp_path: Path) -> None:
    ws, outside, _sources, _findings = _setup_workspace(tmp_path)
    sub = ws / "sub"
    sub.mkdir()
    inside_f = sub / "findings.json"
    inside_f.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": "../sources/source.env",
                        "line": 1,
                        "key": "INSIDE_FINDING_KEY",
                        "liveness_verified": True,
                        "secret_type": "generic_secret",  # pragma: allowlist secret
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (outside / "findings.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": "source.env",
                        "line": 1,
                        "key": "OUTSIDE_FINDING_KEY",
                        "liveness_verified": True,
                        "secret_type": "generic_secret",  # pragma: allowlist secret
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out = _run_mcp_child(
        "import json, os\n"
        "from pathlib import Path\n"
        "from unittest.mock import patch\n"
        f"os.environ['KEEPER_MANIFEST_WORKSPACE_ROOT'] = {str(ws)!r}\n"
        "from keeper_manifest.migrate import from_keeper_ss\n"
        "from keeper_manifest_mcp_server.tools import plan_propose\n"
        f"sub = Path({str(sub)!r})\n"
        f"outside = Path({str(outside)!r})\n"
        f"moved = Path({str(tmp_path / 'sub-moved')!r})\n"
        "orig = from_keeper_ss.load_keeper_ss_findings\n"
        "def swap_before_load(path, **kw):\n"
        "    if sub.exists() and not sub.is_symlink():\n"
        "        sub.rename(moved)\n"
        "        sub.symlink_to(outside)\n"
        "    return orig(path, **kw)\n"
        "with patch.object(from_keeper_ss, 'load_keeper_ss_findings', side_effect=swap_before_load):\n"
        f"    res = plan_propose.propose_keeper_ss_migration({str(inside_f)!r})\n"
        "print(json.dumps(res))\n"
    )
    payload = out
    assert "OUTSIDE_FINDING_KEY" not in payload
    assert "OUTSIDE_KEY" not in payload
