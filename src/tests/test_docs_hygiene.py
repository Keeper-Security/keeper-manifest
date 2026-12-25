from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

DOCS_ROOT = Path("docs")
CLI_REFERENCE = DOCS_ROOT / "reference" / "CLI_REFERENCE.md"
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
BOLD_SINGLE_CODE_RE = re.compile(r"(?<!\*)\*\*`[^`]+`\*\*(?!\*)")
PUBLIC_REPO_ROOTS = [
    Path("README.md"),
    Path("src/keeper_manifest"),
    Path("src/keeper-manifest-mcp-server"),
    Path("docs"),
    Path("examples"),
    Path("scripts"),
    Path("src/tests"),
]
PUBLIC_LEAK_PATTERNS = [
    "/Users/martin",
    "Martin shared",
    "craig-review",
    "POST-PATCH-BLOCKERS",
    "REVIEW.md",
    "LESSONS.md",
    "JOURNAL.md",
    "REL-5121",
    "REL-AI-001",
]
PAM_ALIGNMENT_FAMILIES = {
    "pam-environment.v1",
    "keeper-privileged-access.v1",
    "keeper-pam-extended.v1",
    "keeper-tunnel.v1",
    "pam-connection-profile.v1",
    "db-access-policy.v1",
    "gateway-ha.v1",
}


def _public_docs() -> list[Path]:
    return sorted(
        path
        for path in DOCS_ROOT.rglob("*.md")
        if path.name not in {"STYLE.md", "LLM_SCAFFOLD.md"}
        and "_includes" not in path.parts
        and "keeper-alignment" not in path.parts
    )


def _non_fenced_lines(path: Path) -> list[tuple[int, str]]:
    in_fence = False
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append((lineno, line))
    return out


def test_public_docs_have_one_h1_and_no_heading_jumps() -> None:
    failures: list[str] = []
    for path in _public_docs():
        headings: list[tuple[int, int]] = []
        for lineno, line in _non_fenced_lines(path):
            match = re.match(r"^(#{1,6})\s+\S", line)
            if match:
                headings.append((lineno, len(match.group(1))))
        if not headings:
            continue
        if headings[0][1] != 1:
            failures.append(f"{path}:{headings[0][0]} first heading must be h1")
        h1s = [lineno for lineno, level in headings if level == 1]
        if len(h1s) > 1:
            failures.append(f"{path}:{h1s[1]} multiple h1 headings")
        previous_level = headings[0][1]
        for lineno, level in headings[1:]:
            if level > previous_level + 1:
                failures.append(f"{path}:{lineno} heading jumps h{previous_level}->h{level}")
            previous_level = level
    assert failures == []


def test_public_docs_do_not_link_to_author_only_files() -> None:
    failures: list[str] = []
    docs_root = DOCS_ROOT.resolve()
    for path in _public_docs():
        for lineno, line in _non_fenced_lines(path):
            for target in LINK_RE.findall(line):
                normalized = target.split("#", 1)[0]
                if not normalized:
                    continue
                if normalized.startswith(("http://", "https://")):
                    if "/.internal/" in normalized:
                        failures.append(f"{path}:{lineno} author-only link: {target}")
                    continue
                if ".internal/" in normalized:
                    failures.append(f"{path}:{lineno} author-only or cross-tree link: {target}")
                    continue
                if normalized.startswith(".."):
                    resolved = (path.parent / normalized).resolve()
                    try:
                        resolved.relative_to(docs_root)
                    except ValueError:
                        failures.append(f"{path}:{lineno} author-only or cross-tree link: {target}")
    assert failures == []


def test_public_docs_avoid_bold_around_single_code_tokens() -> None:
    failures: list[str] = []
    for path in _public_docs():
        for lineno, line in _non_fenced_lines(path):
            if BOLD_SINGLE_CODE_RE.search(line):
                failures.append(f"{path}:{lineno} bold wraps a single code token")
    assert failures == []


def test_public_repo_does_not_ship_internal_review_notes() -> None:
    internal_docs: list[Path] = []
    internal_dir = Path(".internal")
    if internal_dir.exists():
        internal_docs.extend(internal_dir.glob("RECAP*.md"))
        internal_docs.extend(internal_dir.glob("REVIEW*.md"))
    root_docs = list(Path(".").glob("RECAP*.md")) + list(Path(".").glob("REVIEW*.md"))
    existing = sorted(str(path) for path in [*internal_docs, *root_docs] if path.exists())

    assert existing == []


def test_public_repo_avoids_personal_and_review_leak_markers() -> None:
    """Public source files must not carry local paths or named review scaffolding."""
    failures: list[str] = []
    for root in PUBLIC_REPO_ROOTS:
        paths = [root] if root.is_file() else sorted(root.rglob("*"))
        for path in paths:
            if (
                not path.is_file()
                or path.suffix not in {".md", ".py", ".json", ".yaml", ".yml", ".html", ".js"}
                or path.name == "test_docs_hygiene.py"
                or "SECURITY_RED_TEAM_REPORT.md" in str(path)
                or "SECURITY_BLUE_TEAM_REPORT.md" in str(path)
                or "RELEASE_PREP.md" in str(path)
            ):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for marker in PUBLIC_LEAK_PATTERNS:
                if marker in text:
                    failures.append(f"{path}: contains {marker!r}")
    assert failures == []


def test_alignment_matrix_maps_pam_rows_to_pam_not_kcm() -> None:
    alignment_path = Path("docs/keeper-alignment/capability-matrix.md")
    if not alignment_path.exists():
        alignment_path = Path("docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md")
    matrix = alignment_path.read_text(encoding="utf-8")
    failures: list[str] = []
    for line in matrix.splitlines():
        if not line.startswith("| `"):
            continue
        columns = [part.strip() for part in line.strip("|").split("|")]
        family = columns[0].strip("`")
        if family in PAM_ALIGNMENT_FAMILIES and "keeper-connection-manager" in line.lower():
            failures.append(line)

    assert failures == []


def test_preview_surfaces_are_marked_reference_not_production() -> None:
    required = [
        Path("integrations/kubernetes/README.md"),
        Path("integrations/crossplane/README.md"),
        Path("integrations/pulumi/README.md"),
    ]

    missing = [
        str(path)
        for path in required
        if "reference implementation - not production"
        not in path.read_text(encoding="utf-8").lower()
    ]
    assert missing == []


def test_cli_reference_matches_visible_top_level_commands() -> None:
    help_text = subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli", "--help"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    reference = CLI_REFERENCE.read_text(encoding="utf-8")

    for command in ("bundle", "keeper-run", "scan"):
        assert re.search(rf"^\s+{re.escape(command)}(?:\s|$)", help_text, re.MULTILINE)
        assert re.search(rf"\|\s*`{re.escape(command)}(?:\s|`)", reference)

    for command in ("init", "fmt", "lint"):
        assert re.search(rf"^\s+{re.escape(command)}(?:\s|$)", help_text, re.MULTILINE) is None
        assert re.search(rf"\|\s*`{re.escape(command)}(?:\s|`)", reference) is None


def test_km30_mcp_and_capability_docs_match_single_server_17_tools_and_58_families() -> None:
    """KM-30: Scoped docs and MCP README must reflect 1 MCP server, 17 tools, 58 families, APPLY_BLOCKED."""
    import json
    import os

    repo_root = Path(__file__).resolve().parents[2]
    py_parts = [
        str(repo_root / "src" / "keeper-manifest-mcp-server"),
        str(repo_root / "src"),
    ]
    existing_py = os.environ.get("PYTHONPATH", "")
    if existing_py:
        py_parts.extend(p for p in existing_py.split(os.pathsep) if p and p not in py_parts)
    child_env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join(py_parts),
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json, sys\n"
                "from keeper_manifest_mcp_server.safety import APPLY_BLOCKED\n"
                "from keeper_manifest_mcp_server.server import TOOL_SPECS\n"
                "assert 'keepercommander' not in sys.modules\n"
                "print(json.dumps({'apply_blocked': APPLY_BLOCKED, "
                "'tool_names': [name for name, _fn, _desc in TOOL_SPECS]}))\n"
            ),
        ],
        env=child_env,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    mcp_payload = json.loads(proc.stdout.strip())
    assert mcp_payload["apply_blocked"] is True
    expected_tool_names: list[str] = mcp_payload["tool_names"]
    assert len(expected_tool_names) == 17

    scoped_docs = [
        Path("docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md"),
        Path("docs/capabilities/CAPABILITY_STATUS.md"),
        Path("docs/capabilities/COMPATIBILITY.md"),
        Path("docs/architecture/overview.md"),
        Path("docs/mcp/MCP_SERVER.md"),
        Path("docs/ai-assistant/overview.md"),
        Path("docs/capabilities/TOUR.md"),
        Path("docs/start/MODES.md"),
        Path("src/keeper-manifest-mcp-server/README.md"),
    ]

    forbidden_phrases = (
        "keeper_manifest_validate",
        "keeper_manifest_plan",
        "keeper_manifest_apply",
        "keeper_manifest_diff",
        "keeper_manifest_export",
        "keeper_manifest_report",
        "keeper_manifest_bus_publish",
        "keeper_manifest_bus_get",
        "propose_cyberark_migration",
        "14 read-only tools",
        "14 supported MCP tools",
        "14 stdio tools",
        "fourteen FastMCP tools",
        "fourteen tools",
        "**55** families",
        "55 families",
        "trusted MCP",
        "trusted apply-capable tools",
        "in-repo MCP server",
    )

    failures: list[str] = []
    for doc_path in scoped_docs:
        text = doc_path.read_text(encoding="utf-8")
        for bad in forbidden_phrases:
            if bad in text:
                failures.append(f"{doc_path}: contains stale/phantom MCP phrase {bad!r}")

    mcp_doc_text = Path("docs/mcp/MCP_SERVER.md").read_text(encoding="utf-8")
    mcp_readme_text = Path("src/keeper-manifest-mcp-server/README.md").read_text(encoding="utf-8")
    for tool_name in expected_tool_names:
        if tool_name not in mcp_doc_text:
            failures.append(f"docs/mcp/MCP_SERVER.md: missing registered MCP tool {tool_name!r}")
        if tool_name not in mcp_readme_text:
            failures.append(
                f"src/keeper-manifest-mcp-server/README.md: missing registered MCP tool {tool_name!r}"
            )

    assert failures == []
