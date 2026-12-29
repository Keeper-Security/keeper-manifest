"""``keeper-manifest audit-refs`` command."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli._report import runner as keeper_runner
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import ResourceLimitError, read_text_limited

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_BROKEN = 2
_MAX_AUDIT_FILE_BYTES = 5 * 1024 * 1024

_UID_RE = r"([A-Za-z0-9_\-]{20,})"
_KSM_NOTATION_RE = re.compile(rf"ksm://{_UID_RE}:[A-Za-z_][A-Za-z0-9_]*")
_YAML_REF_RE = re.compile(
    rf"(?m)\b(?:password|value|otp|private_key|private_pem_key|passphrase)_ksm_ref:\s*['\"]?{_UID_RE}(?::[A-Za-z0-9_:\-]+)?"
)
_SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache", "node_modules"}


@dataclass(frozen=True)
class RefFinding:
    uid: str
    path: Path
    line: int


@click.command("audit-refs")
@click.argument("path", required=False, type=click.Path(path_type=Path), default=Path("."))
@click.pass_context
def audit_refs_cmd(ctx: click.Context, path: Path) -> None:
    """Scan a codebase for KSM refs and validate them when using Commander."""
    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    try:
        findings = scan_ksm_refs(path)
        provider = str((ctx.obj or {}).get("provider") or "mock")
        rows = build_ref_status(findings, provider=provider)
    except Exception as exc:  # noqa: BLE001
        km_output.emit_err(f"error: {redact(str(exc))}")
        sys.exit(EXIT_GENERIC)

    if provider != "commander" and findings:
        click.echo("UNKNOWN refs found; use --provider commander to validate")
    for row in rows:
        km_output.emit_terminal(f"{row['uid']} {row['status']} {row['path']}:{row['line']}")
    sys.exit(EXIT_BROKEN if any(row["status"] == "BROKEN" for row in rows) else EXIT_OK)


def scan_ksm_refs(path: Path) -> list[RefFinding]:
    roots = [path] if path.is_file() else _iter_files(path)
    findings: list[RefFinding] = []
    for file_path in roots:
        try:
            text = read_text_limited(
                file_path,
                max_bytes=_MAX_AUDIT_FILE_BYTES,
                label="audit target file",
                limit_name="KEEPER_MANIFEST_AUDIT_REFS_MAX_BYTES",
            )
        except (UnicodeDecodeError, OSError, ResourceLimitError, ValueError):
            continue
        for pattern in (_KSM_NOTATION_RE, _YAML_REF_RE):
            for match in pattern.finditer(text):
                findings.append(
                    RefFinding(
                        uid=match.group(1), path=file_path, line=_line_number(text, match.start())
                    )
                )
    return sorted(_unique_findings(findings), key=lambda f: (f.uid, str(f.path), f.line))


def build_ref_status(findings: list[RefFinding], *, provider: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for finding in findings:
        if provider != "commander":
            status = "UNKNOWN"
        else:
            status = "VALID" if check_ksm_uid(finding.uid) else "BROKEN"
        rows.append(
            {
                "uid": finding.uid,
                "path": str(finding.path),
                "line": finding.line,
                "status": status,
            }
        )
    return rows


def check_ksm_uid(uid: str) -> bool:
    from keeper_manifest.auth._config_probe import resolve_commander_config_env  # noqa: PLC0415

    try:
        keeper_runner.run_keeper_batch(
            ["secrets-manager", "secret", "get", "--uid", uid],
            keeper_bin=os.environ.get("KEEPER_BIN"),
            config_file=resolve_commander_config_env(),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        text = str(exc).lower()
        if "404" in text or "not found" in text or "no such" in text:
            return False
        raise
    return True


def _iter_files(root: Path) -> list[Path]:
    if not root.exists():
        return []
    return [
        path
        for path in root.rglob("*")
        if path.is_file() and not any(part in _SKIP_DIRS for part in path.parts)
    ]


def _line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _unique_findings(findings: list[RefFinding]) -> list[RefFinding]:
    seen: set[tuple[str, Path, int]] = set()
    unique: list[RefFinding] = []
    for finding in findings:
        key = (finding.uid, finding.path, finding.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


__all__ = [
    "RefFinding",
    "audit_refs_cmd",
    "build_ref_status",
    "check_ksm_uid",
    "scan_ksm_refs",
]
