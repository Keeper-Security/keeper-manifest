"""``keeper-manifest pre-commit scan`` - detect secrets in staged git diff."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli._precommit.patterns import PATTERNS, DetectionPattern
from keeper_manifest.core.redact import _redact_string  # noqa: PLC2701

# Exit codes (mirrors main.py taxonomy)
EXIT_OK = 0
EXIT_FINDINGS = 1  # secrets detected - block the commit
_MAX_STAGED_DIFF_BYTES = 10 * 1024 * 1024


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    file: str
    line_start: int
    line_end: int
    pattern_name: str
    kind: str
    redacted_snippet: str
    vault_field: str
    suggested_uid_ref: str = ""
    manifest_stanza: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Diff parsing
# ---------------------------------------------------------------------------


def _get_staged_diff(from_ref: str | None, to_ref: str | None) -> str:
    """Run ``git diff`` with deterministic flags and return the unified-diff text."""
    for label, ref in (("--from", from_ref), ("--to", to_ref)):
        if ref and ref.startswith("-"):
            raise click.UsageError(f"{label} must be a Git ref, not an option: {ref!r}")
    base = [
        "git",
        "--no-pager",
        "-c",
        "core.fsmonitor=false",
        "diff",
        "-U0",
        "--no-ext-diff",
        "--no-textconv",
        "--text",
        "--no-color",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]
    if from_ref or to_ref:
        cmd = list(base)
        if from_ref:
            cmd.append(from_ref)
        if to_ref:
            cmd.append(to_ref)
        cmd.append("--")
    else:
        cmd = [*base, "--cached", "--"]

    with tempfile.TemporaryFile(mode="w+b") as stdout_file:
        result = subprocess.run(
            cmd,
            stdout=stdout_file,
            stderr=subprocess.PIPE,
            text=False,
            check=False,
        )
        if result.stdout is not None:
            raw_stdout = result.stdout
            if isinstance(raw_stdout, str):
                diff = raw_stdout
            else:
                diff = bytes(raw_stdout).decode("utf-8", errors="replace")
        else:
            stdout_file.seek(0)
            raw_stdout = stdout_file.read(_MAX_STAGED_DIFF_BYTES + 1)
            if len(raw_stdout) > _MAX_STAGED_DIFF_BYTES:
                click.echo(
                    "git diff exceeds the pre-commit scan size limit; commit blocked",
                    err=True,
                )
                sys.exit(EXIT_FINDINGS)
            diff = raw_stdout.decode("utf-8", errors="replace")
    if result.returncode != 0:
        raw_stderr = result.stderr or b""
        stderr_text = (
            raw_stderr.decode("utf-8", errors="replace")
            if isinstance(raw_stderr, bytes)
            else str(raw_stderr)
        )
        click.echo(f"git diff failed: {stderr_text.strip()}", err=True)
        sys.exit(EXIT_FINDINGS)
    return diff


def _parse_diff_hunks(diff_text: str) -> list[tuple[str, int, str]]:
    """Yield ``(filename, line_number, added_line)`` for every ``+`` line in diff.

    Only added lines (starting with ``+`` but not ``+++``) are scanned
    because removed lines cannot reach the remote.
    """
    current_file = "<unknown>"
    current_line = 0
    results: list[tuple[str, int, str]] = []

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            continue
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:]
            continue
        if raw_line.startswith("+++ /dev/null"):
            current_file = "<deleted>"
            continue
        if raw_line.startswith("@@"):
            # Parse ``@@ -old +new,count @@``
            parts = raw_line.split("+")
            if len(parts) >= 2:
                after = parts[1].split()[0]
                try:
                    current_line = int(after.split(",")[0])
                except ValueError:
                    current_line = 0
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            results.append((current_file, current_line, raw_line[1:]))
            current_line += 1
        elif not raw_line.startswith("-"):
            current_line += 1

    return results


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def _make_uid_ref(pattern: DetectionPattern, filename: str, line: int) -> str:
    safe_name = Path(filename).stem.replace(".", "-").replace("/", "-")
    return f"secret.{pattern.kind}.{safe_name}-line{line}"


def _make_manifest_stanza(finding: Finding) -> str:
    return (
        "# keeper-vault.v1 suggested record - paste into a manifest file:\n"
        "# schema: keeper-vault.v1\n"
        "# records:\n"
        f"#   - uid_ref: {finding.suggested_uid_ref}\n"
        f"#     type: login\n"
        f'#     title: "Rotate me - {finding.pattern_name} at {finding.file}:{finding.line_start}"\n'
        f"#     fields:\n"
        f"#       - type: {finding.vault_field}\n"
        f"#         label: secret_value\n"
        f"#         value: [REPLACE_WITH_ACTUAL_SECRET]\n"
        "# Run: keeper-manifest pre-commit emit-manifest "
        f"{finding.file}:{finding.line_start} --out remediation.yaml\n"
    )


def scan_diff(diff_text: str) -> list[Finding]:
    """Apply all detection patterns against parsed diff lines; return findings."""
    lines = _parse_diff_hunks(diff_text)
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    for filename, lineno, content in lines:
        for pattern in PATTERNS:
            m = pattern.regex.search(content)
            if not m:
                continue
            key = (filename, lineno, pattern.name)
            if key in seen:
                continue
            seen.add(key)

            # Mask the matched token using the detection pattern itself, then
            # apply the generic redact pass so tokens also caught by redact.py
            # are masked consistently.
            token = m.group(0)
            masked_line = content.replace(token, f"{token[:4]}***")
            redacted = _redact_string(masked_line)

            uid_ref = _make_uid_ref(pattern, filename, lineno)
            finding = Finding(
                file=filename,
                line_start=lineno,
                line_end=lineno,
                pattern_name=pattern.name,
                kind=pattern.kind,
                redacted_snippet=redacted.strip(),
                vault_field=pattern.vault_field,
                suggested_uid_ref=uid_ref,
            )
            finding.manifest_stanza = _make_manifest_stanza(finding)
            findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# CLI command
# ---------------------------------------------------------------------------


@click.command("scan")
@click.option("--from", "from_ref", default=None, help="Git ref for start of diff range.")
@click.option("--to", "to_ref", default=None, help="Git ref for end of diff range.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit stable JSON array.")
def scan_cmd(from_ref: str | None, to_ref: str | None, as_json: bool) -> None:
    """Scan staged changes (or a ref range) for secrets and suggest vault replacements.

    Exits non-zero when any finding is detected so this command blocks the commit.
    Use ``keeper-manifest pre-commit install`` to wire it as a git hook.
    """
    diff = _get_staged_diff(from_ref, to_ref)
    findings = scan_diff(diff)

    if as_json:
        click.echo(json.dumps([f.as_dict() for f in findings], indent=2))
        sys.exit(EXIT_FINDINGS if findings else EXIT_OK)

    if not findings:
        click.echo("pre-commit scan: no secrets detected. Proceeding.")
        sys.exit(EXIT_OK)

    click.echo(
        f"\n\u26a0\ufe0f  Keeper Manifest pre-commit: {len(findings)} potential secret(s) detected.\n",
        err=True,
    )
    for f in findings:
        click.echo(
            f"  \u2022 {f.file}:{f.line_start}  [{f.pattern_name}]  {f.redacted_snippet}",
            err=True,
        )
        click.echo(f.manifest_stanza, err=True)

    click.echo(
        "\nReplace secrets with keeper-vault.v1 manifest references before committing.\n"
        "Run `keeper-manifest pre-commit emit-manifest` to generate a skeleton manifest.\n",
        err=True,
    )
    sys.exit(EXIT_FINDINGS)
