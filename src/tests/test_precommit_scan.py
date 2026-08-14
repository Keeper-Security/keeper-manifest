"""Tests for ``keeper-manifest pre-commit scan`` - detection on fake diffs, clean exit, JSON shape."""

from __future__ import annotations

import json
from unittest.mock import patch

from click.testing import CliRunner

from keeper_manifest.cli._precommit.group import precommit_group
from keeper_manifest.cli._precommit.scan import EXIT_FINDINGS, EXIT_OK, _parse_diff_hunks, scan_diff

# ---------------------------------------------------------------------------
# Fake diff fixtures
# ---------------------------------------------------------------------------

_CLEAN_DIFF = """\
diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,1 +1,2 @@
+print("hello world")
"""

_AWS_KEY_DIFF = """\
diff --git a/config.py b/config.py
--- a/config.py
+++ b/config.py
@@ -0,0 +1,2 @@
+AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
+AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
"""

_GITHUB_PAT_DIFF = """\
diff --git a/ci.yml b/ci.yml
--- a/ci.yml
+++ b/ci.yml
@@ -0,0 +1,1 @@
+GH_TOKEN: ghp_abcdefghijklmnopqrstuvwxyz123456789012
"""

_JWT_DIFF = """\
diff --git a/middleware.py b/middleware.py
--- a/middleware.py
+++ b/middleware.py
@@ -0,0 +1,1 @@
+AUTH_TOKEN = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
"""

_MULTI_HIT_DIFF = """\
diff --git a/secrets.env b/secrets.env
--- a/secrets.env
+++ b/secrets.env
@@ -0,0 +1,3 @@
+API_KEY=supersecretapikey12345678901234
+password=MyV3ryS3cr3tP4ss!
+github_token=ghp_abcdefghijklmnopqrstuvwxyz123456789012
"""


# ---------------------------------------------------------------------------
# Unit tests: _parse_diff_hunks
# ---------------------------------------------------------------------------


def test_parse_clean_diff_returns_added_lines() -> None:
    lines = _parse_diff_hunks(_CLEAN_DIFF)
    assert len(lines) == 1
    filename, lineno, content = lines[0]
    assert filename == "app.py"
    assert lineno == 1
    assert "hello world" in content


def test_parse_diff_tracks_line_numbers() -> None:
    diff = """\
diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -0,0 +5,2 @@
+line_five = 1
+line_six = 2
"""
    lines = _parse_diff_hunks(diff)
    assert lines[0][1] == 5
    assert lines[1][1] == 6


# ---------------------------------------------------------------------------
# Unit tests: scan_diff
# ---------------------------------------------------------------------------


def test_scan_clean_diff_returns_empty() -> None:
    assert scan_diff(_CLEAN_DIFF) == []


def test_scan_detects_aws_access_key() -> None:
    findings = scan_diff(_AWS_KEY_DIFF)
    names = {f.pattern_name for f in findings}
    assert "aws_access_key" in names


def test_scan_detects_github_pat() -> None:
    findings = scan_diff(_GITHUB_PAT_DIFF)
    names = {f.pattern_name for f in findings}
    assert "github_pat" in names


def test_scan_detects_jwt() -> None:
    findings = scan_diff(_JWT_DIFF)
    names = {f.pattern_name for f in findings}
    assert "jwt" in names


def test_scan_redacted_snippet_does_not_contain_raw_secret() -> None:
    findings = scan_diff(_GITHUB_PAT_DIFF)
    assert findings
    for f in findings:
        assert "ghp_abcdefghijklmnopqrstuvwxyz123456789012" not in f.redacted_snippet


def test_scan_finding_has_manifest_stanza() -> None:
    findings = scan_diff(_AWS_KEY_DIFF)
    assert findings
    for f in findings:
        assert "keeper-vault.v1" in f.manifest_stanza
        assert f.suggested_uid_ref


def test_scan_multi_hit_finds_multiple_patterns() -> None:
    findings = scan_diff(_MULTI_HIT_DIFF)
    assert len(findings) >= 2


def test_finding_as_dict_has_required_keys() -> None:
    findings = scan_diff(_AWS_KEY_DIFF)
    assert findings
    d = findings[0].as_dict()
    for key in (
        "file",
        "line_start",
        "line_end",
        "pattern_name",
        "kind",
        "redacted_snippet",
        "vault_field",
    ):
        assert key in d, f"Missing key: {key}"


# ---------------------------------------------------------------------------
# CLI integration tests (Click runner, no real git)
# ---------------------------------------------------------------------------


def _run_scan(diff_text: str, extra_args: list[str] | None = None) -> tuple[int, str]:
    runner = CliRunner()
    with patch("keeper_manifest.cli._precommit.scan._get_staged_diff", return_value=diff_text):
        result = runner.invoke(precommit_group, ["scan"] + (extra_args or []))
    return result.exit_code, result.output


def test_cli_scan_clean_exits_zero() -> None:
    code, output = _run_scan(_CLEAN_DIFF)
    assert code == EXIT_OK
    assert "no secrets" in output.lower()


def test_cli_scan_finding_exits_nonzero() -> None:
    code, _output = _run_scan(_AWS_KEY_DIFF)
    assert code == EXIT_FINDINGS


def test_cli_scan_json_output_is_valid_array() -> None:
    code, output = _run_scan(_AWS_KEY_DIFF, ["--json"])
    assert code == EXIT_FINDINGS
    parsed = json.loads(output)
    assert isinstance(parsed, list)
    assert len(parsed) >= 1


def test_cli_scan_json_clean_is_empty_array() -> None:
    code, output = _run_scan(_CLEAN_DIFF, ["--json"])
    assert code == EXIT_OK
    parsed = json.loads(output)
    assert parsed == []


def test_cli_scan_json_shape() -> None:
    """JSON findings must have stable schema keys."""
    _code, output = _run_scan(_AWS_KEY_DIFF, ["--json"])
    findings = json.loads(output)
    assert findings
    f = findings[0]
    for key in ("file", "line_start", "line_end", "pattern_name", "kind", "redacted_snippet"):
        assert key in f, f"JSON finding missing key: {key}"


def test_cli_scan_output_does_not_contain_raw_secret() -> None:
    """The CLI text output must never echo the raw matched secret value to the terminal.

    Only the masked/redacted form is permitted.  This guards against accidental
    exposure of credentials in CI logs or terminal history.
    """
    raw_secret = "ghp_abcdefghijklmnopqrstuvwxyz123456789012"
    runner = CliRunner()
    with patch(
        "keeper_manifest.cli._precommit.scan._get_staged_diff", return_value=_GITHUB_PAT_DIFF
    ):
        result = runner.invoke(precommit_group, ["scan"], catch_exceptions=False)
    # mix_stderr is not universally supported; output already includes stderr in CliRunner default
    combined = result.output or ""
    assert raw_secret not in combined, (
        "CLI output must not contain the raw secret value - only redacted form is allowed"
    )


def test_cli_scan_json_output_does_not_contain_raw_secret() -> None:
    """JSON output path must also not echo the raw secret value."""
    raw_aws_key = "AKIAIOSFODNN7EXAMPLE"
    _code, output = _run_scan(_AWS_KEY_DIFF, ["--json"])
    findings = json.loads(output)
    for finding in findings:
        assert raw_aws_key not in finding.get("redacted_snippet", ""), (
            "JSON redacted_snippet must not contain the raw secret value"
        )
