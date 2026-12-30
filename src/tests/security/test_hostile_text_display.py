"""Hostile-text sanitization tests across terminal, Markdown, log, MCP, and .gitignore."""

from __future__ import annotations

import io
import json
import logging
import subprocess
from pathlib import Path

import pytest
from rich.console import Console

from keeper_manifest import _obs
from keeper_manifest.cli import renderer as renderer_module
from keeper_manifest.cli.plan_output import (
    _markdown_change_details,
    _markdown_escape,
    _render_atlantis_plan,
    _render_github_comment_plan,
)
from keeper_manifest.cli.renderer import RichRenderer
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.safe_text import safe_rich_text, safe_text, safe_value

HOSTILE_CSI = "\x1b[2K\r\x1b[31mFAKE_OK\x1b[0m"
HOSTILE_C1_CSI = "\x9b31mC1_RED\x9b0m"
HOSTILE_OSC8 = "\x1b]8;;https://evil.example/phish\x07click-here\x1b]8;;\x07"
HOSTILE_OSC_UNTERMINATED = "ok\x1b]8;;https://evil.example/tail"
HOSTILE_DCS = "\x1bP1$q\x1b\\after"
HOSTILE_BIDI = "safe\u202elmx.evil\u2066iso\u2069\u200f\u200e\u061c"
HOSTILE_INVISIBLE = "a\u200bb\u200cc\u200dd\u2060e\u00adf\ufeffg"
HOSTILE_CONTROLS = "x\x00\x07\x08\x0b\x0c\x1f\x7fy"


class TestSafeText:
    def test_strips_ansi_osc_dcs_and_c1_sequences(self) -> None:
        assert "\x1b" not in safe_text(HOSTILE_CSI)
        assert "FAKE_OK" in safe_text(HOSTILE_CSI)
        assert "\x9b" not in safe_text(HOSTILE_C1_CSI)
        assert "C1_RED" in safe_text(HOSTILE_C1_CSI)
        assert safe_text(HOSTILE_OSC8) == "click-here"
        assert "evil.example" not in safe_text(HOSTILE_OSC8)
        assert safe_text(HOSTILE_OSC_UNTERMINATED) == "ok"
        assert safe_text(HOSTILE_DCS) == "after"

    def test_strips_bidi_invisible_and_control_chars(self) -> None:
        cleaned_bidi = safe_text(HOSTILE_BIDI)
        for ch in ("\u202e", "\u2066", "\u2069", "\u200f", "\u200e", "\u061c"):
            assert ch not in cleaned_bidi
        assert safe_text(HOSTILE_INVISIBLE) == "abcdefg"
        assert safe_text(HOSTILE_CONTROLS) == "xy"

    def test_newline_modes(self) -> None:
        raw = "line1\r\nline2\rline3\nline4\tend"
        assert safe_text(raw, mode="plain") == "line1 line2 line3 line4 end"
        assert safe_text(raw, mode="log") == "line1 line2 line3 line4 end"
        assert safe_text(raw, mode="plain", allow_newlines=True) == "line1\nline2 line3\nline4\tend"
        assert "\r" not in safe_text(raw, mode="log", allow_newlines=True)
        # Markdown mode is always single-line even if allow_newlines=True is passed.
        assert "\n" not in safe_text(raw, mode="markdown", allow_newlines=True)

    def test_markdown_mode_escapes_breakout_tokens(self) -> None:
        raw = "a|b `code` </details><script>alert(1)</script> [click](https://evil.example)\nnew"
        out = safe_text(raw, mode="markdown")
        assert "\n" not in out
        assert "\\|" in out
        assert "`" not in out
        assert "&#96;" in out
        assert "</details>" not in out
        assert "<script>" not in out
        assert "&lt;/details&gt;" in out
        assert "&lt;script&gt;" in out
        assert "\\[click\\]" in out

    def test_preserves_benign_utf8(self) -> None:
        sample = "Übersicht — Café / Zażółć gęślą jaźń / 日本語"
        assert safe_text(sample, mode="plain") == sample
        assert safe_text(sample, mode="terminal") == sample
        assert safe_text(sample, mode="markdown") == sample

    def test_invalid_mode_raises(self) -> None:
        with pytest.raises(ValueError, match="Unsupported safe_text mode"):
            safe_text("hello", mode="html")  # type: ignore[arg-type]

    def test_safe_rich_text_escapes_markup(self) -> None:
        out = safe_rich_text("[bold red]FAKE[/]\x1b[31m")
        assert "\x1b" not in out
        assert out == "\\[bold red]FAKE\\[/]"

    def test_safe_value_recurses_preserving_non_strings(self) -> None:
        data = {
            "ok\x1b[31m": ["\u202eabc", ("d\x00e", 42, True, None)],
            "nested": {"k": "line1\nline2"},
        }
        out = safe_value(data, mode="plain")
        assert out == {
            "ok": ["abc", ("de", 42, True, None)],
            "nested": {"k": "line1 line2"},
        }


class TestPlanDiffAndOutcomesDisplay:
    @pytest.fixture(autouse=True)
    def _fixed_console(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            renderer_module,
            "_console",
            lambda: Console(file=io.StringIO(), width=140, force_terminal=False, record=True),
        )

    def _hostile_plan(self) -> Plan:
        return Plan(
            manifest_name=f"prod{HOSTILE_CSI}{HOSTILE_BIDI}[bold red]FAKE[/]",
            changes=[
                Change(
                    kind=ChangeKind.UPDATE,
                    resource_type="pamMachine",
                    uid_ref=f"m1{HOSTILE_OSC8}",
                    title=f"srv{HOSTILE_INVISIBLE}\nfake-row",
                    keeper_uid=f"UID-{HOSTILE_C1_CSI}",
                    before={"note": f"old{HOSTILE_CSI}\nline2"},
                    after={"note": f"new{HOSTILE_BIDI}[red]markup[/]"},
                    reason=f"drift{HOSTILE_CONTROLS}\roverwrite",
                ),
            ],
            order=["m1"],
        )

    def test_render_plan_diff_outcomes_strip_hostile_sequences(self) -> None:
        renderer = RichRenderer()
        plan = self._hostile_plan()
        outcomes = [
            ApplyOutcome(
                uid_ref=f"u1{HOSTILE_CSI}",
                keeper_uid=f"K-{HOSTILE_BIDI}",
                action=f"update{HOSTILE_C1_CSI}",
                details={f"k{HOSTILE_OSC8}": f"v{HOSTILE_CONTROLS}[bold red]SPOOF[/]"},
            )
        ]

        plan_out = renderer.render_plan(plan)
        diff_out = renderer.render_diff(plan)
        outcomes_out = renderer.render_outcomes(outcomes)

        for rendered in (plan_out, diff_out, outcomes_out):
            assert "\x1b" not in rendered
            assert "\x9b" not in rendered
            assert "\u202e" not in rendered
            assert "\u2066" not in rendered
            assert "\u200b" not in rendered
            assert "\x00" not in rendered
            assert "\x07" not in rendered
            assert "\r" not in rendered
            assert "evil.example" not in rendered

        # Literal markup text stays visible instead of being interpreted/dropped by Rich.
        assert "[bold red]FAKE[/]" in plan_out
        assert "[bold red]FAKE[/]" in diff_out
        assert "[bold red]SPOOF[/]" in outcomes_out

    def test_render_plan_sanitizes_recreate_warning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "keeper_manifest.core.uid_continuity.plan_recreate_warnings",
            lambda _plan: [{"message": f"warn{HOSTILE_CSI}{HOSTILE_BIDI}[bold red]BAD[/]"}],
        )
        rendered = RichRenderer().render_plan(self._hostile_plan())
        assert "\x1b" not in rendered
        assert "\u202e" not in rendered
        assert "[bold red]BAD[/]" in rendered


class TestMarkdownPlanOutput:
    def test_atlantis_and_github_comment_neutralize_breakouts(self) -> None:
        hostile_path = Path(f"envs/`prod`</details><script>alert(1)</script>{HOSTILE_CSI}.yaml")
        plan = Plan(
            manifest_name="hostile",
            changes=[
                Change(
                    kind=ChangeKind.UPDATE,
                    resource_type="pamMachine",
                    uid_ref=f"m1 | fake | col\n![img](https://evil.example/x){HOSTILE_BIDI}",
                    title="srv",
                    before={"desc": "old"},
                    after={"desc": "new `b` </details> [click](https://evil.example)"},
                    reason="",
                )
            ],
            order=["m1"],
        )

        atlantis = _render_atlantis_plan(plan, hostile_path)
        gh_comment = _render_github_comment_plan(plan, hostile_path)

        for out in (atlantis, gh_comment):
            assert "\x1b" not in out
            assert "\u202e" not in out
            assert "<script>" not in out
            assert "&lt;script&gt;" in out
            assert "![img](" not in out
            assert "\\[img\\](" in out
            assert "[click](" not in out
            assert "\\[click\\](" in out

        # Exactly one closing </details> tag (the outer wrapper).
        assert gh_comment.count("</details>") == 1
        assert atlantis.count("</details>") == 0

        # _markdown_change_details preserves literal " -> " separator for UPDATE rows.
        md_detail = _markdown_change_details(plan.changes[0])
        assert " -> " in md_detail
        assert "`" not in md_detail
        assert _markdown_escape("a\nb|c`d<e>f[g]h") == "a b\\|c&#96;d&lt;e&gt;f\\[g\\]h"


class TestObsLogSanitization:
    def test_json_formatter_strips_ansi_bidi_cr_and_controls(self) -> None:
        record = logging.LogRecord(
            "keeper_manifest.test",
            logging.INFO,
            __file__,
            1,
            f'msg {HOSTILE_CSI}{HOSTILE_BIDI}{HOSTILE_CONTROLS}\r\n{{"forged":true}}',
            (),
            None,
        )
        record.correlation_id = f"corr-{HOSTILE_OSC8}\r\nX"
        record.extra_field = f"val-{HOSTILE_C1_CSI}"

        raw = _obs.JSONFormatter().format(record)
        assert "\r" not in raw
        assert "\n" not in raw  # single-line JSON log entry
        payload = json.loads(raw)
        for value in (payload["message"], payload["correlation_id"], payload["extra_field"]):
            assert "\x1b" not in value
            assert "\x9b" not in value
            assert "\u202e" not in value
            assert "\x00" not in value
            assert "\x07" not in value
            assert "\r" not in value
        assert "evil.example" not in payload["correlation_id"]


def test_gitignore_ignores_runtime_state_file() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    if not (repo_root / ".git").exists():
        pytest.skip("requires a .git checkout")
    for sample in ("env.yaml.keeper-manifest-state", "manifests/prod.yaml.keeper-manifest-state"):
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "check-ignore", "-v", sample],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{sample} should be ignored by .gitignore: {proc.stderr}"
        assert "*.keeper-manifest-state" in proc.stdout
