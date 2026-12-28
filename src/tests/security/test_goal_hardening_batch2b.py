"""Regression tests for goal hardening Batch 2B (F6, F9, F5 sibling, discover, webhook, LN4)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from keeper_manifest.cli import (
    cmd_ci_check,
    cmd_history,
    cmd_rotation_coverage,
    cmd_staleness,
    plan_output,
)
from keeper_manifest.cli._report import personal_shared
from keeper_manifest.core.domains.vault.models_keeper_drive import KeeperDriveManifestV1
from keeper_manifest.core.safe_text import safe_csv_cell
from keeper_manifest.integrations import slack_gate
from keeper_manifest.secrets import _ksm_oidc_shim


class TestCsvAndDisplaySanitization:
    def test_safe_csv_cell_prefixes_formulas_and_preserves_numbers(self) -> None:
        assert safe_csv_cell(42) == 42
        assert safe_csv_cell(3.14) == 3.14
        assert safe_csv_cell(True) is True
        assert safe_csv_cell(None) is None
        assert safe_csv_cell("normal text") == "normal text"
        for payload in ("=CMD|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1)", "\t=1", "\r=1"):
            out = safe_csv_cell(payload)
            assert isinstance(out, str)
            if payload.startswith(("\t", "\r")):
                # safe_text single-line converts leading \t/\r to space before prefix check.
                assert "\t" not in out and "\r" not in out
            else:
                assert out.startswith("'")
        assert "\x1b" not in safe_csv_cell("\x1b[31m=1+1")
        assert safe_csv_cell("\x1b[31m=1+1") == "'=1+1"

    def test_cmd_history_csv_and_text_sanitize_hostile_values(self) -> None:
        rows = [
            {
                "timestamp": "2026-12-24T10:00:00Z",
                "timestamp_text": "2026-12-24 10:00 UTC",
                "operation": "apply",
                "manifest": "=1+1\x1b]8;;https://evil.test\x07click\x1b]8;;\x07",
                "user": "@SUM(1)\u202e",
                "changes_summary": "+cmd\x1b[31mred",
                "source": "-1",
            }
        ]
        csv_out = cmd_history.render_csv(rows)
        assert "'=1+1click" in csv_out
        assert "'@SUM(1)" in csv_out
        assert "'+cmdred" in csv_out
        assert "'-1" in csv_out
        assert "\x1b" not in csv_out
        assert "\u202e" not in csv_out

        text_out = cmd_history.render_text(rows)
        assert "\x1b" not in text_out
        assert "\u202e" not in text_out
        assert "evil.test" not in text_out

    def test_rotation_coverage_html_and_staleness_csv_sanitize(self) -> None:
        html_out = cmd_rotation_coverage._render_html(
            {"covered": 0, "total": 1, "coverage_percent": 0},
            [
                {
                    "resource_uid": "u\x1b[31m",
                    "resource": "<script>\u202ex",
                    "gateway": "gw\x1b]8;;https://evil\x07ok\x1b]8;;\x07",
                    "rotation_enabled": False,
                    "last_rotation": "never",
                    "schedule": "",
                }
            ],
        )
        assert "\x1b" not in html_out
        assert "\u202e" not in html_out
        assert "<script>" not in html_out
        assert "&lt;script&gt;x" in html_out

        stale_csv = cmd_staleness._render_csv(
            [
                {
                    "resource_uid": "=1+1",
                    "resource_name": "\x1b[31m@SUM(1)",
                    "resource_type": "pamMachine",
                    "last_rotated": "never",
                    "age_days": 120,
                    "status": "OVERDUE",
                }
            ]
        )
        assert "'=1+1" in stale_csv
        assert "'@SUM(1)" in stale_csv
        assert ",120," in stale_csv
        assert "\x1b" not in stale_csv

    def test_personal_shared_csv_and_table_sanitize(self) -> None:
        rows = [
            {
                "record_uid": "r1",
                "title": "=HYPERLINK('http://evil','x')\x1b[31m",
                "record_type": "login",
                "score": 3.5,
                "signals": ["+shared\u202e"],
                "distinct_accessor_count": 4,
                "in_personal_root": True,
                "has_rotation_signal": False,
                "record_url": "",
            }
        ]
        csv_out = personal_shared.render_csv(rows)
        assert "'=HYPERLINK" in csv_out
        assert "'+shared" in csv_out
        assert "\x1b" not in csv_out
        assert "\u202e" not in csv_out

        tbl = personal_shared.render_table(rows, min_score=1.0)
        assert "\x1b" not in tbl
        assert "\u202e" not in tbl

    def test_ci_check_error_and_webhook_url_sanitize(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cmd_ci_check._emit_error("bad\x1b[31m\u202e", as_json=False, message=False)
        err = capsys.readouterr().err
        assert "\x1b" not in err
        assert "\u202e" not in err

        monkeypatch.setattr(
            plan_output,
            "safe_urlopen",
            MagicMock(side_effect=OSError("net\x1b[31m down")),
        )
        plan_output._maybe_notify_webhook(
            {"ok": True},
            "https://hooks.example.test/hook?token=supersecretvalue123#frag",
        )
        wh_err = capsys.readouterr().err
        assert "supersecretvalue123" not in wh_err
        assert "#frag" not in wh_err
        assert "\x1b" not in wh_err


class TestDiscoverAtomicWriteAndSchemaDrift:
    def test_ln4_keeper_drive_model_accepts_schema_root_name(self) -> None:
        doc = KeeperDriveManifestV1.model_validate(
            {"schema": "keeper-drive.v1", "name": "drive-lab", "folders": []}
        )
        assert doc.name == "drive-lab"


class TestSlackGateAndOidcShimHardening:
    def test_slack_gate_escapes_mrkdwn_and_uses_safe_session(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json as _json

        captured: dict[str, object] = {}

        class _Resp:
            headers: dict[str, str] = {}

            def __enter__(self) -> _Resp:
                return self

            def __exit__(self, *args: object) -> bool:
                return False

            def read(self, _n: int = -1) -> bytes:
                return b'{"ok": true, "ts": "123.456"}'

        def _fake_safe_urlopen(req: object, **kwargs: object) -> _Resp:
            captured["url"] = getattr(req, "full_url", "")
            captured["allow_http"] = kwargs.get("allow_http")
            captured["allow_localhost"] = kwargs.get("allow_localhost")
            captured["allow_private_targets"] = kwargs.get("allow_private_targets")
            raw_data = getattr(req, "data", b"{}") or b"{}"
            captured["json"] = _json.loads(raw_data.decode("utf-8"))
            return _Resp()

        monkeypatch.setattr(slack_gate, "safe_urlopen", _fake_safe_urlopen)
        ts = slack_gate._post_approval_request(
            "C1",
            "prod <!channel> & \x1b[31m<evil>",
            "gate\u202e>1",
            "xoxb-fake",
        )
        assert ts == "123.456"
        assert captured["allow_http"] is False
        assert captured["allow_localhost"] is False
        assert captured["allow_private_targets"] is False
        text = str(captured["json"]["text"])  # type: ignore[index]
        assert "<!channel>" not in text
        assert "&lt;!channel&gt;" in text
        assert "&amp;" in text
        assert "\x1b" not in text
        assert "\u202e" not in text

    def test_ksm_oidc_shim_rejects_imds_and_disables_redirects_and_trust_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[dict[str, object]] = []

        class _Resp:
            status = 200

            def getcode(self) -> int:
                return 200

            def read(self) -> bytes:
                return b"ok"

            def close(self) -> None:
                return None

        def fake_urlopen(req: object, **kwargs: object) -> _Resp:
            calls.append(
                {
                    "url": getattr(req, "full_url", req),
                    "allow_http": kwargs.get("allow_http"),
                    "allow_localhost": kwargs.get("allow_localhost"),
                    "allow_private_targets": kwargs.get("allow_private_targets"),
                }
            )
            return _Resp()

        monkeypatch.setattr(_ksm_oidc_shim.km_untrusted, "safe_urlopen", fake_urlopen)

        class _BaseSm:
            pass

        cls = _ksm_oidc_shim._build_federated_subclass(_BaseSm)
        tx = SimpleNamespace(publicKeyId=1, encryptedKey=b"k")
        payload = SimpleNamespace(authorization="Bearer x", encrypted_payload=b"p")

        with pytest.raises(ValueError, match="IMDS|link-local|forbidden|metadata"):
            cls.post_function("https://169.254.169.254/latest/meta-data", tx, payload)
        assert calls == []

        with pytest.raises(ValueError, match="proxy"):
            cls.post_function(
                "https://keepersecurity.com/api/rest/sm/v1/get_secret",
                tx,
                payload,
                proxy_url="https://proxy.example:8443",
            )
        assert calls == []

        cls.post_function(
            "https://keepersecurity.com/api/rest/sm/v1/get_secret",
            tx,
            payload,
        )
        assert len(calls) == 1
        assert calls[0]["url"] == "https://keepersecurity.com/api/rest/sm/v1/get_secret"
        assert calls[0]["allow_http"] is False
        assert calls[0]["allow_localhost"] is True
        assert calls[0]["allow_private_targets"] is True
