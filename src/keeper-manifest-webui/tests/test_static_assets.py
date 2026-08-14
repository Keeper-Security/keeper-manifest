"""Static UI contract checks for the bundled browser assets."""

from __future__ import annotations

import importlib.util
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "keeper_manifest_webui" / "static"


class InteractiveNameParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._stack: list[dict[str, object]] = []
        self.controls: list[dict[str, object]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"a", "button"}:
            self._stack.append({"tag": tag, "attrs": dict(attrs), "text": []})

    def handle_data(self, data: str) -> None:
        for control in self._stack:
            text = control["text"]
            assert isinstance(text, list)
            text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._stack and self._stack[-1]["tag"] == tag:
            self.controls.append(self._stack.pop())


def read_asset(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_css_keeper_theme_contract() -> None:
    css = read_asset("styles.css")

    assert "brand-blue" not in css
    assert "brand-navy" not in css
    assert "0, 153, 255" not in css
    assert "--focus-ring: 0 0 0 3px rgba(255, 199, 0" in css
    assert ".btn--primary {\n  background: var(--brand-gold); color: var(--brand-ink);" in css
    assert "font-weight: 600" in css
    assert ".btn--danger" in css
    assert (
        ".btn--ghost { background: transparent; border-color: transparent; color: var(--text);"
        in css
    )


def test_html_keeper_brand_and_accessibility_contract() -> None:
    html = read_asset("index.html")

    assert "<title>Keeper Manifest - Web UI</title>" in html
    assert (
        'content="Keeper Manifest is a local-first web UI for declarative manifest management'
        in html
    )
    assert 'aria-label="Keeper Manifest home"' in html
    assert '<div class="sidebar__brand-name">Keeper Manifest</div>' in html
    assert '<div class="sidebar__brand-sub">Declarative IaC</div>' in html
    assert "KEEPER_MANIFEST_WEBUI_TOKEN" in html
    assert "dsk doctor" not in html
    assert "dsk plan" not in html
    assert 'id="reportsResult"' in html
    assert '<a class="skip-link" href="#main">Skip to content</a>' in html
    parser = InteractiveNameParser()
    parser.feed(html)
    unnamed = []
    for control in parser.controls:
        attrs = control["attrs"]
        text = control["text"]
        assert isinstance(attrs, dict)
        assert isinstance(text, list)
        if not attrs.get("aria-label") and not "".join(text).strip():
            unnamed.append(attrs.get("id") or attrs.get("href") or control["tag"])
    assert unnamed == []
    assert 'id="manifestRoot"' in html and '<span class="field__label">Subtree</span>' in html
    assert 'id="manifestFilter"' in html and '<span class="field__label">Filter</span>' in html


def test_js_loading_empty_and_error_states_contract() -> None:
    js = read_asset("app.js")

    assert "renderFetchError(" in js
    assert "formatErrorMessage(" in js
    assert ".slice(0, 240)" in js
    assert "status status--err" in js
    assert 'setBusy($("#btnListManifests"), true' in js
    assert 'setBusy($("#btnRefreshHealth"), true' in js
    assert "keeper-manifest command" in js
    assert "dsk command" not in js
    for result_id in (
        "doctorBody",
        "healthBody",
        "validateResult",
        "planResult",
        "diffResult",
        "applyResult",
        "manifestsList",
        "reportsResult",
    ):
        assert result_id in js


def test_package_module_entrypoint_exists() -> None:
    assert importlib.util.find_spec("keeper_manifest_webui.__main__") is not None


def test_js_intercepts_internal_hash_anchor_clicks() -> None:
    """Regression guard for the RBI new-tab bug.

    In Keeper Remote Browser Isolation, native anchor clicks on `<a href="#...">`
    are forked into new isolated tabs even for same-document hash changes.
    The SPA must intercept those clicks and update the hash programmatically
    so RBI never sees a navigation event."""
    js = read_asset("app.js")
    assert 'a[href^="#"]' in js, "click handler for internal hash anchors is missing"
    assert "preventDefault()" in js
    assert "skip-link" in js, "skip-link must be excluded from the click hijack for accessibility"
    assert "metaKey" in js and "ctrlKey" in js, (
        "modifier-key combinations must still allow opening a new tab on purpose"
    )
