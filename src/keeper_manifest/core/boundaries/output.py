"""Single-owner output encoding boundary for terminal, Rich, Markdown, Slack, CSV, and shell hints."""

from __future__ import annotations

import csv
import io
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import click
from rich.console import Console
from rich.table import Table
from rich.text import Text

from keeper_manifest.core.redact import redact, redact_command_output
from keeper_manifest.core.safe_text import (
    ShellHintDialect,
    markdown_code_fence,
    safe_csv_cell,
    safe_rich_text,
    safe_shell_arg,
    safe_shell_command_hint,
    safe_text,
    safe_value,
)


def _scrub_for_render(
    value: Any,
    *,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> Any:
    if not redact_secrets:
        return value
    scrub_input = value
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            scrub_input = json.loads(value)
        except (ValueError, TypeError):
            scrub_input = value
    scrubbed = redact(scrub_input)
    if isinstance(scrubbed, (Mapping, list, tuple)):
        rendered: Any = json.dumps(scrubbed, ensure_ascii=False, default=str)
    else:
        rendered = str(scrubbed)
    extras = tuple(s for s in extra_secrets if isinstance(s, str) and s)
    if extras:
        rendered = redact_command_output(None, rendered, extra_secrets=extras)
    return rendered


@dataclass(frozen=True)
class UntrustedText:
    """Typed wrapper around untrusted text forcing surface-specific escaping."""

    raw: Any

    def to_terminal_line(
        self, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
    ) -> str:
        val = _scrub_for_render(
            self.raw, redact_secrets=redact_secrets, extra_secrets=extra_secrets
        )
        return safe_text(val, mode="terminal", allow_newlines=False)

    def to_rich_cell(
        self, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
    ) -> str:
        val = _scrub_for_render(
            self.raw, redact_secrets=redact_secrets, extra_secrets=extra_secrets
        )
        return safe_rich_text(val, allow_newlines=False)

    def to_markdown_span(
        self, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
    ) -> str:
        val = _scrub_for_render(
            self.raw, redact_secrets=redact_secrets, extra_secrets=extra_secrets
        )
        return safe_text(val, mode="markdown", allow_newlines=False)

    def to_markdown_fence(
        self,
        *,
        lang: str = "text",
        redact_secrets: bool = True,
        extra_secrets: Iterable[str | None] = (),
    ) -> str:
        val = (
            _scrub_for_render(self.raw, redact_secrets=True, extra_secrets=extra_secrets)
            if redact_secrets
            else str(self.raw)
        )
        cleaned = safe_text(val, mode="plain", allow_newlines=True)
        return markdown_code_fence(cleaned, lang=lang)

    def to_slack_mrkdwn(
        self, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
    ) -> str:
        val = (
            _scrub_for_render(self.raw, redact_secrets=True, extra_secrets=extra_secrets)
            if redact_secrets
            else str(self.raw)
        )
        cleaned = safe_text(val, mode="plain", allow_newlines=False)
        return (
            cleaned.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("`", "'")
            .replace("|", "\\|")
            .replace("*", "\\*")
            .replace("_", "\\_")
            .replace("~", "\\~")
            .replace("·", ".")
        )

    def to_csv_cell(
        self, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
    ) -> Any:
        if self.raw is None or isinstance(self.raw, (bool, int, float)):
            if redact_secrets and self.raw is not None:
                extras = tuple(s for s in extra_secrets if isinstance(s, str) and s)
                if extras:
                    as_text = str(self.raw)
                    scrubbed_num = redact_command_output(None, as_text, extra_secrets=extras)
                    if scrubbed_num != as_text:
                        return safe_csv_cell(scrubbed_num)
            return self.raw
        val = _scrub_for_render(
            self.raw, redact_secrets=redact_secrets, extra_secrets=extra_secrets
        )
        return safe_csv_cell(val)

    def to_shell_arg_hint(
        self,
        *,
        is_path: bool = False,
        shell: ShellHintDialect | None = None,
    ) -> str | None:
        return safe_shell_arg(  # nosec B604 -- quoting dialect only, not subprocess shell
            self.raw, is_path=is_path, shell=shell
        )


def terminal_line(
    value: Any, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
) -> str:
    return UntrustedText(value).to_terminal_line(
        redact_secrets=redact_secrets, extra_secrets=extra_secrets
    )


def rich_cell(
    value: Any, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
) -> str:
    return UntrustedText(value).to_rich_cell(
        redact_secrets=redact_secrets, extra_secrets=extra_secrets
    )


def markdown_span(
    value: Any, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
) -> str:
    return UntrustedText(value).to_markdown_span(
        redact_secrets=redact_secrets, extra_secrets=extra_secrets
    )


def markdown_fence(
    value: Any,
    *,
    lang: str = "text",
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> str:
    return UntrustedText(value).to_markdown_fence(
        lang=lang, redact_secrets=redact_secrets, extra_secrets=extra_secrets
    )


def slack_mrkdwn(
    value: Any, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
) -> str:
    return UntrustedText(value).to_slack_mrkdwn(
        redact_secrets=redact_secrets, extra_secrets=extra_secrets
    )


def csv_cell(
    value: Any, *, redact_secrets: bool = True, extra_secrets: Iterable[str | None] = ()
) -> Any:
    return UntrustedText(value).to_csv_cell(
        redact_secrets=redact_secrets, extra_secrets=extra_secrets
    )


def shell_arg_hint(
    value: Any,
    *,
    is_path: bool = False,
    shell: ShellHintDialect | None = None,
) -> str | None:
    return UntrustedText(value).to_shell_arg_hint(  # nosec B604 -- quoting dialect only, not subprocess shell
        is_path=is_path, shell=shell
    )


def emit_terminal(
    value: Any,
    *,
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    click.echo(
        terminal_line(value, redact_secrets=redact_secrets, extra_secrets=extra_secrets),
        nl=nl,
        err=False,
    )


def emit_terminal_fields(
    fields: Sequence[Any],
    *,
    sep: str = "\t",
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Emit individually sanitized fields joined by a literal delimiter (e.g. ``\\t``)."""
    extras = tuple(extra_secrets)
    click.echo(
        sep.join(
            terminal_line(field, redact_secrets=redact_secrets, extra_secrets=extras)
            for field in fields
        ),
        nl=nl,
        err=False,
    )


def _redact_json_value(
    value: Any,
    *,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> Any:
    if not redact_secrets:
        return value
    scrubbed = redact(value)
    extras = tuple(s for s in extra_secrets if isinstance(s, str) and s)
    if not extras:
        return scrubbed

    def _scrub_extras(node: Any) -> Any:
        if isinstance(node, Mapping):
            return {k: _scrub_extras(v) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [_scrub_extras(v) for v in node]
        if isinstance(node, str):
            return redact_command_output(None, node, extra_secrets=extras)
        return node

    return _scrub_extras(scrubbed)


def _dump_json_ascii(
    value: Any,
    *,
    indent: int | None = 2,
    sort_keys: bool = False,
    separators: tuple[str, str] | None = None,
    default: Any = None,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> str:
    prepared = _redact_json_value(value, redact_secrets=redact_secrets, extra_secrets=extra_secrets)
    kwargs: dict[str, Any] = {
        "ensure_ascii": True,
        "sort_keys": sort_keys,
    }
    if indent is not None:
        kwargs["indent"] = indent
    if separators is not None:
        kwargs["separators"] = separators
    if default is not None:
        kwargs["default"] = default
    return json.dumps(prepared, **kwargs)


def emit_json(
    value: Any,
    *,
    indent: int | None = 2,
    sort_keys: bool = False,
    separators: tuple[str, str] | None = None,
    default: Any = None,
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Emit structured JSON with secret redaction before serialization and ASCII-safe escaping.

    Uses ``ensure_ascii=True`` so ``json.loads()`` preserves non-secret control characters
    (bidi overrides, ANSI ESC, newlines, tabs) and Unicode losslessly while emitting zero
    raw ESC or bidi control bytes to the terminal.
    """
    encoded = _dump_json_ascii(
        value,
        indent=indent,
        sort_keys=sort_keys,
        separators=separators,
        default=default,
        redact_secrets=redact_secrets,
        extra_secrets=extra_secrets,
    )
    click.echo(encoded, nl=nl, err=False)


def emit_json_text(
    text: str,
    *,
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Emit pre-encoded JSON text losslessly with pre-serialization redaction and ASCII escaping."""
    parsed = json.loads(text)
    has_newlines = "\n" in text.rstrip("\n")
    emit_json(
        parsed,
        indent=2 if has_newlines else None,
        separators=None if has_newlines else (",", ":"),
        nl=nl,
        redact_secrets=redact_secrets,
        extra_secrets=extra_secrets,
    )


def emit_ndjson(
    records: Iterable[Any],
    *,
    sort_keys: bool = False,
    default: Any = None,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Emit newline-delimited JSON records with pre-serialization redaction and ASCII escaping."""
    extras = tuple(s for s in extra_secrets if isinstance(s, str) and s)
    for record in records:
        encoded = _dump_json_ascii(
            record,
            indent=None,
            sort_keys=sort_keys,
            separators=(",", ":"),
            default=default,
            redact_secrets=redact_secrets,
            extra_secrets=extras,
        )
        _echo_safe_encoding(encoded, nl=True, err=False)


def _echo_safe_encoding(text: str, *, nl: bool, err: bool) -> None:
    """Emit already-sanitized text without crashing on legacy encodings (e.g. Windows cp1252)."""
    try:
        click.echo(text, nl=nl, err=err)
    except UnicodeEncodeError:
        stream = sys.stderr if err else sys.stdout
        encoding = getattr(stream, "encoding", None) or "ascii"
        try:
            safe = text.encode(encoding, errors="replace").decode(encoding)
            click.echo(safe, nl=nl, err=err)
        except (UnicodeEncodeError, LookupError):
            click.echo(text.encode("ascii", errors="replace").decode("ascii"), nl=nl, err=err)


def emit_terminal_raw(
    text: str,
    *,
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Emit pre-encoded multi-line text (e.g. JSON or POSIX export block) without newline stripping."""
    val = (
        _scrub_for_render(text, redact_secrets=True, extra_secrets=extra_secrets)
        if redact_secrets
        else text
    )
    _echo_safe_encoding(safe_text(val, mode="terminal", allow_newlines=True), nl=nl, err=False)


def emit_err(
    value: Any,
    *,
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    _echo_safe_encoding(
        terminal_line(value, redact_secrets=redact_secrets, extra_secrets=extra_secrets),
        nl=nl,
        err=True,
    )


def emit_err_raw(
    text: str,
    *,
    nl: bool = True,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Emit pre-encoded multi-line text to stderr without newline stripping."""
    val = (
        _scrub_for_render(text, redact_secrets=True, extra_secrets=extra_secrets)
        if redact_secrets
        else text
    )
    click.echo(safe_text(val, mode="terminal", allow_newlines=True), nl=nl, err=True)


def render_csv_rows(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([csv_cell(h) for h in headers])
    for row in rows:
        writer.writerow([csv_cell(cell) for cell in row])
    return buf.getvalue()


def emit_rich_table(
    title: str | None,
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    console: Console | None = None,
    show_header: bool = True,
    header_style: str | None = None,
) -> None:
    target = console or Console(markup=False, highlight=False)

    def _cell(value: Any) -> Text:
        return Text(terminal_line(value))

    table = Table(
        title=_cell(title) if title is not None else None,
        show_header=show_header,
        header_style=header_style,
    )
    for col in columns:
        table.add_column(_cell(col))
    for row in rows:
        table.add_row(*[_cell(cell) for cell in row])
    target.print(table)


def emit_rich_line(
    value: Any,
    *,
    style: str | None = None,
    console: Console | None = None,
    soft_wrap: bool | None = None,
    redact_secrets: bool = True,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    target = console or Console(markup=False, highlight=False)
    val = (
        _scrub_for_render(value, redact_secrets=True, extra_secrets=extra_secrets)
        if redact_secrets
        else str(value)
    )
    rendered = Text(safe_text(val, mode="terminal", allow_newlines=False), style=style or "")
    target.print(rendered, soft_wrap=soft_wrap)


def emit_rich_segments(
    segments: Sequence[tuple[str, str | None]],
    *,
    console: Console | None = None,
    soft_wrap: bool | None = None,
    redact_secrets: bool = True,
    allow_newlines: bool = False,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Render styled Rich text segments where every segment is control-stripped (and redacted)."""
    target = console or Console(markup=False, highlight=False)
    extras = tuple(extra_secrets)
    rendered = Text()
    for chunk, style in segments:
        val = (
            _scrub_for_render(chunk, redact_secrets=True, extra_secrets=extras)
            if redact_secrets
            else str(chunk)
        )
        cleaned = safe_text(val, mode="terminal", allow_newlines=allow_newlines)
        rendered.append(cleaned, style=style or "")
    target.print(rendered, soft_wrap=soft_wrap)


__all__ = [
    "ShellHintDialect",
    "UntrustedText",
    "csv_cell",
    "emit_err",
    "emit_err_raw",
    "emit_json",
    "emit_json_text",
    "emit_ndjson",
    "emit_rich_line",
    "emit_rich_segments",
    "emit_rich_table",
    "emit_terminal",
    "emit_terminal_fields",
    "emit_terminal_raw",
    "markdown_code_fence",
    "markdown_fence",
    "markdown_span",
    "redact",
    "render_csv_rows",
    "rich_cell",
    "safe_csv_cell",
    "safe_rich_text",
    "safe_shell_arg",
    "safe_shell_command_hint",
    "safe_text",
    "safe_value",
    "shell_arg_hint",
    "slack_mrkdwn",
    "terminal_line",
]
