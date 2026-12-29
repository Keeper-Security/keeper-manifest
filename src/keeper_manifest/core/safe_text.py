"""Shared text sanitization for untrusted data rendered to terminals, logs, Markdown, and MCP.

Neutralizes ANSI/C1 terminal escape sequences (CSI, OSC, DCS, SOS, PM, APC),
Unicode bidirectional overrides/isolates, invisible spoofing/format characters,
and C0/C1 control characters. In ``markdown`` mode it also escapes Markdown and
HTML breakout characters so untrusted manifest or tenant text cannot spoof
tables, code spans, links, or ``<details>`` blocks in PR comments or Slack.

Zero I/O. Pure stdlib. Safe to import from core, CLI, drift-watch, and MCP.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Mapping, Sequence
from typing import Any, Literal

SafeTextMode = Literal["plain", "terminal", "markdown", "log"]
ShellHintSurface = Literal["plain", "terminal", "markdown"]
ShellHintDialect = Literal["posix", "windows"]

_VALID_MODES: frozenset[str] = frozenset({"plain", "terminal", "markdown", "log"})

# 7-bit and 8-bit OSC (e.g., OSC-8 hyperlinks) — allows non-ST ESC inside
# payload and strips unterminated trailing OSC.
_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|\Z)")
# DCS / SOS / PM / APC string sequences (7-bit and 8-bit C1).
_STRING_SEQ_RE = re.compile(r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x07|\x9c|\Z)")
# CSI sequences (7-bit ESC [ and 8-bit C1 0x9b).
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
# 3-byte ISO-2022 / charset designation ESC sequences (e.g., ESC ( B, ESC # 8).
_ESC_3BYTE_RE = re.compile(r"\x1b[()*+\-./#%][ -~]")
# Remaining 2-byte ESC sequences (Fe, Fp, Fs final bytes: ESC c, ESC 7, etc.).
_ESC_2BYTE_RE = re.compile(r"\x1b[@-Z\\-_0-9<=>a-z]")

# Unicode bidi overrides/isolates/marks, tag chars, and invisible spoofing/format characters.
_BIDI_AND_INVISIBLE_RE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
    "\u3164\ufeff\ufe0f\U000e0000-\U000e007f]"
)
# Lone UTF-16 surrogates (never valid Unicode scalar values in UTF-8 output).
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
# Unicode line/paragraph separators (neutralized in single-line modes).
_UNICODE_LINE_BREAK_RE = re.compile(r"[\u2028\u2029]")

# Line-break / tab normalization.
_CRLF_RE = re.compile(r"\r\n")
_SINGLE_LINE_WS_CTRL_RE = re.compile(r"[\r\n\t]")
# C0/DEL/C1 control characters excluding \n (0x0a) and \t (0x09).
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_RICH_ESCAPE_RE = re.compile(r"(\\*)(\[)")
_WIN_CMD_UNSAFE_RE = re.compile(r'[%!&|<>^";\r\n]')
_BACKTICK_RUN_RE = re.compile(r"`+")


def _strip_escape_sequences(text: str) -> str:
    """Strip terminal escape sequences in a small bounded loop to catch nested/split payloads."""
    for _ in range(4):
        updated = _OSC_RE.sub("", text)
        updated = _STRING_SEQ_RE.sub("", updated)
        updated = _CSI_RE.sub("", updated)
        updated = _ESC_3BYTE_RE.sub("", updated)
        updated = _ESC_2BYTE_RE.sub("", updated)
        if updated == text:
            break
        text = updated
    return "".join(text.split("\x1b"))


def safe_text(
    value: Any,
    *,
    mode: SafeTextMode = "plain",
    allow_newlines: bool = False,
) -> str:
    """Return *value* sanitized for the requested display surface.

    Parameters
    ----------
    value:
        Any value to display; converted with ``str(value)`` if not already ``str``.
    mode:
        One of ``"plain"``, ``"terminal"``, ``"markdown"``, or ``"log"``.
        ``"markdown"`` forces single-line output and escapes ``\\``, ``<``, ``>``,
        ``|``, `` ` ``, ``[``, and ``]``.
        ``"log"`` keeps ``allow_newlines`` opt-in (default ``False``) to block
        CRLF log forging in line-oriented logs while still allowing JSON loggers
        to opt in to ``allow_newlines=True`` for escaped tracebacks/messages.
    allow_newlines:
        Preserve ``\\n`` and ``\\t`` when ``True`` (note ``\\r\\n`` is normalized
        to ``\\n`` and lone ``\\r`` becomes a space). Ignored in ``"markdown"``
        mode, which is always single-line.
    """
    if mode not in _VALID_MODES:
        raise ValueError(f"Unsupported safe_text mode: {mode!r}")

    text = value if isinstance(value, str) else str(value)

    # 1. Strip terminal escape sequences before generic C0/C1 stripping so
    #    sequence payloads (e.g., OSC-8 URLs) are removed along with ESC/BEL.
    text = _strip_escape_sequences(text)

    # 2. Strip lone surrogates, Unicode bidi overrides/isolates, tags, and invisibles.
    text = _SURROGATE_RE.sub("", text)
    text = _BIDI_AND_INVISIBLE_RE.sub("", text)

    # 3. Normalize whitespace controls and strip remaining C0/DEL/C1 controls.
    keep_newlines = allow_newlines and mode != "markdown"
    if keep_newlines:
        text = _CRLF_RE.sub("\n", text)
        text = text.replace("\r", " ")
        text = _CONTROL_RE.sub("", text)
    else:
        text = _CRLF_RE.sub(" ", text)
        text = _SINGLE_LINE_WS_CTRL_RE.sub(" ", text)
        text = _UNICODE_LINE_BREAK_RE.sub(" ", text)
        text = _CONTROL_RE.sub("", text)

    # 4. Escape Markdown / HTML breakout characters for PR comments, tables, Slack.
    #    Escape backslash first so user-supplied backslashes cannot unescape later tokens.
    if mode == "markdown":
        text = (
            text.replace("\\", "\\\\")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("|", "\\|")
            .replace("`", "&#96;")
            .replace("[", "\\[")
            .replace("]", "\\]")
        )

    return text


def _to_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, os.PathLike):
        return os.fsdecode(value)
    return str(value)


def _has_unrepresentable_chars(text: str) -> bool:
    """Return True if *text* contains controls/escapes/bidi/surrogates altered by safe_text."""
    return safe_text(text, mode="plain", allow_newlines=False) != text


def safe_shell_arg(
    value: Any,
    *,
    is_path: bool = False,
    shell: ShellHintDialect | None = None,
) -> str | None:
    """Quote *value* as a single shell argument for copyable hints, or return ``None``.

    Returns ``None`` when *value* is empty, contains control characters, newlines,
    terminal escape sequences, Unicode bidi/invisible characters, or lone
    surrogates that cannot be represented faithfully on a single line, or (for
    ``shell="windows"``) contains ``cmd.exe`` metacharacters that cannot be
    safely neutralized with CRT double-quoting.

    When *is_path* is true and a relative path starts with ``-``, ``./`` is
    prepended so CLI option parsers treat it as a path rather than a flag.
    """
    raw = _to_text(value)
    if not raw or _has_unrepresentable_chars(raw):
        return None
    if is_path and raw.startswith("-"):
        raw = f"./{raw}"
    target_shell = shell if shell is not None else ("windows" if os.name == "nt" else "posix")
    if target_shell == "posix":
        return shlex.quote(raw)
    if target_shell == "windows":
        if _WIN_CMD_UNSAFE_RE.search(raw):
            return None
        return subprocess.list2cmdline([raw])
    raise ValueError(f"Unsupported shell hint dialect: {target_shell!r}")


def safe_shell_command_hint(
    argv: Sequence[Any],
    *,
    surface: ShellHintSurface = "plain",
    path_indices: frozenset[int] = frozenset(),
    shell: ShellHintDialect | None = None,
) -> str | None:
    """Render *argv* as a single-line copyable shell command hint, or return ``None``.

    Each element is shell-quoted first; then the assembled command is escaped
    for *surface*:
    - ``"plain"``: raw shell command (use dynamic fences if placed in Markdown).
    - ``"terminal"``: Rich-markup escaped (safe for ``rich.console.Console.print``).
    - ``"markdown"``: inline Markdown/HTML escaped (do not wrap inside a code fence).
    """
    if surface not in {"plain", "terminal", "markdown"}:
        raise ValueError(f"Unsupported shell hint surface: {surface!r}")
    parts: list[str] = []
    for idx, arg in enumerate(argv):
        quoted = safe_shell_arg(  # nosec B604 -- quoting dialect only, not subprocess shell
            arg, is_path=idx in path_indices, shell=shell
        )
        if quoted is None:
            return None
        parts.append(quoted)
    command = " ".join(parts)
    if surface == "terminal":
        return safe_rich_text(command)
    if surface == "markdown":
        return safe_text(command, mode="markdown", allow_newlines=False)
    return command


def markdown_code_fence(command: str, *, lang: str = "bash") -> str:
    """Wrap *command* in a CommonMark backtick fence guaranteed not to collide with backticks."""
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(command)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{command}\n{fence}"


def safe_rich_text(value: Any, *, allow_newlines: bool = False) -> str:
    """Sanitize untrusted text and escape Rich markup tags (``[...]``)."""
    cleaned = safe_text(value, mode="terminal", allow_newlines=allow_newlines)
    try:
        from rich.markup import escape as _rich_escape
    except ImportError:  # pragma: no cover - fallback when Rich is unavailable
        return _RICH_ESCAPE_RE.sub(lambda m: f"{m.group(1)}{m.group(1)}\\[", cleaned)
    return _rich_escape(cleaned)


def _safe_key(key: Any, *, mode: SafeTextMode) -> Any:
    if isinstance(key, str):
        return safe_text(key, mode=mode, allow_newlines=False)
    if isinstance(key, tuple):
        return tuple(_safe_key(item, mode=mode) for item in key)
    if key is None or isinstance(key, (int, float, bool)):
        return key
    return safe_text(key, mode=mode, allow_newlines=False)


_CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")


def safe_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection and control chars for CSV cells.

    Numeric, boolean, and ``None`` values are returned unchanged so typed columns
    stay numeric without leading apostrophes.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    cleaned = safe_text(value, mode="plain", allow_newlines=False)
    if cleaned.startswith(_CSV_FORMULA_PREFIXES) or cleaned.lstrip().startswith(
        _CSV_FORMULA_PREFIXES
    ):
        return "'" + cleaned
    return cleaned


def safe_value(
    value: Any,
    *,
    mode: SafeTextMode = "plain",
    allow_newlines: bool = False,
) -> Any:
    """Recursively sanitize string leaves (and mapping keys) in nested data."""
    if isinstance(value, str):
        return safe_text(value, mode=mode, allow_newlines=allow_newlines)
    if isinstance(value, Mapping):
        return {
            _safe_key(k, mode=mode): safe_value(v, mode=mode, allow_newlines=allow_newlines)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [safe_value(item, mode=mode, allow_newlines=allow_newlines) for item in value]
    if isinstance(value, tuple):
        return tuple(safe_value(item, mode=mode, allow_newlines=allow_newlines) for item in value)
    if isinstance(value, set):
        return {safe_value(item, mode=mode, allow_newlines=allow_newlines) for item in value}
    if isinstance(value, frozenset):
        return frozenset(
            safe_value(item, mode=mode, allow_newlines=allow_newlines) for item in value
        )
    return value


__all__ = [
    "SafeTextMode",
    "ShellHintDialect",
    "ShellHintSurface",
    "markdown_code_fence",
    "safe_csv_cell",
    "safe_rich_text",
    "safe_shell_arg",
    "safe_shell_command_hint",
    "safe_text",
    "safe_value",
]
