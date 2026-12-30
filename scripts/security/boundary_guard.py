"""AST boundary guard with exact set-diff ratcheting against a reviewed baseline.

Pure standard library (zero third-party dependencies). Enforces nine trust-boundary
rules across the same ``SCAN_ROOTS`` as ``execution_surface.py`` so new bypasses
cannot land even when unrelated baselined sites are removed.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "scripts" / "security" / "boundary-baseline.json"
SCAN_ROOTS = (
    "src/keeper_manifest",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server",
    "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch",
    "integrations",
    "scripts",
)

RULE_REMEDIATION: dict[str, str] = {
    "raw-file-write": "Use atomic_write_text from keeper_manifest.core.path_guard.",
    "raw-yaml-load": "Use yaml_safe_load_unique from keeper_manifest.core.resource_limits.",
    "raw-outbound-http": "Use safe_urlopen / require_safe_url from keeper_manifest.core.boundaries.net.",
    "unscrubbed-subprocess": (
        "Use run_isolated / scrubbed_env from keeper_manifest.core.safe_subprocess."
    ),
    "broad-except-in-mutation": (
        "Handle a specific exception or log/propagate instead of swallowing."
    ),
    "raw-table-or-csv-sink": (
        "Import and use safe_text/safe_rich_text/safe_csv_cell/safe_value "
        "from keeper_manifest.core.safe_text."
    ),
    "executable-file-mode": (
        "Do not set executable permission bits (0o7xx) on generated or untrusted "
        "files; use mode=0o600."
    ),
    "unbounded-file-read": (
        "Use read_text_limited / read_bytes_limited from keeper_manifest.core.resource_limits."
    ),
    "env-export-boundary": (
        "Import and call validate_export_var_name from keeper_manifest.core.env_export "
        "before emitting shell export statements or eval command substitutions."
    ),
    "fail-open-priv-bool-default": (
        "Do not default privilege, cascade, or ACL booleans to True (`or True` / `.get(..., True)`); "
        "fail closed to False or require explicit policy."
    ),
    "lossy-priv-flag-collapse": (
        "Do not collapse per-scope/per-target privilege or cascade flags via any()/all(); "
        "preserve (subject, scope, flag) tuples explicitly."
    ),
}

_PATH_GUARD_FILE = "src/keeper_manifest/core/path_guard.py"
_BOUNDARY_FS_FILE = "src/keeper_manifest/core/boundaries/fs.py"
_BOUNDARY_EXEC_FILE = "src/keeper_manifest/core/boundaries/exec.py"
_BOUNDARY_ENV_EXPORT_FILE = "src/keeper_manifest/core/boundaries/env_export.py"
_PRECOMMIT_HOOK_INSTALL_FILE = "src/keeper_manifest/cli/_precommit/install.py"
_RESOURCE_LIMITS_FILE = "src/keeper_manifest/core/resource_limits.py"
_OUTBOUND_HTTP_EXEMPT_FILES = frozenset(
    {
        "src/keeper_manifest/core/boundaries/net.py",
    }
)
_ENV_EXPORT_FILE = "src/keeper_manifest/core/env_export.py"
_ENV_EXPORT_VALIDATOR = "validate_export_var_name"
_ENV_EXPORT_MODULE = "keeper_manifest.core.env_export"
_ENV_EXPORT_VALIDATOR_QNAME = f"{_ENV_EXPORT_MODULE}.{_ENV_EXPORT_VALIDATOR}"
_SAFE_TEXT_MODULE = "keeper_manifest.core.safe_text"
_SAFE_CSV_QNAME = f"{_SAFE_TEXT_MODULE}.safe_csv_cell"
_SANITIZER_QNAMES = frozenset(
    {
        f"{_SAFE_TEXT_MODULE}.safe_text",
        f"{_SAFE_TEXT_MODULE}.safe_rich_text",
        f"{_SAFE_TEXT_MODULE}.safe_csv_cell",
        f"{_SAFE_TEXT_MODULE}.safe_value",
    }
)
_EXPORT_ASSIGN_RE = re.compile(
    r"(?m)(?:^|[;\n]|&&|\|\|)\s*(?:#[^\n]*)?\bexport\s+(?:[A-Za-z_][A-Za-z0-9_]*|\{[^{}]*\})\s*="
)
_EXPORT_CONCAT_RE = re.compile(r"\bexport\s+\"")
_EVAL_CMD_SUBST_RE = re.compile(r"\beval\s+\"?\$\(")
_SUBPROCESS_EXEMPT_FILES = frozenset(
    {
        "src/keeper_manifest/core/safe_subprocess.py",
        "scripts/security/execution_surface.py",
    }
)
# Closed allowlist of single-owner boundary implementation files (no callers).
BOUNDARY_OWNER_FILES: dict[str, frozenset[str]] = {
    "env-export-boundary": frozenset({_ENV_EXPORT_FILE, _BOUNDARY_ENV_EXPORT_FILE}),
    "unscrubbed-subprocess": _SUBPROCESS_EXEMPT_FILES | frozenset({_BOUNDARY_EXEC_FILE}),
    "raw-file-write": frozenset({_PATH_GUARD_FILE, _BOUNDARY_FS_FILE, _RESOURCE_LIMITS_FILE}),
    "executable-file-mode": frozenset({_PATH_GUARD_FILE, _BOUNDARY_FS_FILE}),
    "raw-yaml-load": frozenset({_RESOURCE_LIMITS_FILE}),
    "raw-outbound-http": _OUTBOUND_HTTP_EXEMPT_FILES,
}
_BOUNDARY_FS_DIRFD_HELPERS = frozenset(
    {"_open_or_mkdir_dirfd", "_open_sub_dirfd", "_walk_dirfd", "os.chmod", "os.fchmod"}
)

_OPEN_SINKS = frozenset({"open", "builtins.open", "io.open", "codecs.open", "pathlib.Path.open"})
_WRITE_MODE_CHARS = frozenset({"w", "a", "x", "+"})
_YAML_LOAD_SINKS = frozenset(
    {
        "yaml.safe_load",
        "yaml.safe_load_all",
        "yaml.load",
        "yaml.load_all",
        "yaml.full_load",
        "yaml.unsafe_load",
    }
)
_REQUESTS_HTTP_METHODS = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "request", "Session"}
)
_HTTP_EXACT_SINKS = frozenset(
    {
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "urllib.request.build_opener",
        "urllib.request.OpenerDirector",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
        "socket.create_connection",
        "socket.socket",
        "socket.create_server",
        *(f"requests.{method}" for method in _REQUESTS_HTTP_METHODS),
    }
)
_HTTP_PREFIX_SINKS: tuple[str, ...] = ("httpx.", "aiohttp.", "urllib3.")
_HTTP_OPENER_CONSTRUCTORS = frozenset(
    {
        "urllib.request.build_opener",
        "urllib.request.OpenerDirector",
        "aiohttp.ClientSession",
        "requests.Session",
        "httpx.Client",
        "httpx.AsyncClient",
        "urllib3.PoolManager",
        "urllib3.ProxyManager",
    }
)
_HTTP_OPENER_METHODS = frozenset(
    {
        "open",
        "urlopen",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "request",
        "ws_connect",
    }
)
_SHUTIL_COPY_SINKS = frozenset(
    {
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.copymode",
        "shutil.copystat",
        "shutil.copyfileobj",
    }
)
_UNBOUNDED_READ_PREFIXES = (
    "src/keeper_manifest/migrate/",
    "src/keeper_manifest/cli/",
    "src/keeper-manifest-mcp-server/",
    "src/keeper-manifest-drift-watch/",
)
_DIR_MODE_FUNCS = frozenset({"mkdir", "os.mkdir", "os.makedirs", "pathlib.Path.mkdir"})
_FILE_MODE_FUNCS = frozenset({"os.chmod", "os.fchmod", "os.lchmod", "os.open"})
_SUBPROCESS_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }
)
_MUTATION_NAME_PARTS = ("delete", "remove", "apply", "update", "share", "mutate")
_BOUNDED_FS_MODULE = "keeper_manifest.core.boundaries.fs"
_BOUNDED_READ_QNAMES = frozenset(
    {
        f"{_BOUNDED_FS_MODULE}.read_bytes",
        f"{_BOUNDED_FS_MODULE}.read_text",
        f"{_BOUNDED_FS_MODULE}.read_bytes_with_stat",
        f"{_BOUNDED_FS_MODULE}.read_text_with_root",
    }
)
_TRUSTED_ALIAS_QNAMES = _SANITIZER_QNAMES | frozenset(
    {_ENV_EXPORT_VALIDATOR_QNAME, _BOUNDED_FS_MODULE}
)
_OS_OPEN_READONLY_FLAGS = frozenset(
    {
        "O_RDONLY",
        "O_CLOEXEC",
        "O_NOFOLLOW",
        "O_NONBLOCK",
        "O_DIRECTORY",
        "O_BINARY",
        "O_LARGEFILE",
        "O_NOATIME",
        "O_ASYNC",
        "O_NDELAY",
        "O_SHLOCK",
        "O_EXLOCK",
        "O_PATH",
    }
)
_CSV_WRITER_SINKS = frozenset({"csv.writer", "csv.DictWriter"})
_CONSOLE_SINKS = frozenset({"Console", "rich.console.Console"})
_NON_PATH_OPEN_RECEIVERS = frozenset(
    {"os", "tarfile", "zipfile", "gzip", "bz2", "lzma", "shelf", "shelve", "urllib", "webbrowser"}
)

KeyTuple = tuple[str, str, str, str]  # (file, scope, rule, target)


def _call_site_digest(node: ast.AST | None) -> str:
    if node is None:
        return ""
    raw = ast.unparse(node).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    scope: str
    rule: str
    target: str
    site_digest: str = ""

    @property
    def key(self) -> KeyTuple:
        return (self.file, self.scope, self.rule, self.target)


class BaselineCounts(Counter[KeyTuple]):
    """Count map preserving per-key call-site AST digests for substitution detection (C431)."""

    def __init__(
        self,
        counts: dict[KeyTuple, int] | None = None,
        site_digests: dict[KeyTuple, Counter[str]] | None = None,
    ) -> None:
        super().__init__(counts or {})
        self.site_digests: dict[KeyTuple, Counter[str]] = {
            k: Counter(v) for k, v in (site_digests or {}).items()
        }


def _python_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for relative_root in SCAN_ROOTS:
        scan_dir = root / relative_root
        if scan_dir.exists():
            files.extend(path for path in scan_dir.rglob("*.py") if "__pycache__" not in path.parts)
    return sorted(set(files))


def _has_rich_table_import(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in {"rich.table", "rich"}:
            if any(item.name == "Table" for item in node.names):
                return True
        elif isinstance(node, ast.Import):
            if any(item.name == "rich.table" for item in node.names):
                return True
    return False


def _is_env_validator_call(node: ast.expr, aliases: dict[str, str]) -> bool:
    return (
        isinstance(node, ast.Call)
        and (_qualified_name(node.func, aliases) or "") == _ENV_EXPORT_VALIDATOR_QNAME
    )


def _export_template_parts(node: ast.expr) -> list[str | ast.expr] | None:
    """Flatten JoinedStr / BinOp(Add) into alternating literal text and expr parts."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        parts: list[str | ast.expr] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                parts.append(value.value)
            else:
                parts.append(value)
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _export_template_parts(node.left)
        right = _export_template_parts(node.right)
        if left is not None and right is not None:
            return left + right
        if left is not None:
            return left + [node.right]
        if right is not None:
            return [node.left] + right
        return [node.left, node.right]
    return None


def _export_name_exprs(parts: list[str | ast.expr]) -> tuple[list[ast.expr], bool]:
    """Return dynamic expressions occupying shell ``export <name>=`` slots.

    Returns ``(exprs, has_unvalidated_static_export)``.
    """
    exprs: list[ast.expr] = []
    has_static_export = False
    # Build combined text with sentinel tokens marking each dynamic expression span.
    chunks: list[str] = []
    spans: list[tuple[int, int, ast.expr]] = []
    pos = 0
    for idx, part in enumerate(parts):
        if isinstance(part, str):
            chunks.append(part)
            pos += len(part)
        else:
            token = f"__KM_EXPR_{idx}__"
            chunks.append(token)
            spans.append((pos, pos + len(token), part))
            pos += len(token)
    combined = "".join(chunks)
    for match in re.finditer(
        r"(?:^|[;\n]|&&|\|\|)\s*export\s+([^\s=;\n]+)\s*=",
        combined,
    ):
        line_start = combined.rfind("\n", 0, match.start()) + 1
        prefix = combined[line_start : match.start()].lstrip()
        if prefix.startswith("#"):
            continue
        name_start, name_end = match.span(1)
        slot_exprs = [expr for s, e, expr in spans if s < name_end and e > name_start]
        if slot_exprs:
            exprs.extend(slot_exprs)
        else:
            has_static_export = True
    return exprs, has_static_export


def _is_safe_display_expr(
    expr: ast.expr,
    aliases: dict[str, str],
    safe_locals: set[str],
    *,
    allowed_qnames: frozenset[str] = _SANITIZER_QNAMES,
    depth: int = 0,
) -> bool:
    if depth > 8:
        return False
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.Name):
        return expr.id in safe_locals
    if isinstance(expr, ast.IfExp):
        return _is_safe_display_expr(
            expr.body, aliases, safe_locals, allowed_qnames=allowed_qnames, depth=depth + 1
        ) and _is_safe_display_expr(
            expr.orelse, aliases, safe_locals, allowed_qnames=allowed_qnames, depth=depth + 1
        )
    if isinstance(expr, ast.JoinedStr):
        return all(
            isinstance(part, ast.Constant)
            or (
                isinstance(part, ast.FormattedValue)
                and _is_safe_display_expr(
                    part.value,
                    aliases,
                    safe_locals,
                    allowed_qnames=allowed_qnames,
                    depth=depth + 1,
                )
            )
            for part in expr.values
        )
    if isinstance(expr, ast.Call):
        qname = _qualified_name(expr.func, aliases) or ""
        if qname in allowed_qnames:
            return True
        if allowed_qnames is _SANITIZER_QNAMES:
            if qname in {"rich.text.Text", "Text"} and expr.args:
                return _is_safe_display_expr(
                    expr.args[0],
                    aliases,
                    safe_locals,
                    allowed_qnames=allowed_qnames,
                    depth=depth + 1,
                )
            if (
                isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "join"
                and isinstance(expr.func.value, ast.Constant)
                and isinstance(expr.func.value.value, str)
                and len(expr.args) == 1
                and isinstance(expr.args[0], (ast.GeneratorExp, ast.ListComp))
            ):
                return _is_safe_display_expr(
                    expr.args[0].elt,
                    aliases,
                    safe_locals,
                    allowed_qnames=allowed_qnames,
                    depth=depth + 1,
                )
        return False
    return False


def _is_safe_csv_row_expr(
    expr: ast.expr,
    aliases: dict[str, str],
    safe_csv_locals: set[str],
    depth: int = 0,
) -> bool:
    if depth > 6:
        return False
    allowed = frozenset({_SAFE_CSV_QNAME})
    if isinstance(expr, ast.Name):
        return expr.id in safe_csv_locals
    if isinstance(expr, ast.Dict):
        return all(
            val is not None
            and _is_safe_display_expr(
                val, aliases, safe_csv_locals, allowed_qnames=allowed, depth=depth + 1
            )
            for val in expr.values
        )
    if isinstance(expr, ast.DictComp):
        return _is_safe_display_expr(
            expr.value, aliases, safe_csv_locals, allowed_qnames=allowed, depth=depth + 1
        )
    if isinstance(expr, (ast.List, ast.Tuple)):
        return all(
            _is_safe_display_expr(
                elt, aliases, safe_csv_locals, allowed_qnames=allowed, depth=depth + 1
            )
            for elt in expr.elts
        )
    if isinstance(expr, (ast.ListComp, ast.GeneratorExp)):
        return _is_safe_csv_row_expr(expr.elt, aliases, safe_csv_locals, depth + 1) or (
            _is_safe_display_expr(
                expr.elt, aliases, safe_csv_locals, allowed_qnames=allowed, depth=depth + 1
            )
        )
    return False


def _docstring_node_ids(tree: ast.Module) -> set[int]:
    """Return AST node ids of module/class/function docstring Constant nodes."""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                ids.add(id(node.body[0].value))
    return ids


def _flatten_string_expr(node: ast.expr) -> str | None:
    """Flatten string constants, f-strings, and '+' chains into a template string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                parts.append("{expr}")
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _flatten_string_expr(node.left)
        right = _flatten_string_expr(node.right)
        if left is not None or right is not None:
            return f"{left if left is not None else '{expr}'}{right if right is not None else '{expr}'}"
    return None


def _env_export_pattern_target(text: str) -> str | None:
    """Classify shell export or eval command-substitution emission templates."""
    if _EVAL_CMD_SUBST_RE.search(text):
        return "eval-cmd-subst"
    for match in _EXPORT_ASSIGN_RE.finditer(text):
        # Ignore shell comment lines like "# export FOO=..."
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start : match.start()].lstrip()
        if prefix.startswith("#"):
            continue
        return "shell-export-template"
    # Match Python snippet strings like exports.append("export " + name + "=" + ...)
    if _EXPORT_CONCAT_RE.search(text) and ("=" in text or "+" in text):
        if re.search(r'"export\s+"\s*\+[^"\n]+\+\s*"="', text):
            return "shell-export-template"
    return None


def _qualified_name(node: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _qualified_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):
        return _qualified_name(node.func, aliases)
    return None


def _is_readonly_mode_expr(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return not any(ch in _WRITE_MODE_CHARS for ch in node.value)
    if isinstance(node, ast.IfExp):
        return _is_readonly_mode_expr(node.body) and _is_readonly_mode_expr(node.orelse)
    return False


def _is_write_mode(node: ast.Call, name: str) -> bool:
    mode_node: ast.expr | None = None
    for kw in node.keywords:
        if kw.arg == "mode":
            mode_node = kw.value
            break
    if mode_node is None:
        if name in {"open", "builtins.open", "io.open", "codecs.open"} and len(node.args) >= 2:
            mode_node = node.args[1]
        elif name == "pathlib.Path.open":
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Call)
                and len(node.args) >= 1
            ):
                mode_node = node.args[0]
            elif len(node.args) >= 2:
                mode_node = node.args[1]
        elif name.endswith(".open") and len(node.args) >= 1:
            mode_node = node.args[0]
    if mode_node is None:
        return any(kw.arg is None for kw in node.keywords)
    return not _is_readonly_mode_expr(mode_node)


def _is_readonly_os_flag_expr(
    node: ast.expr,
    aliases: dict[str, str],
    readonly_flag_locals: set[str],
) -> bool:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value == 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_readonly_os_flag_expr(
            node.left, aliases, readonly_flag_locals
        ) and _is_readonly_os_flag_expr(node.right, aliases, readonly_flag_locals)
    if isinstance(node, ast.IfExp):
        return _is_readonly_os_flag_expr(
            node.body, aliases, readonly_flag_locals
        ) and _is_readonly_os_flag_expr(node.orelse, aliases, readonly_flag_locals)
    if isinstance(node, ast.Name):
        if node.id in readonly_flag_locals:
            return True
        qname = _qualified_name(node, aliases) or ""
        return qname.startswith("os.") and qname[3:] in _OS_OPEN_READONLY_FLAGS
    if isinstance(node, ast.Attribute):
        qname = _qualified_name(node, aliases) or ""
        return qname.startswith("os.") and qname[3:] in _OS_OPEN_READONLY_FLAGS
    if (
        isinstance(node, ast.Call)
        and (_qualified_name(node.func, aliases) or "") in {"getattr", "builtins.getattr"}
        and len(node.args) in {2, 3}
        and (_qualified_name(node.args[0], aliases) or "") == "os"
        and isinstance(node.args[1], ast.Constant)
        and isinstance(node.args[1].value, str)
        and node.args[1].value in _OS_OPEN_READONLY_FLAGS
    ):
        if len(node.args) == 2:
            return True
        default = node.args[2]
        return (
            isinstance(default, ast.Constant)
            and isinstance(default.value, int)
            and not isinstance(default.value, bool)
            and default.value == 0
        )
    return False


def _is_os_open_write(
    node: ast.Call,
    aliases: dict[str, str],
    readonly_flag_locals: set[str],
) -> bool:
    flags_node: ast.expr | None = None
    for kw in node.keywords:
        if kw.arg == "flags":
            flags_node = kw.value
            break
    if flags_node is None and len(node.args) >= 2:
        flags_node = node.args[1]
    if flags_node is None:
        return True
    return not _is_readonly_os_flag_expr(flags_node, aliases, readonly_flag_locals)


def _iter_target_names(target: ast.expr) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_iter_target_names(elt))
        return names
    if isinstance(target, ast.Starred):
        return _iter_target_names(target.value)
    return []


def _iter_pattern_names(pattern: ast.AST) -> list[str]:
    names: list[str] = []
    stack: list[ast.AST] = [pattern]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.MatchAs):
            if node.name is not None:
                names.append(node.name)
            if node.pattern is not None:
                stack.append(node.pattern)
        elif isinstance(node, ast.MatchStar):
            if node.name is not None:
                names.append(node.name)
        elif isinstance(node, ast.MatchMapping):
            if node.rest is not None:
                names.append(node.rest)
            stack.extend(node.patterns)
        elif isinstance(node, ast.MatchSequence):
            stack.extend(node.patterns)
        elif isinstance(node, ast.MatchClass):
            stack.extend(node.patterns)
            stack.extend(node.kwd_patterns)
        elif isinstance(node, ast.MatchOr):
            stack.extend(node.patterns)
    return names


def _iter_walrus_names(root: ast.AST) -> list[str]:
    names: list[str] = []
    stack: list[ast.AST] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.NamedExpr):
            names.extend(_iter_target_names(node.target))
        stack.extend(ast.iter_child_nodes(node))
    return names


def _iter_arg_names(args: ast.arguments) -> list[str]:
    names = [arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _trusted_aliases(aliases: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in aliases.items() if v in _TRUSTED_ALIAS_QNAMES}


def _intersect_trusted(dicts: list[dict[str, str]]) -> dict[str, str]:
    if not dicts:
        return {}
    result: dict[str, str] = {}
    for key, val in dicts[0].items():
        if all(d.get(key) == val for d in dicts[1:]):
            result[key] = val
    return result


def _apply_trusted_aliases(aliases: dict[str, str], trusted: dict[str, str]) -> None:
    for key in [k for k, v in aliases.items() if v in _TRUSTED_ALIAS_QNAMES]:
        if trusted.get(key) != aliases[key]:
            aliases.pop(key, None)
    for key, val in trusted.items():
        aliases[key] = val


def _collect_scope_bindings(stmts: list[ast.stmt]) -> tuple[set[str], set[str], set[str]]:
    """Collect (bound_names, global_names, nonlocal_names) in a single scope."""
    bound: set[str] = set()
    globals_declared: set[str] = set()
    nonlocals_declared: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, ast.Global):
            globals_declared.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals_declared.update(node.names)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                bound.update(_iter_target_names(target))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            bound.update(_iter_target_names(node.target))
        elif isinstance(node, ast.AugAssign):
            bound.update(_iter_target_names(node.target))
        elif isinstance(node, ast.NamedExpr):
            bound.update(_iter_target_names(node.target))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            bound.update(_iter_target_names(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    bound.update(_iter_target_names(item.optional_vars))
        elif hasattr(ast, "match_case") and isinstance(node, ast.match_case):
            bound.update(_iter_pattern_names(node.pattern))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                bound.update(_iter_target_names(target))
        elif isinstance(node, ast.Import):
            for item in node.names:
                bound.add(item.asname or item.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                if item.name != "*":
                    bound.add(item.asname or item.name)
        stack.extend(ast.iter_child_nodes(node))
    return bound, globals_declared, nonlocals_declared


def _module_poisoned_globals(tree: ast.Module) -> frozenset[str]:
    """Return names declared ``global`` and rebound inside any function in *tree*."""
    poisoned: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bound, globals_declared, _ = _collect_scope_bindings(node.body)
            poisoned.update(bound & globals_declared)
    return frozenset(poisoned)


def _child_poisoned_nonlocals(stmts: list[ast.stmt]) -> set[str]:
    """Return names declared ``nonlocal`` and rebound inside direct nested functions."""
    poisoned: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bound, _, nonlocals_declared = _collect_scope_bindings(node.body)
            poisoned.update(bound & nonlocals_declared)
            continue
        if isinstance(node, ast.ClassDef):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return poisoned


def _is_env_local(name: str, env_locals_stack: list[set[str]]) -> bool:
    return any(name in frame for frame in env_locals_stack)


def _is_raw_environ_expr(
    node: ast.expr,
    aliases: dict[str, str],
    env_locals_stack: list[set[str]],
) -> bool:
    if isinstance(node, ast.Name) and _is_env_local(node.id, env_locals_stack):
        return True
    if isinstance(node, ast.Dict):
        return any(
            key is None and _is_raw_environ_expr(value, aliases, env_locals_stack)
            for key, value in zip(node.keys, node.values)
        )
    if isinstance(node, ast.DictComp):
        return any(
            _is_raw_environ_expr(gen.iter, aliases, env_locals_stack) for gen in node.generators
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_raw_environ_expr(node.left, aliases, env_locals_stack) or _is_raw_environ_expr(
            node.right, aliases, env_locals_stack
        )
    qname = _qualified_name(node, aliases)
    if qname in {"os.environ", "os.environ.copy", "os.environ.items"}:
        return True
    if isinstance(node, ast.Attribute) and node.attr in {"copy", "items"}:
        return _is_raw_environ_expr(node.value, aliases, env_locals_stack)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"copy", "items"}:
            if _is_raw_environ_expr(node.func.value, aliases, env_locals_stack):
                return True
        func_name = _qualified_name(node.func, aliases)
        if func_name in {"dict", "builtins.dict"} and len(node.args) == 1:
            return _is_raw_environ_expr(node.args[0], aliases, env_locals_stack)
    return False


def _is_broad_exception_type(exc_type: ast.expr | None, aliases: dict[str, str]) -> bool:
    if exc_type is None:
        return True
    if isinstance(exc_type, ast.Tuple):
        return any(_is_broad_exception_type(elt, aliases) for elt in exc_type.elts)
    return _qualified_name(exc_type, aliases) in {
        "Exception",
        "builtins.Exception",
        "BaseException",
        "builtins.BaseException",
    }


def _is_swallowing_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Pass, ast.Continue)):
        return True
    if isinstance(stmt, ast.Return):
        if stmt.value is None:
            return True
        if isinstance(stmt.value, ast.Constant) and stmt.value.value in (True, False, None):
            return True
    return False


def _is_swallowing_body(body: list[ast.stmt]) -> bool:
    return bool(body) and all(_is_swallowing_stmt(stmt) for stmt in body)


def _in_mutation_context(relative_path: str, scope: list[str]) -> bool:
    if "/providers/" in relative_path or "/cli/_apply/" in relative_path:
        return True
    return any(any(part in name.lower() for part in _MUTATION_NAME_PARTS) for name in scope)


def _in_display_module(relative_path: str) -> bool:
    return "/cli/" in relative_path or "/_report/" in relative_path


def _is_constant_false(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is False


def _is_constant_true(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is True


def _extract_exec_octal_modes(expr: ast.expr) -> list[int]:
    """Return integer permission constants with any execute bit set (0o111)."""
    if (
        isinstance(expr, ast.Constant)
        and isinstance(expr.value, int)
        and not isinstance(expr.value, bool)
    ):
        if expr.value > 0 and (expr.value & 0o111):
            return [expr.value]
        return []
    if isinstance(expr, ast.IfExp):
        return _extract_exec_octal_modes(expr.body) + _extract_exec_octal_modes(expr.orelse)
    return []


_PRIV_FLAG_RE = re.compile(
    r"(?:cascade|manage_|can_edit|can_share|is_admin|restrict_|allow_|is_owner(?=$|_))",
    re.I,
)
_BENIGN_ALLOW_RE = re.compile(
    r"^allow_(?:retry|retries|log|logging|ui|empty|none|blank|missing|unknown|optional|trailing|whitespace|comments|extra|symlink|executable|backing)$",
    re.I,
)


def _is_priv_identifier(name: str) -> bool:
    if not name or _BENIGN_ALLOW_RE.match(name):
        return False
    return bool(_PRIV_FLAG_RE.search(name))


def _expr_priv_identifiers(expr: ast.expr, *, loop_targets: set[str] | None = None) -> list[str]:
    hits: list[str] = []
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Attribute) and _is_priv_identifier(sub.attr):
            hits.append(sub.attr)
        elif (
            isinstance(sub, ast.Subscript)
            and isinstance(sub.slice, ast.Constant)
            and isinstance(sub.slice.value, str)
            and _is_priv_identifier(sub.slice.value)
        ):
            hits.append(sub.slice.value)
        elif (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "get"
            and sub.args
            and isinstance(sub.args[0], ast.Constant)
            and isinstance(sub.args[0].value, str)
            and _is_priv_identifier(sub.args[0].value)
        ):
            hits.append(sub.args[0].value)
        elif isinstance(sub, ast.Name) and _is_priv_identifier(sub.id):
            if loop_targets is None or sub.id in loop_targets:
                hits.append(sub.id)
    return hits


def _is_fail_open_or_true(expr: ast.expr) -> bool:
    return (
        isinstance(expr, ast.BoolOp)
        and isinstance(expr.op, ast.Or)
        and len(expr.values) >= 2
        and any(_is_constant_true(val) for val in expr.values[1:])
    )


def _is_dict_get_true(expr: ast.expr) -> tuple[bool, str | None]:
    if not (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
    ):
        return False, None
    has_true_default = (len(expr.args) >= 2 and _is_constant_true(expr.args[1])) or any(
        kw.arg == "default" and _is_constant_true(kw.value) for kw in expr.keywords
    )
    if not has_true_default:
        return False, None
    if expr.args and isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
        return True, expr.args[0].value
    return True, None


def _is_type_check_expr(expr: ast.expr) -> bool:
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "isinstance"
    ):
        return True
    if isinstance(expr, ast.Compare) and any(
        isinstance(op, (ast.Is, ast.IsNot)) for op in expr.ops
    ):
        for side in (expr.left, *expr.comparators):
            if (
                isinstance(side, ast.Call)
                and isinstance(side.func, ast.Name)
                and side.func.id == "type"
            ):
                return True
    return False


def _is_dynamic_postcondition_compare(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Compare):
        return False
    if not any(isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)) for op in expr.ops):
        return False
    sides = (expr.left, *expr.comparators)
    return all(not isinstance(side, ast.Constant) for side in sides)


def _lossy_priv_collapse_target(
    comp: ast.GeneratorExp | ast.ListComp | ast.SetComp, rel: str
) -> str | None:
    if rel.startswith("scripts/security/"):
        return None
    for gen in comp.generators:
        if (
            isinstance(gen.iter, (ast.Tuple, ast.List, ast.Set))
            and gen.iter.elts
            and all(
                isinstance(item, ast.Constant) and isinstance(item.value, str)
                for item in gen.iter.elts
            )
        ):
            return None
    loop_targets: set[str] = set()
    for gen in comp.generators:
        loop_targets.update(_iter_target_names(gen.target))

    def _scan_elt(node: ast.expr) -> str | None:
        if _is_type_check_expr(node) or _is_dynamic_postcondition_compare(node):
            return None
        if isinstance(node, ast.BoolOp):
            for val in node.values:
                hit = _scan_elt(val)
                if hit is not None:
                    return hit
            return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return _scan_elt(node.operand)
        if isinstance(node, ast.IfExp):
            for branch in (node.test, node.body, node.orelse):
                hit = _scan_elt(branch)
                if hit is not None:
                    return hit
            return None
        hits = _expr_priv_identifiers(node, loop_targets=loop_targets)
        return hits[0] if hits else None

    return _scan_elt(comp.elt)


def _in_unbounded_read_scope(relative_path: str) -> bool:
    return any(relative_path.startswith(prefix) for prefix in _UNBOUNDED_READ_PREFIXES)


class _BoundaryVisitor(ast.NodeVisitor):
    def __init__(
        self,
        relative_path: str,
        has_rich_table: bool,
        docstring_ids: set[int],
        poisoned_globals: frozenset[str] = frozenset(),
    ) -> None:
        self.relative_path = relative_path
        self.has_rich_table = has_rich_table
        self.docstring_ids = docstring_ids
        self._poisoned_globals = poisoned_globals
        self.aliases_stack: list[dict[str, str]] = [{}]
        self.scope: list[str] = []
        self.env_locals_stack: list[set[str]] = [set()]
        self.validated_env_vars_stack: list[set[str]] = [set()]
        self.safe_display_locals_stack: list[set[str]] = [set()]
        self.safe_csv_locals_stack: list[set[str]] = [set()]
        self.readonly_flag_locals_stack: list[set[str]] = [set()]
        self.http_opener_locals_stack: list[dict[str, str]] = [{}]
        self._nonlocal_poisoned_stack: list[set[str]] = [set()]
        # Per-scope map: writer var name -> (line, target, write_count, unsanitized_count)
        self.csv_writers_stack: list[dict[str, list[Any]]] = [{}]
        self._in_string_expr_depth = 0
        self.findings: list[Finding] = []

    @property
    def aliases(self) -> dict[str, str]:
        return self.aliases_stack[-1]

    @property
    def validated_env_vars(self) -> set[str]:
        return self.validated_env_vars_stack[-1]

    @property
    def safe_display_locals(self) -> set[str]:
        return self.safe_display_locals_stack[-1]

    @property
    def safe_csv_locals(self) -> set[str]:
        return self.safe_csv_locals_stack[-1]

    @property
    def readonly_flag_locals(self) -> set[str]:
        return self.readonly_flag_locals_stack[-1]

    @property
    def http_opener_locals(self) -> dict[str, str]:
        return self.http_opener_locals_stack[-1]

    def _lookup_http_opener(self, name: str) -> str | None:
        for frame in reversed(self.http_opener_locals_stack):
            if name in frame:
                return frame[name]
        return None

    def _http_opener_origin(self, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Call):
            qname = _qualified_name(expr.func, self.aliases) or ""
            if qname in _HTTP_OPENER_CONSTRUCTORS:
                return qname
        return None

    def _current_scope(self) -> str:
        return ".".join(self.scope) or "<module>"

    def _record(self, line: int, rule: str, target: str, node: ast.AST | None = None) -> None:
        scope_name = self._current_scope()
        self.findings.append(
            Finding(
                file=self.relative_path,
                line=line,
                scope=scope_name,
                rule=rule,
                target=target,
                site_digest=_call_site_digest(node),
            )
        )

    def _flush_csv_writers(self) -> None:
        if not _in_display_module(self.relative_path):
            self.csv_writers_stack[-1].clear()
            return
        for info in self.csv_writers_stack[-1].values():
            line, target, write_count, unsanitized_count = info
            if write_count == 0 or unsanitized_count > 0:
                self._record(line, "raw-table-or-csv-sink", target)
        self.csv_writers_stack[-1].clear()

    def _invalidate_trusted_alias(self, name: str) -> None:
        if self.aliases.get(name) in _TRUSTED_ALIAS_QNAMES:
            self.aliases.pop(name, None)

    def _invalidate_name(self, name: str) -> None:
        self._invalidate_trusted_alias(name)
        self.validated_env_vars.discard(name)
        self.safe_display_locals.discard(name)
        self.safe_csv_locals.discard(name)
        self.readonly_flag_locals.discard(name)
        self.http_opener_locals.pop(name, None)

    def _is_validated_env_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in self.validated_env_vars
        return _is_env_validator_call(expr, self.aliases)

    def _visit_branch_body(self, stmts: list[ast.stmt]) -> tuple[dict[str, str], set[str]]:
        saved_env = set(self.validated_env_vars)
        saved_disp = set(self.safe_display_locals)
        saved_csv = set(self.safe_csv_locals)
        saved_ro_flags = set(self.readonly_flag_locals)
        for stmt in stmts:
            self.visit(stmt)
        after_trusted = _trusted_aliases(self.aliases)
        after_ro_flags = set(self.readonly_flag_locals)
        self.validated_env_vars_stack[-1] = saved_env
        self.safe_display_locals_stack[-1] = saved_disp
        self.safe_csv_locals_stack[-1] = saved_csv
        self.readonly_flag_locals_stack[-1] = saved_ro_flags
        return after_trusted, after_ro_flags

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            if item.asname:
                self._invalidate_name(item.asname)
                self.aliases[item.asname] = item.name
            else:
                top = item.name.split(".", 1)[0]
                self._invalidate_name(top)
                self.aliases[top] = top

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for item in node.names:
            if item.name == "*":
                for name in list(_trusted_aliases(self.aliases)):
                    self._invalidate_name(name)
                self.validated_env_vars.clear()
                self.safe_display_locals.clear()
                self.safe_csv_locals.clear()
                self.readonly_flag_locals.clear()
                continue
            bound = item.asname or item.name
            qname = f"{module}.{item.name}".strip(".")
            self._invalidate_name(bound)
            if qname in _TRUSTED_ALIAS_QNAMES and (
                bound in self._poisoned_globals or bound in self._nonlocal_poisoned_stack[-1]
            ):
                self.aliases.pop(bound, None)
                continue
            self.aliases[bound] = qname

    def _enter_scope(
        self,
        name: str,
        node: ast.AST,
        *,
        param_names: list[str] | None = None,
        nonlocal_poisoned: set[str] | None = None,
    ) -> None:
        self.scope.append(name)
        self.aliases_stack.append(dict(self.aliases_stack[-1]))
        self.env_locals_stack.append(set())
        self.validated_env_vars_stack.append(set())
        self.safe_display_locals_stack.append(set())
        self.safe_csv_locals_stack.append(set())
        self.readonly_flag_locals_stack.append(set())
        self.http_opener_locals_stack.append({})
        self._nonlocal_poisoned_stack.append(set(nonlocal_poisoned or ()))
        self.csv_writers_stack.append({})
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults:
                self.visit(default)
            for kw_default in node.args.kw_defaults:
                if kw_default is not None:
                    self.visit(kw_default)
            for param in param_names or ():
                self._invalidate_name(param)
            for poisoned in nonlocal_poisoned or ():
                self._invalidate_trusted_alias(poisoned)
            for stmt in node.body:
                self.visit(stmt)
        else:
            self.generic_visit(node)
        self._flush_csv_writers()
        self.csv_writers_stack.pop()
        self._nonlocal_poisoned_stack.pop()
        self.http_opener_locals_stack.pop()
        self.readonly_flag_locals_stack.pop()
        self.safe_csv_locals_stack.pop()
        self.safe_display_locals_stack.pop()
        self.validated_env_vars_stack.pop()
        self.env_locals_stack.pop()
        self.aliases_stack.pop()
        self.scope.pop()

    def visit_Module(self, node: ast.Module) -> None:
        self.generic_visit(node)
        self._flush_csv_writers()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self._invalidate_name(node.name)
        self.scope.append(node.name)
        self.aliases_stack.append(dict(self.aliases_stack[-1]))
        self.env_locals_stack.append(set())
        self.validated_env_vars_stack.append(set())
        self.safe_display_locals_stack.append(set())
        self.safe_csv_locals_stack.append(set())
        self.readonly_flag_locals_stack.append(set())
        self.csv_writers_stack.append({})
        for stmt in node.body:
            self.visit(stmt)
        self._flush_csv_writers()
        self.csv_writers_stack.pop()
        self.readonly_flag_locals_stack.pop()
        self.safe_csv_locals_stack.pop()
        self.safe_display_locals_stack.pop()
        self.validated_env_vars_stack.pop()
        self.env_locals_stack.pop()
        self.aliases_stack.pop()
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        self._invalidate_name(node.name)
        self._enter_scope(
            node.name,
            node,
            param_names=_iter_arg_names(node.args),
            nonlocal_poisoned=_child_poisoned_nonlocals(node.body),
        )

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        self._invalidate_name(node.name)
        self._enter_scope(
            node.name,
            node,
            param_names=_iter_arg_names(node.args),
            nonlocal_poisoned=_child_poisoned_nonlocals(node.body),
        )

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        self.aliases_stack.append(dict(self.aliases_stack[-1]))
        self.validated_env_vars_stack.append(set(self.validated_env_vars_stack[-1]))
        self.safe_display_locals_stack.append(set(self.safe_display_locals_stack[-1]))
        self.safe_csv_locals_stack.append(set(self.safe_csv_locals_stack[-1]))
        self.readonly_flag_locals_stack.append(set(self.readonly_flag_locals_stack[-1]))
        for param in _iter_arg_names(node.args):
            self._invalidate_name(param)
        self.visit(node.body)
        self.readonly_flag_locals_stack.pop()
        self.safe_csv_locals_stack.pop()
        self.safe_display_locals_stack.pop()
        self.validated_env_vars_stack.pop()
        self.aliases_stack.pop()

    def _visit_comprehension(
        self,
        generators: list[ast.comprehension],
        exprs: list[ast.expr],
    ) -> None:
        if not generators:
            for expr in exprs:
                self.visit(expr)
            return
        self.visit(generators[0].iter)
        walrus_targets: set[str] = set()
        for idx, gen in enumerate(generators):
            if idx > 0:
                walrus_targets.update(_iter_walrus_names(gen.iter))
            for cond in gen.ifs:
                walrus_targets.update(_iter_walrus_names(cond))
        for expr in exprs:
            walrus_targets.update(_iter_walrus_names(expr))
        self.aliases_stack.append(dict(self.aliases_stack[-1]))
        self.validated_env_vars_stack.append(set(self.validated_env_vars_stack[-1]))
        self.safe_display_locals_stack.append(set(self.safe_display_locals_stack[-1]))
        self.safe_csv_locals_stack.append(set(self.safe_csv_locals_stack[-1]))
        self.readonly_flag_locals_stack.append(set(self.readonly_flag_locals_stack[-1]))
        try:
            for idx, gen in enumerate(generators):
                if idx > 0:
                    self.visit(gen.iter)
                for name in _iter_target_names(gen.target):
                    self._invalidate_name(name)
                for cond in gen.ifs:
                    self.visit(cond)
            for expr in exprs:
                self.visit(expr)
        finally:
            self.readonly_flag_locals_stack.pop()
            self.safe_csv_locals_stack.pop()
            self.safe_display_locals_stack.pop()
            self.validated_env_vars_stack.pop()
            self.aliases_stack.pop()
        for name in walrus_targets:
            self._invalidate_name(name)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, [node.key, node.value])

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_Match(self, node: Any) -> None:
        self.visit(node.subject)
        entry_trusted = _trusted_aliases(self.aliases)
        entry_ro_flags = set(self.readonly_flag_locals)
        all_captured: set[str] = set()
        branch_trusteds: list[dict[str, str]] = []
        branch_ro_flags_list: list[set[str]] = []
        has_irrefutable = False
        for case in node.cases:
            captured = _iter_pattern_names(case.pattern)
            all_captured.update(captured)
            if (
                case.guard is None
                and isinstance(case.pattern, ast.MatchAs)
                and case.pattern.pattern is None
            ):
                has_irrefutable = True
            _apply_trusted_aliases(self.aliases, entry_trusted)
            self.readonly_flag_locals_stack[-1] = set(entry_ro_flags)
            saved_env = set(self.validated_env_vars)
            saved_disp = set(self.safe_display_locals)
            saved_csv = set(self.safe_csv_locals)
            for name in captured:
                self._invalidate_name(name)
            if case.guard is not None:
                self.visit(case.guard)
            for stmt in case.body:
                self.visit(stmt)
            branch_trusteds.append(_trusted_aliases(self.aliases))
            branch_ro_flags_list.append(set(self.readonly_flag_locals))
            self.validated_env_vars_stack[-1] = saved_env
            self.safe_display_locals_stack[-1] = saved_disp
            self.safe_csv_locals_stack[-1] = saved_csv
        if not has_irrefutable:
            branch_trusteds.append(entry_trusted)
            branch_ro_flags_list.append(entry_ro_flags)
        merged_trusted = _intersect_trusted(branch_trusteds)
        merged_ro_flags = set.intersection(*branch_ro_flags_list) if branch_ro_flags_list else set()
        for name in all_captured:
            merged_trusted.pop(name, None)
            merged_ro_flags.discard(name)
            self.validated_env_vars.discard(name)
            self.safe_display_locals.discard(name)
            self.safe_csv_locals.discard(name)
        _apply_trusted_aliases(self.aliases, merged_trusted)
        self.readonly_flag_locals_stack[-1] = merged_ro_flags

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            for name in _iter_target_names(target):
                self._invalidate_name(name)
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        entry_trusted = _trusted_aliases(self.aliases)
        entry_ro_flags = set(self.readonly_flag_locals)
        body_trusted, body_ro_flags = self._visit_branch_body(node.body)
        if node.orelse:
            _apply_trusted_aliases(self.aliases, entry_trusted)
            self.readonly_flag_locals_stack[-1] = set(entry_ro_flags)
            else_trusted, else_ro_flags = self._visit_branch_body(node.orelse)
            merged_trusted = _intersect_trusted([body_trusted, else_trusted])
            merged_ro_flags = body_ro_flags & else_ro_flags
        else:
            merged_trusted = _intersect_trusted([entry_trusted, body_trusted])
            merged_ro_flags = entry_ro_flags & body_ro_flags
        _apply_trusted_aliases(self.aliases, merged_trusted)
        self.readonly_flag_locals_stack[-1] = merged_ro_flags

    def _visit_loop(
        self,
        body: list[ast.stmt],
        orelse: list[ast.stmt],
        *,
        target: ast.expr | None = None,
    ) -> None:
        if target is not None:
            for name in _iter_target_names(target):
                self._invalidate_name(name)
        loop_bound, _, _ = _collect_scope_bindings(body)
        for name in loop_bound:
            self._invalidate_trusted_alias(name)
            self.readonly_flag_locals.discard(name)
        entry_trusted = _trusted_aliases(self.aliases)
        entry_ro_flags = set(self.readonly_flag_locals)
        body_trusted, body_ro_flags = self._visit_branch_body(body)
        merged_trusted = _intersect_trusted([entry_trusted, body_trusted])
        merged_ro_flags = entry_ro_flags & body_ro_flags
        _apply_trusted_aliases(self.aliases, merged_trusted)
        self.readonly_flag_locals_stack[-1] = set(merged_ro_flags)
        if orelse:
            else_trusted, else_ro_flags = self._visit_branch_body(orelse)
            merged_trusted = _intersect_trusted([merged_trusted, else_trusted])
            merged_ro_flags = merged_ro_flags & else_ro_flags
            _apply_trusted_aliases(self.aliases, merged_trusted)
            self.readonly_flag_locals_stack[-1] = merged_ro_flags

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._visit_loop(node.body, node.orelse, target=node.target)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._visit_loop(node.body, node.orelse, target=node.target)

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        self._visit_loop(node.body, node.orelse)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            opener_origin = self._http_opener_origin(item.context_expr)
            if item.optional_vars is not None:
                for name in _iter_target_names(item.optional_vars):
                    self._invalidate_name(name)
                if opener_origin is not None and isinstance(item.optional_vars, ast.Name):
                    self.http_opener_locals[item.optional_vars.id] = opener_origin
        entry_trusted = _trusted_aliases(self.aliases)
        entry_ro_flags = set(self.readonly_flag_locals)
        body_trusted, body_ro_flags = self._visit_branch_body(node.body)
        _apply_trusted_aliases(self.aliases, _intersect_trusted([entry_trusted, body_trusted]))
        self.readonly_flag_locals_stack[-1] = entry_ro_flags & body_ro_flags

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            opener_origin = self._http_opener_origin(item.context_expr)
            if item.optional_vars is not None:
                for name in _iter_target_names(item.optional_vars):
                    self._invalidate_name(name)
                if opener_origin is not None and isinstance(item.optional_vars, ast.Name):
                    self.http_opener_locals[item.optional_vars.id] = opener_origin
        entry_trusted = _trusted_aliases(self.aliases)
        entry_ro_flags = set(self.readonly_flag_locals)
        body_trusted, body_ro_flags = self._visit_branch_body(node.body)
        _apply_trusted_aliases(self.aliases, _intersect_trusted([entry_trusted, body_trusted]))
        self.readonly_flag_locals_stack[-1] = entry_ro_flags & body_ro_flags

    def _visit_try_node(self, node: ast.Try) -> None:
        entry_trusted = _trusted_aliases(self.aliases)
        entry_ro_flags = set(self.readonly_flag_locals)
        try_trusted, try_ro_flags = self._visit_branch_body(node.body)
        handler_entry_trusted = _intersect_trusted([entry_trusted, try_trusted])
        handler_entry_ro_flags = entry_ro_flags & try_ro_flags
        handler_trusteds: list[dict[str, str]] = []
        handler_ro_flags_list: list[set[str]] = []
        for handler in node.handlers:
            _apply_trusted_aliases(self.aliases, handler_entry_trusted)
            self.readonly_flag_locals_stack[-1] = set(handler_entry_ro_flags)
            self.visit(handler)
            handler_trusteds.append(_trusted_aliases(self.aliases))
            handler_ro_flags_list.append(set(self.readonly_flag_locals))
        normal_trusted = try_trusted
        normal_ro_flags = try_ro_flags
        if node.orelse:
            _apply_trusted_aliases(self.aliases, try_trusted)
            self.readonly_flag_locals_stack[-1] = set(try_ro_flags)
            normal_trusted, normal_ro_flags = self._visit_branch_body(node.orelse)
        merged_trusted = _intersect_trusted([normal_trusted, *handler_trusteds])
        merged_ro_flags = normal_ro_flags
        for hr_flags in handler_ro_flags_list:
            merged_ro_flags = merged_ro_flags & hr_flags
        _apply_trusted_aliases(self.aliases, merged_trusted)
        self.readonly_flag_locals_stack[-1] = merged_ro_flags
        if node.finalbody:
            for stmt in node.finalbody:
                self.visit(stmt)

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_try_node(node)

    def visit_TryStar(self, node: Any) -> None:
        self._visit_try_node(node)

    def _track_assignment_target(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self._invalidate_trusted_alias(target.id)

            is_raw = _is_raw_environ_expr(value, self.aliases, self.env_locals_stack)
            if is_raw:
                self.env_locals_stack[-1].add(target.id)
            else:
                self.env_locals_stack[-1].discard(target.id)

            if _is_env_validator_call(value, self.aliases):
                self.validated_env_vars.add(target.id)
            else:
                self.validated_env_vars.discard(target.id)

            if _is_safe_display_expr(value, self.aliases, self.safe_display_locals):
                self.safe_display_locals.add(target.id)
            else:
                self.safe_display_locals.discard(target.id)

            if _is_safe_csv_row_expr(value, self.aliases, self.safe_csv_locals):
                self.safe_csv_locals.add(target.id)
            else:
                self.safe_csv_locals.discard(target.id)

            if _is_readonly_os_flag_expr(value, self.aliases, self.readonly_flag_locals):
                self.readonly_flag_locals.add(target.id)
            else:
                self.readonly_flag_locals.discard(target.id)

            opener_origin = self._http_opener_origin(value)
            if opener_origin is not None:
                self.http_opener_locals[target.id] = opener_origin
            else:
                self.http_opener_locals.pop(target.id, None)

            if _is_priv_identifier(target.id):
                if _is_fail_open_or_true(value) and not _expr_priv_identifiers(value):
                    self._record(
                        value.lineno, "fail-open-priv-bool-default", f"{target.id} or True"
                    )
                else:
                    is_get_true, key_lit = _is_dict_get_true(value)
                    if is_get_true and (key_lit is None or not _is_priv_identifier(key_lit)):
                        self._record(
                            value.lineno,
                            "fail-open-priv-bool-default",
                            f"{target.id}=.get(..., True)",
                        )
        elif isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
            for name in _iter_target_names(target):
                self._invalidate_name(name)
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.value, ast.Name)
            and target.value.id in self.safe_csv_locals
        ):
            if not _is_safe_display_expr(
                value,
                self.aliases,
                self.safe_csv_locals,
                allowed_qnames=frozenset({_SAFE_CSV_QNAME}),
            ):
                self.safe_csv_locals.discard(target.value.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Register csv.writer / csv.DictWriter before visiting node.value so
        # _check_display_sink tracks it per writerow/writerows call in this scope.
        if (
            _in_display_module(self.relative_path)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
            and (_qualified_name(node.value.func, self.aliases) or "") in _CSV_WRITER_SINKS
        ):
            wname = _qualified_name(node.value.func, self.aliases) or ""
            self.csv_writers_stack[-1][node.targets[0].id] = [node.value.lineno, wname, 0, 0]
        self.visit(node.value)
        for target in node.targets:
            self._track_assignment_target(target, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._track_assignment_target(node.target, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            self._invalidate_name(node.target.id)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._track_assignment_target(node.target, node.value)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if (
            _in_mutation_context(self.relative_path, self.scope)
            and _is_broad_exception_type(node.type, self.aliases)
            and _is_swallowing_body(node.body)
        ):
            if node.type is None:
                target = "bare-except"
            else:
                qname = _qualified_name(node.type, self.aliases)
                target = (
                    "except-BaseException"
                    if qname in {"BaseException", "builtins.BaseException"}
                    else "except-Exception"
                )
            self._record(node.lineno, "broad-except-in-mutation", target)
        saved_env = set(self.validated_env_vars)
        saved_disp = set(self.safe_display_locals)
        saved_csv = set(self.safe_csv_locals)
        saved_ro_flags = set(self.readonly_flag_locals)
        if node.name:
            self._invalidate_name(node.name)
        self.generic_visit(node)
        after_trusted = _trusted_aliases(self.aliases)
        after_ro_flags = set(self.readonly_flag_locals)
        if node.name:
            after_trusted.pop(node.name, None)
            after_ro_flags.discard(node.name)
        _apply_trusted_aliases(self.aliases, after_trusted)
        self.validated_env_vars_stack[-1] = saved_env
        self.safe_display_locals_stack[-1] = saved_disp
        self.safe_csv_locals_stack[-1] = saved_csv
        self.readonly_flag_locals_stack[-1] = saved_ro_flags & after_ro_flags

    def _check_env_export_text(self, line: int, text: str, node: ast.expr | None = None) -> None:
        if (
            self.relative_path in BOUNDARY_OWNER_FILES["env-export-boundary"]
            or self._in_string_expr_depth > 0
        ):
            return
        target = _env_export_pattern_target(text)
        if target is None:
            return
        # eval command substitutions are never exempted by validate_export_var_name.
        if target == "shell-export-template" and node is not None:
            parts = _export_template_parts(node)
            if parts is not None:
                name_exprs, has_static = _export_name_exprs(parts)
                if (
                    name_exprs
                    and not has_static
                    and all(self._is_validated_env_expr(expr) for expr in name_exprs)
                ):
                    return
        self._record(line, "env-export-boundary", target)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        flattened = _flatten_string_expr(node)
        if flattened is not None:
            self._check_env_export_text(node.lineno, flattened, node=node)
        self._in_string_expr_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._in_string_expr_depth -= 1

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add) and self._in_string_expr_depth == 0:
            flattened = _flatten_string_expr(node)
            if flattened is not None:
                self._check_env_export_text(node.lineno, flattened, node=node)
                self._in_string_expr_depth += 1
                try:
                    self.generic_visit(node)
                finally:
                    self._in_string_expr_depth -= 1
                return
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if (
            isinstance(node.value, str)
            and id(node) not in self.docstring_ids
            and self._in_string_expr_depth == 0
        ):
            self._check_env_export_text(node.lineno, node.value, node=None)
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if _is_fail_open_or_true(node):
            hits = _expr_priv_identifiers(node)
            if hits:
                self._record(node.lineno, "fail-open-priv-bool-default", f"{hits[0]} or True")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _qualified_name(node.func, self.aliases) or ""
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        self._check_file_write(node, name, attr)
        self._check_yaml_load(node, name)
        self._check_outbound_http(node, name)
        self._check_subprocess(node, name)
        self._check_display_sink(node, name, attr)
        self._check_executable_mode(node, name, attr)
        self._check_unbounded_read(node, name, attr)
        self._check_av13_call(node, name)

        self.generic_visit(node)

        # Record in-place variable validation after visiting arguments so
        # `validate_export_var_name(x)` validates `x` for subsequent statements in this scope.
        if name == _ENV_EXPORT_VALIDATOR_QNAME:
            arg_expr: ast.expr | None = node.args[0] if node.args else None
            if arg_expr is None:
                arg_expr = next((kw.value for kw in node.keywords if kw.arg == "name"), None)
            if isinstance(arg_expr, ast.Name):
                self.validated_env_vars.add(arg_expr.id)

    def _check_file_write(self, node: ast.Call, name: str, attr: str) -> None:
        if self.relative_path == _PATH_GUARD_FILE:
            return
        if name == "os.open" and (
            self.relative_path == _BOUNDARY_FS_FILE
            or (
                self.relative_path == _RESOURCE_LIMITS_FILE
                and self._current_scope() == "open_confined_regular_fd"
            )
        ):
            return
        if name in {"pathlib.Path.write_text", "pathlib.Path.write_bytes"}:
            self._record(node.lineno, "raw-file-write", name, node)
            return
        if attr in {"write_text", "write_bytes"}:
            self._record(node.lineno, "raw-file-write", f"Path.{attr}", node)
            return
        if name in _SHUTIL_COPY_SINKS:
            self._record(node.lineno, "raw-file-write", name, node)
            return
        if name == "os.open":
            if _is_os_open_write(node, self.aliases, self.readonly_flag_locals):
                self._record(node.lineno, "raw-file-write", name, node)
            return
        if name in _OPEN_SINKS and _is_write_mode(node, name):
            self._record(node.lineno, "raw-file-write", name, node)
            return
        if attr == "open" and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and self._lookup_http_opener(
                node.func.value.id
            ):
                return
            top = name.split(".", 1)[0]
            if top not in _NON_PATH_OPEN_RECEIVERS and _is_write_mode(node, name):
                self._record(node.lineno, "raw-file-write", "Path.open", node)

    def _check_yaml_load(self, node: ast.Call, name: str) -> None:
        if self.relative_path == _RESOURCE_LIMITS_FILE:
            return
        if name in _YAML_LOAD_SINKS:
            self._record(node.lineno, "raw-yaml-load", name, node)

    def _check_outbound_http(self, node: ast.Call, name: str) -> None:
        if self.relative_path in _OUTBOUND_HTTP_EXEMPT_FILES:
            return
        if name in _HTTP_EXACT_SINKS or name.startswith(_HTTP_PREFIX_SINKS):
            self._record(node.lineno, "raw-outbound-http", name, node)
            return
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.attr in _HTTP_OPENER_METHODS
        ):
            origin = self._lookup_http_opener(node.func.value.id)
            if origin is not None:
                self._record(node.lineno, "raw-outbound-http", f"{origin}.{node.func.attr}", node)

    def _check_subprocess(self, node: ast.Call, name: str) -> None:
        if self.relative_path in _SUBPROCESS_EXEMPT_FILES:
            return
        if name in {"os.system", "os.popen"}:
            self._record(node.lineno, "unscrubbed-subprocess", name)
            return
        if name not in _SUBPROCESS_SINKS:
            return
        env_kw = next((kw for kw in node.keywords if kw.arg == "env"), None)
        shell_kw = next((kw for kw in node.keywords if kw.arg == "shell"), None)
        if shell_kw is not None and not _is_constant_false(shell_kw.value):
            self._record(node.lineno, "unscrubbed-subprocess", f"{name}(shell=True)")
        elif env_kw is None:
            if (
                self.relative_path == _BOUNDARY_EXEC_FILE
                and name == "subprocess.run"
                and self._current_scope() == "run_bounded_subprocess"
            ):
                return
            self._record(node.lineno, "unscrubbed-subprocess", f"{name}(missing-env)")
        elif _is_raw_environ_expr(env_kw.value, self.aliases, self.env_locals_stack):
            self._record(node.lineno, "unscrubbed-subprocess", f"{name}(raw-environ)")

    def _check_display_sink(self, node: ast.Call, name: str, attr: str) -> None:
        if not _in_display_module(self.relative_path):
            return
        if name in _CSV_WRITER_SINKS:
            # Tracked writers assigned in visit_Assign are verified per writerow/writerows call;
            # unassigned/returned writers are flagged immediately.
            if not any(info[0] == node.lineno for info in self.csv_writers_stack[-1].values()):
                self._record(node.lineno, "raw-table-or-csv-sink", name)
        elif (
            attr in {"writerow", "writerows"}
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.csv_writers_stack[-1]
        ):
            info = self.csv_writers_stack[-1][node.func.value.id]
            info[2] += 1
            if not node.args or not _is_safe_csv_row_expr(
                node.args[0], self.aliases, self.safe_csv_locals
            ):
                info[3] += 1
        elif attr == "add_row" and self.has_rich_table:
            if any(
                not _is_safe_display_expr(arg, self.aliases, self.safe_display_locals)
                for arg in node.args
            ):
                self._record(node.lineno, "raw-table-or-csv-sink", "Table.add_row")
        elif name in _CONSOLE_SINKS:
            markup_kw = next((kw for kw in node.keywords if kw.arg == "markup"), None)
            if markup_kw is not None and not _is_constant_false(markup_kw.value):
                self._record(node.lineno, "raw-table-or-csv-sink", "Console(markup=True)")

    def _check_executable_mode(self, node: ast.Call, name: str, attr: str) -> None:
        if not self.relative_path.startswith("src/"):
            return
        if self.relative_path == _PATH_GUARD_FILE:
            return
        allow_owner_only_hook = self.relative_path == _PRECOMMIT_HOOK_INSTALL_FILE
        is_boundary_fs = self.relative_path == _BOUNDARY_FS_FILE
        is_dir_call = name in _DIR_MODE_FUNCS or attr == "mkdir"
        # Keyword mode=... (e.g. atomic_write_text(..., mode=0o700), mkdir(mode=0o755))
        for kw in node.keywords:
            if kw.arg == "mode":
                for val in _extract_exec_octal_modes(kw.value):
                    if is_dir_call and (val & 0o077) == 0:
                        continue
                    if (
                        is_boundary_fs
                        and val == 0o700
                        and (
                            name in _BOUNDARY_FS_DIRFD_HELPERS or attr in _BOUNDARY_FS_DIRFD_HELPERS
                        )
                    ):
                        continue
                    if (
                        allow_owner_only_hook
                        and val == 0o700
                        and (
                            name in {"os.open", "os.fchmod"}
                            or (
                                name == f"{_BOUNDED_FS_MODULE}.write_text_atomic"
                                and any(
                                    kw.arg == "allow_executable" and _is_constant_true(kw.value)
                                    for kw in node.keywords
                                )
                            )
                        )
                    ):
                        continue
                    self._record(
                        node.lineno, "executable-file-mode", f"{name or attr}(mode=0o{val:o})"
                    )
        # Positional chmod / fchmod / lchmod / os.open modes
        mode_arg: ast.expr | None = None
        if name == "os.open" and len(node.args) >= 3:
            mode_arg = node.args[2]
        elif name in {"os.chmod", "os.fchmod", "os.lchmod"} and len(node.args) >= 2:
            mode_arg = node.args[1]
        elif (
            attr in {"chmod", "fchmod"}
            and isinstance(node.func, ast.Attribute)
            and len(node.args) >= 1
        ):
            mode_arg = node.args[0]
        if mode_arg is not None:
            for val in _extract_exec_octal_modes(mode_arg):
                if is_boundary_fs and val == 0o700 and name in {"os.chmod", "os.fchmod"}:
                    continue
                if allow_owner_only_hook and val == 0o700 and name in {"os.open", "os.fchmod"}:
                    continue
                self._record(node.lineno, "executable-file-mode", f"{name or attr}(0o{val:o})")

    def _check_unbounded_read(self, node: ast.Call, name: str, attr: str) -> None:
        if not _in_unbounded_read_scope(self.relative_path):
            return
        if attr in {"read_text", "read_bytes"} and isinstance(node.func, ast.Attribute):
            if name in _BOUNDED_READ_QNAMES:
                return
            self._record(node.lineno, "unbounded-file-read", f"Path.{attr}")

    def _check_av13_call(self, node: ast.Call, name: str) -> None:
        is_get_true, key_lit = _is_dict_get_true(node)
        if is_get_true and key_lit is not None and _is_priv_identifier(key_lit):
            self._record(node.lineno, "fail-open-priv-bool-default", f".get({key_lit!r}, True)")
        if (
            name in {"any", "all", "builtins.any", "builtins.all"}
            and node.args
            and isinstance(node.args[0], (ast.GeneratorExp, ast.ListComp, ast.SetComp))
        ):
            hit = _lossy_priv_collapse_target(node.args[0], self.relative_path)
            if hit is not None:
                fn = "any" if name.endswith("any") else "all"
                self._record(node.lineno, "lossy-priv-flag-collapse", f"{fn}(...{hit}...)")


def scan_source(source: str, relative_path: str) -> list[Finding]:
    """Scan a single Python source string for boundary rule findings."""
    tree = ast.parse(source, filename=relative_path)
    visitor = _BoundaryVisitor(
        relative_path=relative_path,
        has_rich_table=_has_rich_table_import(tree),
        docstring_ids=_docstring_node_ids(tree),
        poisoned_globals=_module_poisoned_globals(tree),
    )
    visitor.visit(tree)
    return visitor.findings


def collect_findings(root: Path = ROOT) -> tuple[list[Finding], list[str]]:
    """Scan all configured roots under *root* and return findings plus parse errors."""
    findings: list[Finding] = []
    errors: list[str] = []
    for path in _python_files(root):
        relative = path.relative_to(root).as_posix()
        try:
            source = path.read_text(encoding="utf-8")
            findings.extend(scan_source(source, relative))
        except (OSError, SyntaxError) as exc:
            errors.append(f"{relative}: {exc}")
    findings.sort(key=lambda item: (item.file, item.line, item.scope, item.rule, item.target))
    return findings, errors


def counts_from_findings(findings: list[Finding]) -> BaselineCounts:
    """Aggregate findings by ``(file, scope, rule, target)`` key with call-site AST digests."""
    counts: Counter[KeyTuple] = Counter()
    digests: dict[KeyTuple, Counter[str]] = {}
    for item in findings:
        counts[item.key] += 1
        if item.site_digest:
            digests.setdefault(item.key, Counter())[item.site_digest] += 1
    return BaselineCounts(counts, digests)


def load_baseline(path: Path = BASELINE) -> BaselineCounts:
    """Load the baseline counts map (and optional call-site digests) from JSON."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    result: dict[KeyTuple, int] = {}
    digests: dict[KeyTuple, Counter[str]] = {}
    for entry in payload.get("entries", []):
        key = (
            str(entry["file"]),
            str(entry["scope"]),
            str(entry["rule"]),
            str(entry["target"]),
        )
        result[key] = int(entry["count"])
        raw_digests = entry.get("site_digests")
        if isinstance(raw_digests, list):
            digests[key] = Counter(str(d) for d in raw_digests if isinstance(d, str) and d)
    return BaselineCounts(result, digests)


def write_baseline(counts: Counter[KeyTuple], path: Path = BASELINE) -> None:
    """Write baseline entries deterministically via an atomic temporary file."""
    site_map = counts.site_digests if isinstance(counts, BaselineCounts) else {}
    entries: list[dict[str, Any]] = []
    for (file, scope, rule, target), count in sorted(counts.items()):
        entry: dict[str, Any] = {
            "file": file,
            "scope": scope,
            "rule": rule,
            "target": target,
            "count": count,
        }
        key = (file, scope, rule, target)
        if key in site_map and site_map[key]:
            entry["site_digests"] = sorted(site_map[key].elements())
        entries.append(entry)
    content = json.dumps({"version": 1, "entries": entries}, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def evaluate_ratchet(
    findings: list[Finding],
    expected: dict[KeyTuple, int],
    *,
    expected_sites: dict[KeyTuple, Counter[str]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compute exact set-diff ratchet violations and removals.

    Any key whose count exceeds its baseline count is a violation, even if
    other keys were removed in the same change. When call-site AST digests are
    present (via ``BaselineCounts`` or *expected_sites*), same-key substitutions
    are also flagged as violations even when counts stay equal (C431).
    """
    found_counts = counts_from_findings(findings)
    site_baseline: dict[KeyTuple, Counter[str]] = (
        expected_sites
        if expected_sites is not None
        else (expected.site_digests if isinstance(expected, BaselineCounts) else {})
    )
    lines_by_key: dict[KeyTuple, list[int]] = {}
    for item in findings:
        lines_by_key.setdefault(item.key, []).append(item.line)

    violations: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    for key, found_count in sorted(found_counts.items()):
        base_count = expected.get(key, 0)
        file, scope, rule, target = key
        if found_count > base_count:
            violations.append(
                {
                    "file": file,
                    "scope": scope,
                    "rule": rule,
                    "target": target,
                    "lines": lines_by_key.get(key, []),
                    "baseline": base_count,
                    "found": found_count,
                    "added": found_count - base_count,
                    "remediation": RULE_REMEDIATION[rule],
                }
            )
            continue
        base_digests = site_baseline.get(key)
        if base_digests:
            cur_digests = found_counts.site_digests.get(key, Counter())
            added_digests = sorted((cur_digests - base_digests).elements())
            if added_digests:
                violations.append(
                    {
                        "file": file,
                        "scope": scope,
                        "rule": rule,
                        "target": target,
                        "lines": lines_by_key.get(key, []),
                        "baseline": base_count,
                        "found": found_count,
                        "added": len(added_digests),
                        "reason": "call-site-substituted",
                        "site_digests": added_digests,
                        "remediation": RULE_REMEDIATION[rule],
                    }
                )

    for key, base_count in sorted(expected.items()):
        found_count = found_counts.get(key, 0)
        file, scope, rule, target = key
        if found_count < base_count:
            removed.append(
                {
                    "file": file,
                    "scope": scope,
                    "rule": rule,
                    "target": target,
                    "baseline": base_count,
                    "found": found_count,
                    "removed": base_count - found_count,
                }
            )
            continue
        base_digests = site_baseline.get(key)
        if base_digests:
            cur_digests = found_counts.site_digests.get(key, Counter())
            gone_digests = sorted((base_digests - cur_digests).elements())
            if gone_digests:
                removed.append(
                    {
                        "file": file,
                        "scope": scope,
                        "rule": rule,
                        "target": target,
                        "baseline": base_count,
                        "found": found_count,
                        "removed": len(gone_digests),
                        "reason": "call-site-substituted",
                        "site_digests": gone_digests,
                    }
                )

    return violations, removed


def _rule_summary(counts: dict[KeyTuple, int]) -> dict[str, int]:
    by_rule: Counter[str] = Counter()
    for (_file, _scope, rule, _target), count in counts.items():
        by_rule[rule] += count
    return {rule: by_rule[rule] for rule in sorted(RULE_REMEDIATION)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="check against baseline (default)")
    mode.add_argument("--update-baseline", action="store_true", help="write current baseline")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON output")
    args = parser.parse_args(argv)

    findings, errors = collect_findings(ROOT)
    if errors:
        if args.json:
            print(json.dumps({"status": "error", "errors": errors}, indent=2))
        else:
            for err in errors:
                print(err, file=sys.stderr)
        return 1

    found_counts = counts_from_findings(findings)
    if args.update_baseline:
        write_baseline(found_counts, BASELINE)
        summary = _rule_summary(dict(found_counts))
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "updated",
                        "baseline": BASELINE.relative_to(ROOT).as_posix(),
                        "entries": len(found_counts),
                        "total_sites": sum(found_counts.values()),
                        "by_rule": summary,
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"Updated {BASELINE.relative_to(ROOT)} with "
                f"{len(found_counts)} entries ({sum(found_counts.values())} sites): {summary}"
            )
        return 0

    expected = load_baseline(BASELINE)
    violations, removed = evaluate_ratchet(findings, expected)
    by_rule_found = _rule_summary(dict(found_counts))
    by_rule_base = _rule_summary(expected)
    added_total = sum(item["added"] for item in violations)
    removed_total = sum(item["removed"] for item in removed)

    if args.json:
        print(
            json.dumps(
                {
                    "status": "fail" if violations else "ok",
                    "summary": {
                        "baseline_sites": sum(expected.values()),
                        "found_sites": sum(found_counts.values()),
                        "added_sites": added_total,
                        "removed_sites": removed_total,
                        "by_rule_baseline": by_rule_base,
                        "by_rule_found": by_rule_found,
                    },
                    "violations": violations,
                    "removed": removed,
                },
                indent=2,
            )
        )
        return 1 if violations else 0

    if violations:
        for item in violations:
            line = item["lines"][-1] if item["lines"] else 0
            print(
                f"{item['file']}:{line}: [{item['rule']}] {item['target']} "
                f"in {item['scope']} (+{item['added']}, {item['baseline']}->{item['found']}) "
                f"— {item['remediation']}",
                file=sys.stderr,
            )
        print(
            f"Boundary guard FAILED: {added_total} new site(s) across {len(violations)} key(s) "
            f"(removed={removed_total}, found={sum(found_counts.values())}, "
            f"baseline={sum(expected.values())}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"Boundary guard OK: {sum(found_counts.values())} baselined site(s) "
        f"(removed={removed_total}): {by_rule_found}"
    )
    if removed:
        print(
            f"Hint: {removed_total} site(s) removed; run "
            "'python3 scripts/security/boundary_guard.py --update-baseline' to tighten."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
