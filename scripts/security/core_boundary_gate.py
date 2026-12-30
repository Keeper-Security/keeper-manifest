"""Zero-waiver AST boundary gate for migrated 6-pillar core modules.

Pure standard library (zero third-party dependencies). No baselines, no inline
waivers, no ignore pragmas. Fails non-zero if any migrated module outside the
six single-owner boundary modules (and, only when ``--allow-backing`` is passed
explicitly, their owned backing modules) calls raw I/O, exec, YAML, outbound
HTTP, shell export/eval templates, or unsanitized output sinks.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

CORE_BOUNDARY_MODULES: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/core/boundaries/fs.py",
        "src/keeper_manifest/core/boundaries/exec.py",
        "src/keeper_manifest/core/boundaries/env_export.py",
        "src/keeper_manifest/core/boundaries/identity.py",
        "src/keeper_manifest/core/boundaries/net.py",
        "src/keeper_manifest/core/boundaries/output.py",
        "src/keeper_manifest/core/boundaries/untrusted_input.py",
    }
)

BACKING_MODULES: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/core/path_guard.py",
        "src/keeper_manifest/core/safe_subprocess.py",
        "src/keeper_manifest/core/resource_limits.py",
        "src/keeper_manifest/core/safe_text.py",
    }
)

_LEGACY_BOUNDARY_IMPORT_REPLACEMENTS: dict[str, str] = {
    "keeper_manifest.core.env_export": "keeper_manifest.core.boundaries.env_export",
    "keeper_manifest.core.identity": "keeper_manifest.core.boundaries.identity",
}

_LEGACY_SHIM_SELF_PATHS: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/core/env_export.py",
        "src/keeper_manifest/core/identity.py",
    }
)

CORE_PRODUCTION_ROOTS: tuple[str, ...] = (
    "src/keeper_manifest",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server",
    "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch",
)

CORE_COMPLETENESS_EXEMPT: frozenset[str] = (
    CORE_BOUNDARY_MODULES | BACKING_MODULES | _LEGACY_SHIM_SELF_PATHS
)

LEGACY_NON_CORE_ROOTS: tuple[str, ...] = (
    "integrations",
    "scripts/smoke",
)

COMMANDER_IMPORT_OWNER_MODULES: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/providers/_commander_facade.py",
    }
)
COMMANDER_IMPORT_OWNER_PREFIXES: tuple[str, ...] = ("src/keeper_manifest/providers/_gateway/",)

RULE_REMEDIATION: dict[str, str] = {
    "direct-keepercommander-import": (
        "Route keepercommander imports through keeper_manifest.providers._commander_facade "
        "(or src/keeper_manifest/providers/_gateway/)."
    ),
    "direct-legacy-boundary-import": (
        "Import from keeper_manifest.core.boundaries.* instead of legacy helper/shim modules."
    ),
    "raw-file-io": "Route file reads, writes, and metadata ops through core.boundaries.fs.",
    "raw-subprocess-exec": "Route subprocess and executable lookups through core.boundaries.exec.",
    "raw-yaml-parse": "Route YAML parsing through core.boundaries.untrusted_input.",
    "raw-outbound-http": "Route outbound HTTP calls through core.boundaries.net.",
    "raw-env-export": "Route shell export/eval emission through core.boundaries.env_export.",
    "raw-output-sink": "Route terminal, CSV, and Rich output through core.boundaries.output.",
    "forbid-evidence-minting-outside-providers": (
        "Only modules under src/keeper_manifest/providers/ may call issue_provider_evidence(...)."
    ),
    "forbid-first-match-by-name": (
        "Use select_unique_by_key or verify_numeric_id_first instead of first-match next(...) "
        "by name/title/email/label."
    ),
    "forbid-name-keyed-dict-comp": (
        "Use index_unique_by_key or key by canonical native/manifest UID instead of silent "
        "last-write-wins DictComp keyed by mutable name/title/email/alias on IAM collections."
    ),
}

_FORBIDDEN_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "waivers",
        "waiver",
        "ignore",
        "ignored",
        "exempt",
        "exemptions",
        "allowlist",
        "baseline",
    }
)

_RAW_OPEN_SINKS: frozenset[str] = frozenset(
    {"open", "builtins.open", "io.open", "codecs.open", "pathlib.Path.open"}
)
_NON_PATH_OPEN_RECEIVERS: frozenset[str] = frozenset(
    {"tarfile", "zipfile", "gzip", "bz2", "lzma", "shelf", "shelve", "urllib", "webbrowser"}
)
_RAW_PATH_IO_ATTRS: frozenset[str] = frozenset(
    {
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "symlink_to",
        "hardlink_to",
        "unlink",
        "rename",
        "replace",
        "rmdir",
        "mkdir",
        "chmod",
        "touch",
    }
)
_RAW_OS_FS_SINKS: frozenset[str] = frozenset(
    {
        "os.open",
        "os.replace",
        "os.rename",
        "os.unlink",
        "os.remove",
        "os.rmdir",
        "os.removedirs",
        "os.renames",
        "os.truncate",
        "os.symlink",
        "os.link",
        "os.mkdir",
        "os.makedirs",
        "os.chmod",
        "os.fchmod",
        "os.lchmod",
        "os.chown",
        "os.lchown",
    }
)
_RAW_SHUTIL_FS_SINKS: frozenset[str] = frozenset(
    {
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.move",
        "shutil.rmtree",
        "shutil.chown",
        "shutil.unpack_archive",
        "shutil.make_archive",
    }
)
_RAW_OS_EXEC_SINKS: frozenset[str] = frozenset(
    {
        "os.system",
        "os.popen",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "os.posix_spawn",
        "os.posix_spawnp",
        "pty.spawn",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
    }
)
_DYNAMIC_EXEC_MODULES: frozenset[str] = frozenset({"subprocess", "pty"})
_GETATTR_SENSITIVE_MODULES: frozenset[str] = frozenset({"subprocess", "os", "pty", "shutil"})
_GETATTR_SINK_NAMES: frozenset[str] = frozenset(
    {
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "system",
        "popen",
        "spawn",
        "posix_spawn",
        "posix_spawnp",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "which",
        "open",
        "replace",
        "rename",
        "unlink",
        "remove",
        "rmdir",
        "removedirs",
        "renames",
        "truncate",
        "symlink",
        "link",
        "mkdir",
        "makedirs",
        "chmod",
        "fchmod",
        "lchmod",
        "chown",
        "lchown",
        "copy",
        "copy2",
        "copyfile",
        "copytree",
        "move",
        "rmtree",
        "unpack_archive",
        "make_archive",
    }
)
_NAME_MATCH_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "title",
        "email",
        "label",
        "folder_name",
        "team_name",
        "role_name",
        "app_name",
        "node_name",
        "display_name",
        "displayname",
        "username",
        "alias",
        "user_email",
        "policy_name",
    }
)
_IAM_DICT_COMP_COLLECTION_RE = re.compile(
    r"(?:role|team|node|user|group|member|principal|policy|policies|folder|share|grantee|approver|admin|managed_compan|account|enterprise|msp|scim|iam)",
    re.I,
)
_NORM_STR_METHODS: frozenset[str] = frozenset({"lower", "casefold", "strip"})
_YAML_LOAD_SINKS: frozenset[str] = frozenset(
    {
        "yaml.load",
        "yaml.load_all",
        "yaml.safe_load",
        "yaml.safe_load_all",
        "yaml.full_load",
        "yaml.unsafe_load",
    }
)
_HTTP_EXACT_SINKS: frozenset[str] = frozenset(
    {
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "urllib.request.build_opener",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
    }
)
_CSV_SINKS: frozenset[str] = frozenset({"csv.writer", "csv.DictWriter"})
_RICH_TABLE_SINKS: frozenset[str] = frozenset({"rich.table.Table", "rich.Table"})
_CONSOLE_SINKS: frozenset[str] = frozenset({"Console", "rich.console.Console"})
_CLICK_ECHO_SINKS: frozenset[str] = frozenset({"click.echo"})
_SANITIZER_QNAMES: frozenset[str] = frozenset(
    {
        *(
            f"keeper_manifest.core.safe_text.{fn}"
            for fn in ("safe_text", "safe_rich_text", "safe_csv_cell", "safe_value")
        ),
        *(
            f"keeper_manifest.core.boundaries.output.{fn}"
            for fn in (
                "safe_text",
                "safe_rich_text",
                "safe_csv_cell",
                "safe_value",
                "UntrustedText",
            )
        ),
    }
)
_SAFE_RENDER_METHODS: frozenset[str] = frozenset(
    {"to_terminal_line", "to_markdown_span", "to_markdown_fence", "to_slack_mrkdwn"}
)

_EXPORT_ASSIGN_RE = re.compile(
    r"(?m)(?:^|[;\n]|&&|\|\|)\s*(?:#[^\n]*)?\bexport\s+(?:[A-Za-z_][A-Za-z0-9_]*|\{[^{}]*\})\s*="
)
_EXPORT_CONCAT_RE = re.compile(r'"export\s+"\s*\+[^"\n]+\+\s*"="')
_EVAL_CMD_SUBST_RE = re.compile(r"\beval\s+\"?\$\(")


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    scope: str
    rule: str
    target: str
    remediation: str


def _qualified_name(node: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _qualified_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):
        return _qualified_name(node.func, aliases)
    return None


def _docstring_node_ids(tree: ast.Module) -> set[int]:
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
            left_s = left if left is not None else "{expr}"
            right_s = right if right is not None else "{expr}"
            return f"{left_s}{right_s}"
    return None


def _raw_env_export_target(text: str) -> str | None:
    if _EVAL_CMD_SUBST_RE.search(text):
        return "eval-cmd-subst"
    for match in _EXPORT_ASSIGN_RE.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start : match.start()].lstrip()
        if prefix.startswith("#"):
            continue
        return "shell-export-template"
    if _EXPORT_CONCAT_RE.search(text):
        return "shell-export-template"
    return None


def _is_sanitized_expr(node: ast.expr, aliases: dict[str, str]) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.Call):
        qname = _qualified_name(node.func, aliases) or ""
        if qname in _SANITIZER_QNAMES:
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in _SAFE_RENDER_METHODS:
            return True
        return False
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(part, ast.Constant)
            or (isinstance(part, ast.FormattedValue) and _is_sanitized_expr(part.value, aliases))
            for part in node.values
        )
    return False


def _unwrap_str_norm(expr: ast.expr) -> ast.expr:
    while (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr in _NORM_STR_METHODS
        and not expr.args
        and not expr.keywords
    ):
        expr = expr.func.value
    return expr


def _matched_name_key(expr: ast.expr) -> str | None:
    inner = _unwrap_str_norm(expr)
    if isinstance(inner, ast.Attribute) and inner.attr in _NAME_MATCH_KEYS:
        return inner.attr
    if (
        isinstance(inner, ast.Subscript)
        and isinstance(inner.slice, ast.Constant)
        and isinstance(inner.slice.value, str)
        and inner.slice.value in _NAME_MATCH_KEYS
    ):
        return inner.slice.value
    if (
        isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr == "get"
        and inner.args
        and isinstance(inner.args[0], ast.Constant)
        and isinstance(inner.args[0].value, str)
        and inner.args[0].value in _NAME_MATCH_KEYS
    ):
        return inner.args[0].value
    return None


def _is_path_replace_call(node: ast.Call, name: str) -> bool:
    if name == "pathlib.Path.replace":
        return True
    if name == "dataclasses.replace" or not isinstance(node.func, ast.Attribute):
        return False
    if len(node.args) == 1 and not node.keywords:
        return True
    if any(kw.arg == "target" for kw in node.keywords):
        return True
    return False


class _GateVisitor(ast.NodeVisitor):
    def __init__(self, relative_path: str, docstring_ids: set[int]) -> None:
        self.relative_path = relative_path
        self.docstring_ids = docstring_ids
        self.aliases_stack: list[dict[str, str]] = [{}]
        self.func_aliases_stack: list[dict[str, tuple[str, ...]]] = [{}]
        self.console_locals_stack: list[set[str]] = [set()]
        self.scope: list[str] = []
        self._in_string_expr_depth = 0
        self.violations: list[Violation] = []

    @property
    def aliases(self) -> dict[str, str]:
        return self.aliases_stack[-1]

    def _record(self, line: int, rule: str, target: str) -> None:
        self.violations.append(
            Violation(
                file=self.relative_path,
                line=line,
                scope=".".join(self.scope) or "<module>",
                rule=rule,
                target=target,
                remediation=RULE_REMEDIATION[rule],
            )
        )

    def _is_console_local(self, name: str) -> bool:
        return any(name in frame for frame in self.console_locals_stack)

    def _enter_scope(self, name: str, node: ast.AST) -> None:
        self.scope.append(name)
        self.aliases_stack.append(dict(self.aliases_stack[-1]))
        self.func_aliases_stack.append(dict(self.func_aliases_stack[-1]))
        self.console_locals_stack.append(set())
        self.generic_visit(node)
        self.console_locals_stack.pop()
        self.func_aliases_stack.pop()
        self.aliases_stack.pop()
        self.scope.pop()

    def _is_forbidden_exec_target(self, qualified: str) -> bool:
        return (
            qualified.startswith("subprocess.")
            or qualified in _RAW_OS_EXEC_SINKS
            or qualified in {"shutil.which", "eval", "exec", "builtins.eval", "builtins.exec"}
        )

    def _resolve_exec_targets(self, expr: ast.expr) -> tuple[str, ...]:
        if isinstance(expr, ast.BoolOp):
            found: list[str] = []
            for value in expr.values:
                for target in self._resolve_exec_targets(value):
                    if target not in found:
                        found.append(target)
            return tuple(found)
        if isinstance(expr, ast.IfExp):
            found = []
            for branch in (expr.body, expr.orelse):
                for target in self._resolve_exec_targets(branch):
                    if target not in found:
                        found.append(target)
            return tuple(found)
        if isinstance(expr, ast.Name):
            aliased = self.func_aliases_stack[-1].get(expr.id)
            if aliased:
                return aliased
            qname = self.aliases.get(expr.id, expr.id)
            return (qname,) if self._is_forbidden_exec_target(qname) else ()
        if isinstance(expr, ast.Attribute):
            qname = _qualified_name(expr, self.aliases) or ""
            return (qname,) if self._is_forbidden_exec_target(qname) else ()
        return ()

    def _track_func_alias(self, name: str, value: ast.expr) -> None:
        targets = self._resolve_exec_targets(value)
        if targets:
            self.func_aliases_stack[-1][name] = targets
        else:
            self.func_aliases_stack[-1].pop(name, None)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._enter_scope(node.name, node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter_scope(node.name, node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter_scope(node.name, node)

    def _check_keepercommander_import(self, line: int, module: str) -> None:
        if self.relative_path in COMMANDER_IMPORT_OWNER_MODULES or self.relative_path.startswith(
            COMMANDER_IMPORT_OWNER_PREFIXES
        ):
            return
        if module == "keepercommander" or module.startswith("keepercommander."):
            self._record(line, "direct-keepercommander-import", module)

    def _check_legacy_boundary_import(self, line: int, module: str) -> None:
        if (
            self.relative_path in CORE_BOUNDARY_MODULES
            or self.relative_path in _LEGACY_SHIM_SELF_PATHS
        ):
            return
        replacement = _LEGACY_BOUNDARY_IMPORT_REPLACEMENTS.get(module)
        if replacement is not None:
            self._record(
                line,
                "direct-legacy-boundary-import",
                f"{module} (use {replacement})",
            )

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            self._check_keepercommander_import(node.lineno, item.name)
            self._check_legacy_boundary_import(node.lineno, item.name)
            if item.asname:
                self.aliases[item.asname] = item.name
            else:
                top = item.name.split(".", 1)[0]
                self.aliases[top] = top

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        self._check_keepercommander_import(node.lineno, module)
        self._check_legacy_boundary_import(node.lineno, module)
        for item in node.names:
            if item.name == "*":
                continue
            self.aliases[item.asname or item.name] = f"{module}.{item.name}".strip(".")
            if module == "keeper_manifest.core":
                self._check_legacy_boundary_import(node.lineno, f"{module}.{item.name}")

    def visit_Assign(self, node: ast.Assign) -> None:
        is_console = (
            isinstance(node.value, ast.Call)
            and (_qualified_name(node.value.func, self.aliases) or "") in _CONSOLE_SINKS
        )
        for target in node.targets:
            if isinstance(target, ast.Name):
                if is_console:
                    self.console_locals_stack[-1].add(target.id)
                else:
                    self.console_locals_stack[-1].discard(target.id)
                self._track_func_alias(target.id, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and isinstance(node.target, ast.Name):
            is_console = (
                isinstance(node.value, ast.Call)
                and (_qualified_name(node.value.func, self.aliases) or "") in _CONSOLE_SINKS
            )
            if is_console:
                self.console_locals_stack[-1].add(node.target.id)
            else:
                self.console_locals_stack[-1].discard(node.target.id)
            self._track_func_alias(node.target.id, node.value)
        self.generic_visit(node)

    def _check_env_export_text(self, line: int, text: str) -> None:
        if self._in_string_expr_depth > 0:
            return
        target = _raw_env_export_target(text)
        if target is not None:
            self._record(line, "raw-env-export", target)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        flattened = _flatten_string_expr(node)
        if flattened is not None:
            self._check_env_export_text(node.lineno, flattened)
        self._in_string_expr_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._in_string_expr_depth -= 1

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add) and self._in_string_expr_depth == 0:
            flattened = _flatten_string_expr(node)
            if flattened is not None:
                self._check_env_export_text(node.lineno, flattened)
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
            self._check_env_export_text(node.lineno, node.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _qualified_name(node.func, self.aliases) or ""
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        self._check_raw_file_io(node, name, attr)
        self._check_raw_subprocess(node, name)
        self._check_dynamic_keepercommander_import(node, name)
        self._check_raw_yaml(node, name)
        self._check_raw_http(node, name)
        self._check_raw_output_sink(node, name, attr)
        self._check_evidence_minting(node, name)
        self._check_first_match_by_name(node, name)

        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        key = _matched_name_key(node.key)
        if key is not None and any(
            _IAM_DICT_COMP_COLLECTION_RE.search(ast.unparse(gen.iter)) for gen in node.generators
        ):
            self._record(
                node.lineno,
                "forbid-name-keyed-dict-comp",
                f"{{{key}: ... for ...}}",
            )
        self.generic_visit(node)

    def _check_dynamic_keepercommander_import(self, node: ast.Call, name: str) -> None:
        if name not in {"importlib.import_module", "__import__", "builtins.__import__"}:
            return
        target_arg: ast.expr | None = node.args[0] if node.args else None
        package_arg: ast.expr | None = node.args[1] if len(node.args) >= 2 else None
        if name == "importlib.import_module":
            for kw in node.keywords:
                if kw.arg == "name" and target_arg is None:
                    target_arg = kw.value
                elif kw.arg == "package" and package_arg is None:
                    package_arg = kw.value
        if isinstance(target_arg, ast.Constant) and isinstance(target_arg.value, str):
            self._check_keepercommander_import(node.lineno, target_arg.value)
        if isinstance(package_arg, ast.Constant) and isinstance(package_arg.value, str):
            self._check_keepercommander_import(node.lineno, package_arg.value)

    def _check_first_match_by_name(self, node: ast.Call, name: str) -> None:
        if name not in {"next", "builtins.next"} or not node.args:
            return
        gen = node.args[0]
        if not isinstance(gen, ast.GeneratorExp):
            return
        for comp in gen.generators:
            for if_expr in comp.ifs:
                for sub in ast.walk(if_expr):
                    if isinstance(sub, ast.Compare) and any(
                        isinstance(op, ast.Eq) for op in sub.ops
                    ):
                        sides = (sub.left, *sub.comparators)
                        for side in sides:
                            key = _matched_name_key(side)
                            if key is not None:
                                self._record(
                                    node.lineno,
                                    "forbid-first-match-by-name",
                                    f"next(... if {key} == ...)",
                                )
                                return

    def _check_evidence_minting(self, node: ast.Call, name: str) -> None:
        if self.relative_path.startswith("src/keeper_manifest/providers/"):
            return
        if name == "issue_provider_evidence" or name.endswith(".issue_provider_evidence"):
            self._record(
                node.lineno,
                "forbid-evidence-minting-outside-providers",
                name,
            )

    def _check_raw_file_io(self, node: ast.Call, name: str, attr: str) -> None:
        if name.startswith("keeper_manifest.core.boundaries.fs."):
            return
        if name in _RAW_OS_FS_SINKS:
            self._record(node.lineno, "raw-file-io", name)
            return
        if name.startswith("shutil.copy") or name in _RAW_SHUTIL_FS_SINKS:
            self._record(node.lineno, "raw-file-io", name)
            return
        if attr in _RAW_PATH_IO_ATTRS and isinstance(node.func, ast.Attribute):
            if attr == "replace" and not _is_path_replace_call(node, name):
                return
            target = name if name.startswith("pathlib.Path.") else f"Path.{attr}"
            self._record(node.lineno, "raw-file-io", target)
            return
        if name in _RAW_OPEN_SINKS:
            self._record(node.lineno, "raw-file-io", name)
            return
        if attr == "open" and isinstance(node.func, ast.Attribute):
            top = name.split(".", 1)[0]
            if top not in _NON_PATH_OPEN_RECEIVERS:
                self._record(node.lineno, "raw-file-io", "Path.open")

    def _check_raw_subprocess(self, node: ast.Call, name: str) -> None:
        if name.startswith("subprocess.") or name in _RAW_OS_EXEC_SINKS or name == "shutil.which":
            self._record(node.lineno, "raw-subprocess-exec", name)
            return
        if isinstance(node.func, ast.Name):
            aliased_targets = self.func_aliases_stack[-1].get(node.func.id)
            if aliased_targets:
                self._record(
                    node.lineno, "raw-subprocess-exec", f"{node.func.id} -> {aliased_targets[0]}"
                )
                return
            if node.func.id in {"eval", "exec"}:
                self._record(node.lineno, "raw-subprocess-exec", node.func.id)
                return
        if name in {"builtins.eval", "builtins.exec"}:
            self._record(node.lineno, "raw-subprocess-exec", name)
            return
        if name in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            mod = _qualified_name(node.args[0], self.aliases) or ""
            if mod in _GETATTR_SENSITIVE_MODULES:
                attr_arg = node.args[1]
                if isinstance(attr_arg, ast.Constant):
                    if isinstance(attr_arg.value, str) and attr_arg.value in _GETATTR_SINK_NAMES:
                        self._record(
                            node.lineno,
                            "raw-subprocess-exec",
                            f"getattr({mod}, {attr_arg.value!r})",
                        )
                else:
                    self._record(node.lineno, "raw-subprocess-exec", f"getattr({mod}, <dynamic>)")
            return
        if (
            name in {"importlib.import_module", "__import__", "builtins.__import__"}
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value in _DYNAMIC_EXEC_MODULES
        ):
            self._record(node.lineno, "raw-subprocess-exec", f"{name}({node.args[0].value!r})")

    def _check_raw_yaml(self, node: ast.Call, name: str) -> None:
        if name in _YAML_LOAD_SINKS:
            self._record(node.lineno, "raw-yaml-parse", name)

    def _check_raw_http(self, node: ast.Call, name: str) -> None:
        if name in _HTTP_EXACT_SINKS or name.startswith(("requests.", "httpx.")):
            self._record(node.lineno, "raw-outbound-http", name)

    def _check_raw_output_sink(self, node: ast.Call, name: str, attr: str) -> None:
        if name in _CSV_SINKS:
            self._record(node.lineno, "raw-output-sink", name)
            return
        if name in _RICH_TABLE_SINKS:
            self._record(node.lineno, "raw-output-sink", name)
            return
        if (
            attr == "print"
            and isinstance(node.func, ast.Attribute)
            and self._is_console_print_call(node.func.value)
        ):
            if any(not _is_sanitized_expr(arg, self.aliases) for arg in node.args):
                self._record(node.lineno, "raw-output-sink", "Console.print")
            return
        if name in _CLICK_ECHO_SINKS:
            first = node.args[0] if node.args else None
            if first is None:
                first = next((kw.value for kw in node.keywords if kw.arg == "message"), None)
            if first is not None and not _is_sanitized_expr(first, self.aliases):
                self._record(node.lineno, "raw-output-sink", "click.echo(dynamic)")

    def _is_console_print_call(self, receiver: ast.expr) -> bool:
        if isinstance(receiver, ast.Name):
            return (
                self._is_console_local(receiver.id)
                or receiver.id == "console"
                or receiver.id.endswith("_console")
            )
        if isinstance(receiver, ast.Call):
            return (_qualified_name(receiver.func, self.aliases) or "") in _CONSOLE_SINKS
        if isinstance(receiver, ast.Attribute):
            return receiver.attr == "console" or receiver.attr.endswith("_console")
        return False


def scan_source(source: str, relative_path: str) -> list[Violation]:
    """Scan a single Python source string with zero waivers."""
    tree = ast.parse(source, filename=relative_path)
    visitor = _GateVisitor(
        relative_path=relative_path,
        docstring_ids=_docstring_node_ids(tree),
    )
    visitor.visit(tree)
    return visitor.violations


def _exempt_set(*, allow_backing: bool) -> frozenset[str]:
    if allow_backing:
        return CORE_BOUNDARY_MODULES | BACKING_MODULES
    return CORE_BOUNDARY_MODULES


def _load_manifest_modules(manifest_path: Path) -> list[str]:
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        if not all(isinstance(item, str) and item.strip() for item in payload):
            raise ValueError("manifest JSON list must contain non-empty string module paths")
        return list(payload)
    if isinstance(payload, dict):
        forbidden = sorted(_FORBIDDEN_MANIFEST_KEYS.intersection(payload))
        if forbidden:
            raise ValueError(
                f"zero-waiver gate rejects forbidden manifest key(s): {', '.join(forbidden)}"
            )
        modules = payload.get("modules")
        if not isinstance(modules, list) or not all(
            isinstance(item, str) and item.strip() for item in modules
        ):
            raise ValueError("manifest JSON object must define a string list 'modules'")
        return list(modules)
    raise ValueError("manifest JSON must be a list of paths or an object with 'modules'")


def _resolve_module_files(
    root: Path, raw_modules: list[str]
) -> tuple[list[tuple[str, Path]], list[str]]:
    resolved_root = root.resolve()
    files: list[tuple[str, Path]] = []
    errors: list[str] = []
    seen: set[str] = set()
    for raw in raw_modules:
        candidate = Path(raw)
        if candidate.is_absolute():
            errors.append(f"{raw}: module path must be relative to --root")
            continue
        joined = root / candidate
        if joined.is_symlink():
            errors.append(f"{raw}: refusing symlinked module path")
            continue
        try:
            target = joined.resolve(strict=True)
            rel = target.relative_to(resolved_root).as_posix()
        except FileNotFoundError:
            errors.append(f"{raw}: module path does not exist under {root}")
            continue
        except ValueError:
            errors.append(f"{raw}: module path escapes --root")
            continue
        if target.is_dir():
            py_files = sorted(
                path for path in target.rglob("*.py") if "__pycache__" not in path.parts
            )
            for py_path in py_files:
                if py_path.is_symlink():
                    errors.append(
                        f"{py_path.relative_to(resolved_root).as_posix()}: refusing symlinked file"
                    )
                    continue
                sub_rel = py_path.relative_to(resolved_root).as_posix()
                if sub_rel not in seen:
                    seen.add(sub_rel)
                    files.append((sub_rel, py_path))
        elif target.suffix == ".py":
            if rel not in seen:
                seen.add(rel)
                files.append((rel, target))
        else:
            errors.append(f"{raw}: expected a Python file or directory")
    return sorted(files, key=lambda pair: pair[0]), errors


def _resolve_baseline_modules(
    root: Path, raw_modules: list[str]
) -> tuple[set[str], set[str], list[str]]:
    """Expand monotonic coverage baseline entries into repo-relative module paths.

    Returns ``(present_files, missing_entries, errors)``.
    """
    resolved_root = root.resolve()
    present: set[str] = set()
    missing: set[str] = set()
    errors: list[str] = []
    for raw in raw_modules:
        candidate = Path(raw)
        if candidate.is_absolute():
            errors.append(f"baseline {raw}: module path must be relative to --root")
            continue
        joined = root / candidate
        if joined.is_symlink():
            errors.append(f"baseline {raw}: refusing symlinked module path")
            continue
        try:
            target = joined.resolve(strict=True)
            rel = target.relative_to(resolved_root).as_posix()
        except FileNotFoundError:
            if candidate.suffix != ".py":
                errors.append(
                    f"baseline {raw}: expected an explicit .py file path "
                    "(directory or non-Python entry rejected)"
                )
            else:
                missing.add(candidate.as_posix())
            continue
        except ValueError:
            errors.append(f"baseline {raw}: module path escapes --root")
            continue
        if target.is_dir():
            errors.append(
                f"baseline {raw}: directory entries are not allowed; list explicit .py file paths"
            )
        elif target.suffix == ".py":
            present.add(rel)
        else:
            errors.append(f"baseline {raw}: expected an explicit .py file path")
    return present, missing, errors


def check_coverage_baseline(
    root: Path,
    covered_modules: list[str],
    baseline_modules: list[str],
) -> tuple[list[str], int, list[str]]:
    """Enforce monotonic coverage against *baseline_modules*.

    Returns ``(missing_from_coverage, baseline_count, errors)``.
    """
    present_baseline, missing_on_disk, errors = _resolve_baseline_modules(root, baseline_modules)
    covered_set = set(covered_modules)
    dropped: list[str] = []
    for rel in sorted(present_baseline):
        if rel not in covered_set:
            dropped.append(rel)
            errors.append(
                f"coverage regression: baselined module '{rel}' dropped from gate coverage "
                "(still exists on disk)"
            )
    for rel in sorted(missing_on_disk):
        if rel not in covered_set:
            dropped.append(rel)
            errors.append(
                f"coverage regression: baselined module '{rel}' missing from gate coverage "
                "(missing or renamed on disk; update reviewed baseline explicitly)"
            )
    return dropped, len(present_baseline) + len(missing_on_disk), errors


def check_core_roots_completeness(
    root: Path,
    covered_modules: list[str],
    *,
    core_roots: tuple[str, ...] = CORE_PRODUCTION_ROOTS,
) -> tuple[list[str], list[str], list[str]]:
    """Verify every ``.py`` file under *core_roots* is covered or explicitly owner-exempt.

    Returns ``(unlisted_modules, checked_roots, errors)``.
    """
    resolved_root = root.resolve()
    covered_set = set(covered_modules)
    checked_roots: list[str] = []
    unlisted: list[str] = []
    errors: list[str] = []
    for rel_root in core_roots:
        root_dir = root / rel_root
        if not root_dir.is_dir():
            continue
        checked_roots.append(rel_root)
        for py_path in sorted(root_dir.rglob("*.py")):
            if "__pycache__" in py_path.parts:
                continue
            if py_path.is_symlink():
                errors.append(
                    f"{py_path.relative_to(root).as_posix()}: refusing symlinked file in core root"
                )
                continue
            try:
                rel = py_path.resolve(strict=True).relative_to(resolved_root).as_posix()
            except ValueError:
                errors.append(f"{py_path}: module path escapes --root")
                continue
            if rel in covered_set or rel in CORE_COMPLETENESS_EXEMPT:
                continue
            unlisted.append(rel)
            errors.append(
                f"unlisted core module (C238/R-GATE-01): '{rel}' is under '{rel_root}' "
                "but missing from migrated_modules.json and explicit owner exemptions"
            )
    return sorted(unlisted), checked_roots, errors


def check_legacy_non_core_policy(
    root: Path,
    policy_path: Path,
) -> tuple[list[str], list[Violation]]:
    """Fail closed on any new violation or increased count under reviewed legacy roots."""
    payload = json.loads(policy_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("policy") != "legacy_not_migrated":
        raise ValueError("legacy policy JSON must be an object with policy='legacy_not_migrated'")
    roots = payload.get("roots")
    entries = payload.get("entries")
    if not isinstance(roots, list) or not all(isinstance(r, str) and r.strip() for r in roots):
        raise ValueError("legacy policy JSON must define a string list 'roots'")
    if not isinstance(entries, list):
        raise ValueError("legacy policy JSON must define a list 'entries'")

    allowed: Counter[tuple[str, str, str]] = Counter()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("legacy policy entry must be an object")
        rel = entry.get("file")
        rule = entry.get("rule")
        target = entry.get("target")
        count = entry.get("max_count")
        if (
            not isinstance(rel, str)
            or not isinstance(rule, str)
            or not isinstance(target, str)
            or not isinstance(count, int)
            or isinstance(count, bool)
            or count < 0
        ):
            raise ValueError(f"invalid legacy policy entry: {entry!r}")
        allowed[(rel, rule, target)] += count

    files, errors = _resolve_module_files(root, list(roots))
    actual: Counter[tuple[str, str, str]] = Counter()
    new_violations: list[Violation] = []
    seen_by_key: dict[tuple[str, str, str], list[Violation]] = {}
    for rel, path in files:
        try:
            source = path.read_text(encoding="utf-8")
            for viol in scan_source(source, rel):
                key = (viol.file, viol.rule, viol.target)
                actual[key] += 1
                seen_by_key.setdefault(key, []).append(viol)
        except (OSError, SyntaxError) as exc:
            errors.append(f"{rel}: {exc}")

    for key in sorted(actual):
        delta = actual[key] - allowed.get(key, 0)
        if delta > 0:
            rel, rule, target = key
            errors.append(
                f"legacy policy regression: '{rel}' has {actual[key]} [{rule}] {target} "
                f"(reviewed max_count={allowed.get(key, 0)})"
            )
            new_violations.extend(seen_by_key[key][-delta:])
    return errors, new_violations


def run_gate(
    root: Path,
    raw_modules: list[str],
    *,
    allow_backing: bool = False,
    min_coverage_modules: list[str] | None = None,
    enforce_core_roots: bool = False,
) -> dict[str, Any]:
    """Run the zero-waiver boundary gate across *raw_modules* under *root*."""
    files, errors = _resolve_module_files(root, raw_modules)
    exempt = _exempt_set(allow_backing=allow_backing)
    checked_modules: list[str] = []
    exempt_modules: list[str] = []
    violations: list[Violation] = []

    for rel, path in files:
        if rel in exempt:
            exempt_modules.append(rel)
            continue
        checked_modules.append(rel)
        try:
            source = path.read_text(encoding="utf-8")
            violations.extend(scan_source(source, rel))
        except (OSError, SyntaxError) as exc:
            errors.append(f"{rel}: {exc}")

    covered = sorted(set(checked_modules) | set(exempt_modules))
    coverage_missing: list[str] = []
    coverage_baseline_count: int | None = None
    if min_coverage_modules is not None:
        coverage_missing, coverage_baseline_count, cov_errors = check_coverage_baseline(
            root, covered, min_coverage_modules
        )
        errors.extend(cov_errors)

    unlisted_core_modules: list[str] = []
    core_roots_checked: list[str] = []
    if enforce_core_roots:
        unlisted_core_modules, core_roots_checked, root_errors = check_core_roots_completeness(
            root, covered
        )
        errors.extend(root_errors)

    violations.sort(key=lambda item: (item.file, item.line, item.scope, item.rule, item.target))
    counts = Counter(item.rule for item in violations)
    by_rule = {rule: counts[rule] for rule in sorted(RULE_REMEDIATION)}

    if errors:
        status = "error"
    elif violations:
        status = "fail"
    else:
        status = "ok"

    report: dict[str, Any] = {
        "status": status,
        "zero_waivers": True,
        "allow_backing": allow_backing,
        "root": root.as_posix(),
        "checked_modules": checked_modules,
        "exempt_modules": exempt_modules,
        "violation_count": len(violations),
        "by_rule": by_rule,
        "violations": [asdict(item) for item in violations],
        "errors": errors,
    }
    if coverage_baseline_count is not None:
        report["coverage_baseline_count"] = coverage_baseline_count
        report["coverage_missing"] = coverage_missing
    if enforce_core_roots:
        report["core_roots_checked"] = core_roots_checked
        report["unlisted_core_modules"] = unlisted_core_modules
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root directory")
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--modules",
        nargs="+",
        help="repo-relative Python module file(s) or directory(ies) to enforce",
    )
    source_group.add_argument(
        "--manifest",
        type=Path,
        help="JSON file listing migrated module paths (list or {'modules': [...]})",
    )
    parser.add_argument(
        "--allow-backing",
        action="store_true",
        help="explicitly exempt the single-owner backing modules alongside core/boundaries/*.py",
    )
    parser.add_argument(
        "--min-coverage-baseline",
        type=Path,
        default=None,
        help=(
            "JSON file listing the monotonic minimum migrated module set "
            "(list or {'modules': [...]}); fails non-zero if any baselined module is dropped"
        ),
    )
    parser.add_argument(
        "--enforce-core-roots",
        action="store_true",
        help=(
            "require every .py file under CORE_PRODUCTION_ROOTS to be covered or explicitly "
            "owner-exempt (auto-enabled for --manifest when all 3 core roots exist)"
        ),
    )
    parser.add_argument(
        "--legacy-policy",
        type=Path,
        default=None,
        help=(
            "optional reviewed legacy_not_migrated JSON policy for integrations/ and "
            "scripts/smoke/ (fails closed on any new file or increased violation count)"
        ),
    )
    parser.add_argument(
        "--print-summary",
        action="store_true",
        help="emit machine-readable JSON summary to stdout",
    )
    args = parser.parse_args(argv)

    try:
        raw_modules = (
            _load_manifest_modules(args.manifest)
            if args.manifest is not None
            else list(args.modules)
        )
        min_coverage_modules = (
            _load_manifest_modules(args.min_coverage_baseline)
            if args.min_coverage_baseline is not None
            else None
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        if args.print_summary:
            print(
                json.dumps(
                    {
                        "status": "error",
                        "zero_waivers": True,
                        "errors": [str(exc)],
                    },
                    indent=2,
                )
            )
        else:
            print(f"core_boundary_gate ERROR: {exc}", file=sys.stderr)
        return 1

    if not raw_modules:
        msg = "at least one migrated module path is required"
        if args.print_summary:
            print(json.dumps({"status": "error", "zero_waivers": True, "errors": [msg]}, indent=2))
        else:
            print(f"core_boundary_gate ERROR: {msg}", file=sys.stderr)
        return 1

    if min_coverage_modules is not None and not min_coverage_modules:
        msg = "monotonic coverage baseline must list at least one module path"
        if args.print_summary:
            print(json.dumps({"status": "error", "zero_waivers": True, "errors": [msg]}, indent=2))
        else:
            print(f"core_boundary_gate ERROR: {msg}", file=sys.stderr)
        return 1

    auto_enforce_roots = args.manifest is not None and all(
        (args.root / rel_root).is_dir() for rel_root in CORE_PRODUCTION_ROOTS
    )
    report = run_gate(
        args.root,
        raw_modules,
        allow_backing=args.allow_backing,
        min_coverage_modules=min_coverage_modules,
        enforce_core_roots=args.enforce_core_roots or auto_enforce_roots,
    )
    if args.legacy_policy is not None:
        try:
            legacy_errors, legacy_new = check_legacy_non_core_policy(args.root, args.legacy_policy)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            legacy_errors, legacy_new = [f"legacy policy error: {exc}"], []
        if legacy_errors:
            report["errors"].extend(legacy_errors)
            report["legacy_policy_violations"] = [asdict(item) for item in legacy_new]
            report["status"] = "error"
        else:
            report["legacy_policy_status"] = "ok"
    if args.print_summary:
        print(json.dumps(report, indent=2))
    else:
        for err in report["errors"]:
            print(f"core_boundary_gate ERROR: {err}", file=sys.stderr)
        for item in report["violations"]:
            print(
                f"{item['file']}:{item['line']}: [{item['rule']}] {item['target']} "
                f"in {item['scope']} — {item['remediation']}",
                file=sys.stderr,
            )
        if report["status"] == "ok":
            print(
                f"core_boundary_gate OK: {len(report['checked_modules'])} module(s) clean, "
                f"{len(report['exempt_modules'])} owner module(s) exempt, 0 violations."
            )
        else:
            print(
                f"core_boundary_gate FAILED: {report['violation_count']} violation(s), "
                f"{len(report['errors'])} error(s).",
                file=sys.stderr,
            )
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
