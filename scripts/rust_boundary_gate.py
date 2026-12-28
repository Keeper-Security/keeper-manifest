#!/usr/bin/env python3
"""Pure-stdlib Rust workspace trust-boundary gate for keeper-manifest-rs.

Enforces the full transitive Cargo dependency and local-path effect graph:
1. Dependency isolation for `km-mcp` and `km-mock`:
   - Runs `cargo metadata --format-version 1 --locked` (NO `--no-deps`) when
     `cargo` and `Cargo.lock` are available (falling back to TOML discovery with
     recursive local `path` traversal only for synthetic workspaces without
     `Cargo.lock` or when explicitly requested).
   - Walks `resolve.nodes` transitively across normal and build dependencies
     (keyed internally by Cargo package ID, never package alias) and rejects ANY
     forbidden Keeper SDK/core/API/crypto package reachable through direct,
     renamed, workspace-inherited, OR excluded/third_party local `path` wrapper
     crates.
   - Fails closed on out-of-root local `path` crates, empty workspaces, missing
     required crates, missing `resolve.nodes`, or unresolved `workspace = true`
     dependencies.
2. Audits ALL reachable in-repo/local-path production crate sources (`src/**/*.rs`)
   — including excluded non-workspace local `path` wrapper crates — for raw
   `std::process::Command` / `tokio::process::Command` / `Command::new`, raw
   `std::fs` / `tokio::fs`, and platform-specific `std::os::*::fs` /
   `tokio::os::*::fs` sinks while preserving an explicit allowlist of read-only
   extension traits (`PermissionsExt`, `MetadataExt`, `FileTypeExt`). Only
   genuine workspace members in `ALLOWED_IO_CRATES` are exempted from raw-sink
   auditing; excluded local path crates cannot spoof an exempted name.
3. Flags any reachable local `path` crate with an unreviewed `build.rs`
   (`custom-build` target) or `proc-macro = true` target (empty default
   allowlist).
4. Runs `CLIPPY_CONF_DIR=<repo_root> cargo +<toolchain> clippy --manifest-path
   <local_path_crate>/Cargo.toml --all-targets -- -D warnings` against every
   reachable non-workspace local `path` crate (closing Codex 438 probe #2 / 440
   line 15 at the compiler layer as well as the graph/source layer).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import deque
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

FORBIDDEN_MCP_CRATES: Tuple[str, ...] = (
    "km-provider",
    "keeper-sdk",
    "keeper-core",
    "keeper-api",
    "keeper-crypto",
)

FORBIDDEN_MOCK_CRATES: Tuple[str, ...] = (
    "km-provider",
    "keeper-sdk",
    "keeper-core",
    "keeper-api",
    "keeper-crypto",
    "reqwest",
    "tokio",
)

REQUIRED_WORKSPACE_CRATES: Tuple[str, ...] = ("km-mcp", "km-mock")

# Only genuine workspace members in this set may contain raw FS/command helpers.
# Excluded non-workspace local path crates can NEVER claim this exemption.
ALLOWED_IO_CRATES: FrozenSet[str] = frozenset({"km-schema", "km-core"})

# Default allowlists for build scripts / proc-macros in reachable local crates.
# Empty by default so any new build.rs or proc-macro fails closed pending review.
ALLOWED_LOCAL_BUILD_RS: FrozenSet[str] = frozenset()
ALLOWED_LOCAL_PROC_MACRO: FrozenSet[str] = frozenset()

DEFAULT_CLIPPY_TOOLCHAIN = "1.93"

# Honest parity status against shared security check families.
ENFORCED_FAMILIES: Tuple[str, ...] = ("F05", "F06", "F11", "F13")
NOT_ENFORCED_FAMILIES: Tuple[str, ...] = ("F02", "F07", "F08", "F10", "F16", "F24")

# Explicit filesystem / process sink inventory. New entries require review.
RAW_COMMAND_TYPES: Tuple[str, ...] = (
    "std::process::Command",
    "tokio::process::Command",
)
RAW_FS_MODULES: Tuple[str, ...] = (
    "std::fs",
    "tokio::fs",
)
PLATFORM_FS_MODULES: FrozenSet[str] = frozenset(
    {
        "unix",
        "windows",
        "linux",
        "macos",
        "android",
        "freebsd",
        "netbsd",
        "openbsd",
        "dragonfly",
        "ios",
        "wasi",
    }
)
PLATFORM_FS_SINK_FUNCS: FrozenSet[str] = frozenset(
    {
        "symlink",
        "symlink_file",
        "symlink_dir",
        "junction_point",
        "chroot",
        "chown",
        "fchown",
        "lchown",
    }
)
ALLOWED_PLATFORM_FS_TRAITS: FrozenSet[str] = frozenset(
    {
        "PermissionsExt",
        "MetadataExt",
        "FileTypeExt",
    }
)

RAW_COMMAND_RE = re.compile(
    r"(?:\b(?:std|tokio)\s*::\s*process\s*::\s*Command\b)"
    r"|\bprocess\s*::\s*Command\b"
    r"|\bCommand\s*::\s*new\b"
)
FS_MOD_CALL_RE = re.compile(
    r"(?:(?P<prev>(?:r#)?[A-Za-z_][A-Za-z0-9_]*)\s*::\s*)?"
    r"\bfs\s*::(?:\s*(?P<item>(?:r#)?[A-Za-z_][A-Za-z0-9_]*))?"
)
PLATFORM_FS_DIRECT_RE = re.compile(
    r"(?<![.\w:])(?:std|tokio)\s*::\s*os\s*::\s*(?:r#)?[A-Za-z_][A-Za-z0-9_]*"
    r"\s*::\s*fs\s*::(?:\s*(?P<item>(?:r#)?[A-Za-z_][A-Za-z0-9_]*))?"
)
PLATFORM_FS_USE_PATH_RE = re.compile(
    r"^(?:std|tokio)::os::(?P<plat>[^:]+)::fs(?:::(?P<rest>.+))?$"
)
OS_PLAT_USE_PATH_RE = re.compile(r"^(?:std|tokio)::os::(?P<plat>[^:]+)$")
CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
USE_KW_RE = re.compile(r"(?<![.\w:])use\b")
IDENT_RE = re.compile(r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
TOKEN_RE = re.compile(r"::|[{},;*]|(?:r#)?[A-Za-z_][A-Za-z0-9_]*")


def _strip_raw_ident(name: str) -> str:
    return name[2:] if name.startswith("r#") else name


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def _is_ident_cont(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _blank_preserving_newlines(text: str) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in text)


def load_toml(path: Path) -> Dict[str, object]:
    if tomllib is None:
        raise RuntimeError(
            "Python 3.11+ stdlib `tomllib` is required for TOML manifest discovery"
        )
    text = path.read_text(encoding="utf-8")
    return tomllib.loads(text)


def _rel_or_abs(path: Path, root_resolved: Path) -> str:
    try:
        return str(path.resolve().relative_to(root_resolved))
    except ValueError:
        return str(path.resolve())


def _safe_crate_slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _collect_section_deps(
    tbl: object,
    out: Set[str],
    local_paths: Optional[Set[Path]] = None,
    *,
    manifest_dir: Optional[Path] = None,
    root_resolved: Optional[Path] = None,
    workspace_deps: Optional[Dict[str, object]] = None,
    errors: Optional[List[str]] = None,
    crate_name: str = "",
) -> None:
    if not isinstance(tbl, dict):
        return
    label = crate_name or "<crate>"

    def _record_path(raw_path: object, dep_label: str, base_dir: Optional[Path]) -> None:
        if local_paths is None or base_dir is None or not isinstance(raw_path, str):
            return
        p_raw = raw_path.strip()
        if not p_raw:
            return
        cand = (base_dir / p_raw).resolve()
        if root_resolved is not None:
            try:
                cand.relative_to(root_resolved)
            except ValueError:
                if errors is not None:
                    errors.append(
                        f"{label}: local path dependency '{dep_label}' escapes repo root: '{cand}'"
                    )
                return
        local_paths.add(cand)

    for key, val in tbl.items():
        if isinstance(val, dict):
            pkg = val.get("package")
            is_ws = val.get("workspace") is True
            if is_ws:
                if isinstance(pkg, str) and pkg.strip():
                    if errors is not None:
                        errors.append(
                            f"{label}: dependency '{key}' combines workspace=true with package='{pkg.strip()}'"
                        )
                    out.add(pkg.strip())
                if workspace_deps is None or key not in workspace_deps:
                    if errors is not None:
                        errors.append(f"{label}: unresolved workspace dependency '{key}'")
                    continue
                ws_val = workspace_deps[key]
                if isinstance(ws_val, dict):
                    ws_pkg = ws_val.get("package")
                    if "path" in ws_val and root_resolved is not None:
                        _record_path(ws_val.get("path"), str(key), root_resolved)
                    if isinstance(ws_pkg, str) and ws_pkg.strip():
                        out.add(ws_pkg.strip())
                        continue
                out.add(str(key))
                continue
            if "path" in val:
                _record_path(val.get("path"), str(key), manifest_dir)
            if isinstance(pkg, str) and pkg.strip():
                out.add(pkg.strip())
                continue
        out.add(str(key))


def extract_deps(
    manifest: Dict[str, object],
    *,
    manifest_dir: Optional[Path] = None,
    root_resolved: Optional[Path] = None,
    workspace_deps: Optional[Dict[str, object]] = None,
    errors: Optional[List[str]] = None,
    crate_name: str = "",
) -> List[str]:
    deps: Set[str] = set()
    _extract_deps_and_paths(
        manifest,
        deps,
        None,
        manifest_dir=manifest_dir,
        root_resolved=root_resolved,
        workspace_deps=workspace_deps,
        errors=errors,
        crate_name=crate_name,
    )
    return sorted(deps)


def _extract_deps_and_paths(
    manifest: Dict[str, object],
    deps: Set[str],
    local_paths: Optional[Set[Path]],
    *,
    manifest_dir: Optional[Path] = None,
    root_resolved: Optional[Path] = None,
    workspace_deps: Optional[Dict[str, object]] = None,
    errors: Optional[List[str]] = None,
    crate_name: str = "",
) -> None:
    for section in ("dependencies", "build-dependencies"):
        _collect_section_deps(
            manifest.get(section),
            deps,
            local_paths,
            manifest_dir=manifest_dir,
            root_resolved=root_resolved,
            workspace_deps=workspace_deps,
            errors=errors,
            crate_name=crate_name,
        )
    target_tbl = manifest.get("target")
    if isinstance(target_tbl, dict):
        for target_cfg in target_tbl.values():
            if isinstance(target_cfg, dict):
                for section in ("dependencies", "build-dependencies"):
                    _collect_section_deps(
                        target_cfg.get(section),
                        deps,
                        local_paths,
                        manifest_dir=manifest_dir,
                        root_resolved=root_resolved,
                        workspace_deps=workspace_deps,
                        errors=errors,
                        crate_name=crate_name,
                    )


def _expand_cargo_glob(repo_root: Path, pattern: str) -> Tuple[List[Path], List[str]]:
    """Safely expand a Cargo workspace member/exclude path or glob inside `repo_root`."""
    errors: List[str] = []
    root_resolved = repo_root.resolve()
    raw = str(pattern).strip()
    if not raw:
        return [], ["empty workspace member/exclude pattern"]
    if Path(raw).is_absolute():
        return [], [f"absolute workspace pattern not allowed: '{raw}'"]
    norm = raw.replace("\\", "/").rstrip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm:
        return [root_resolved], []
    if ".." in Path(norm).parts:
        return [], [f"parent-traversal workspace pattern not allowed: '{raw}'"]

    is_glob = any(ch in norm for ch in "*?[")
    candidates = sorted(repo_root.glob(norm)) if is_glob else [repo_root / norm]
    matched: List[Path] = []
    seen: Set[Path] = set()
    for cand in candidates:
        resolved = cand.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            errors.append(
                f"workspace pattern '{raw}' resolved outside repository root: '{cand}'"
            )
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        matched.append(resolved)
    return matched, errors


def _detect_risks_from_metadata(
    pkg: Dict[str, Any], crate_dir: Path
) -> Tuple[bool, bool]:
    """Return `(has_build_rs, is_proc_macro)` for a `cargo metadata` package entry."""
    has_build = (crate_dir / "build.rs").is_file()
    is_proc_macro = False
    targets = pkg.get("targets", [])
    if isinstance(targets, list):
        for tgt in targets:
            if not isinstance(tgt, dict):
                continue
            kinds = tgt.get("kind", [])
            crate_types = tgt.get("crate_types", [])
            if isinstance(kinds, list):
                if "custom-build" in kinds:
                    has_build = True
                if "proc-macro" in kinds:
                    is_proc_macro = True
            if isinstance(crate_types, list) and "proc-macro" in crate_types:
                is_proc_macro = True
    return has_build, is_proc_macro


def _detect_risks_from_toml(
    manifest: Dict[str, object], crate_dir: Path
) -> Tuple[bool, bool]:
    """Return `(has_build_rs, is_proc_macro)` for a TOML manifest dict."""
    has_build = (crate_dir / "build.rs").is_file()
    pkg = manifest.get("package")
    if isinstance(pkg, dict):
        build_val = pkg.get("build")
        if isinstance(build_val, str) and build_val.strip():
            has_build = True
    is_proc_macro = False
    lib = manifest.get("lib")
    if isinstance(lib, dict):
        if lib.get("proc-macro") is True:
            is_proc_macro = True
        ct = lib.get("crate-type")
        if isinstance(ct, list) and "proc-macro" in ct:
            is_proc_macro = True
    return has_build, is_proc_macro


def _dep_is_prod_or_build(dep_entry: Dict[str, Any]) -> bool:
    """Return True if a `resolve.nodes[].deps[]` entry is normal or build (not pure dev)."""
    dep_kinds = dep_entry.get("dep_kinds")
    if not isinstance(dep_kinds, list) or not dep_kinds:
        return True
    for dk in dep_kinds:
        if not isinstance(dk, dict):
            return True
        if dk.get("kind") in (None, "build"):
            return True
    return False


def _discover_via_cargo_metadata(
    repo_root: Path,
) -> Dict[str, Any]:
    """Discover the FULL resolved transitive Cargo graph via `cargo metadata --locked` (NO `--no-deps`)."""
    result: Dict[str, Any] = {
        "dep_graph": {},  # canonical name -> sorted canonical dep names (display/compat)
        "pkg_adj": {},  # pkg_id -> sorted dep pkg_ids (authoritative traversal graph)
        "pkg_info": {},  # pkg_id -> metadata dict for all reachable pkgs
        "ws_name_to_id": {},  # workspace member canonical name -> pkg_id
        "local_non_ws_ids": [],  # reachable non-workspace local path pkg_ids
        "crate_dirs": {},  # workspace member name -> dir
        "errors": [],
    }
    errors: List[str] = result["errors"]
    root_resolved = repo_root.resolve()
    manifest_path = root_resolved / "Cargo.toml"
    lock_path = root_resolved / "Cargo.lock"

    if not manifest_path.is_file():
        errors.append("missing root Cargo.toml")
        return result
    if not lock_path.is_file():
        errors.append("missing Cargo.lock required for cargo metadata --locked")
        return result
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        errors.append("cargo binary not found in PATH")
        return result

    proc = subprocess.run(
        [
            cargo_bin,
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--manifest-path",
            str(manifest_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        summary = detail[-1] if detail else f"exit code {proc.returncode}"
        errors.append(f"cargo metadata --locked failed: {summary}")
        return result

    try:
        meta = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        errors.append(f"cargo metadata returned invalid JSON: {exc}")
        return result

    if not isinstance(meta, dict):
        errors.append("cargo metadata returned non-object JSON")
        return result

    ws_member_ids_raw = meta.get("workspace_members", [])
    if not isinstance(ws_member_ids_raw, list):
        errors.append("cargo metadata missing workspace_members list")
        return result
    ws_member_ids: Set[str] = {str(x) for x in ws_member_ids_raw}

    packages = meta.get("packages", [])
    if not isinstance(packages, list):
        errors.append("cargo metadata missing packages list")
        return result

    all_pkgs_by_id: Dict[str, Dict[str, Any]] = {}
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        pid = pkg.get("id")
        if isinstance(pid, str):
            all_pkgs_by_id[pid] = pkg

    resolve = meta.get("resolve")
    if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
        errors.append("cargo metadata missing resolve.nodes (cannot prove transitive isolation)")
        return result

    pkg_adj: Dict[str, List[str]] = {}
    for node in resolve["nodes"]:
        if not isinstance(node, dict):
            continue
        nid = node.get("id")
        if not isinstance(nid, str):
            continue
        deps_raw = node.get("deps")
        edges: Set[str] = set()
        if isinstance(deps_raw, list):
            for dep in deps_raw:
                if not isinstance(dep, dict):
                    continue
                if not _dep_is_prod_or_build(dep):
                    continue
                dpid = dep.get("pkg")
                if not isinstance(dpid, str) or dpid not in all_pkgs_by_id:
                    errors.append(
                        f"resolve node '{nid}' references unknown dependency package ID '{dpid}'"
                    )
                    continue
                edges.add(dpid)
        pkg_adj[nid] = sorted(edges)

    # Walk resolve.nodes transitively starting from every workspace member.
    reachable_ids: Set[str] = set()
    q: deque[str] = deque()
    for mid in sorted(ws_member_ids):
        if mid not in all_pkgs_by_id:
            errors.append(f"workspace member ID '{mid}' missing from cargo metadata packages")
            continue
        if mid not in pkg_adj:
            errors.append(f"workspace member ID '{mid}' missing from cargo metadata resolve.nodes")
        reachable_ids.add(mid)
        q.append(mid)

    while q:
        cur = q.popleft()
        for nxt in pkg_adj.get(cur, []):
            if nxt not in reachable_ids:
                reachable_ids.add(nxt)
                q.append(nxt)

    pkg_info: Dict[str, Dict[str, Any]] = {}
    ws_name_to_id: Dict[str, str] = {}
    crate_dirs: Dict[str, Path] = {}
    local_non_ws_ids: List[str] = []
    dep_graph: Dict[str, List[str]] = {}

    for pid in sorted(reachable_ids):
        pkg = all_pkgs_by_id[pid]
        name = pkg.get("name")
        mpath_raw = pkg.get("manifest_path")
        source = pkg.get("source")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"cargo metadata package '{pid}' missing canonical name")
            continue
        name = name.strip()
        is_ws = pid in ws_member_ids
        is_local = source is None
        mpath: Optional[Path] = None
        crate_dir: Optional[Path] = None
        in_root = False
        has_build_rs = False
        is_proc_macro = False

        if is_local:
            if not isinstance(mpath_raw, str):
                errors.append(f"local path crate '{name}' missing manifest_path")
            else:
                mpath = Path(mpath_raw).resolve()
                try:
                    mpath.relative_to(root_resolved)
                    in_root = True
                except ValueError:
                    errors.append(
                        f"reachable local path crate '{name}' manifest outside repo root: '{mpath}'"
                    )
                if in_root and not mpath.is_file():
                    errors.append(
                        f"reachable local path crate '{name}' missing manifest: '{mpath}'"
                    )
                crate_dir = mpath.parent
                if in_root and mpath.is_file():
                    has_build_rs, is_proc_macro = _detect_risks_from_metadata(pkg, crate_dir)
            if is_ws:
                if name in ws_name_to_id:
                    errors.append(f"duplicate workspace crate name: '{name}'")
                else:
                    ws_name_to_id[name] = pid
                    if crate_dir is not None and in_root:
                        crate_dirs[name] = crate_dir
            else:
                local_non_ws_ids.append(pid)

        pkg_info[pid] = {
            "id": pid,
            "name": name,
            "source": source,
            "is_workspace_member": is_ws,
            "is_local": is_local,
            "in_root": in_root,
            "manifest_path": mpath,
            "crate_dir": crate_dir,
            "has_build_rs": has_build_rs,
            "is_proc_macro": is_proc_macro,
        }

    # Build canonical-name dep graph for readable reporting/compat.
    name_edges: Dict[str, Set[str]] = {}
    for pid, info in pkg_info.items():
        pname = info["name"]
        edges_set = name_edges.setdefault(pname, set())
        for dpid in pkg_adj.get(pid, []):
            dinfo = pkg_info.get(dpid)
            if dinfo is not None:
                edges_set.add(dinfo["name"])
    for pname, es in name_edges.items():
        dep_graph[pname] = sorted(es)

    result["dep_graph"] = dep_graph
    result["pkg_adj"] = pkg_adj
    result["pkg_info"] = pkg_info
    result["ws_name_to_id"] = ws_name_to_id
    result["local_non_ws_ids"] = sorted(local_non_ws_ids)
    result["crate_dirs"] = crate_dirs
    return result


def _discover_via_toml(
    repo_root: Path,
) -> Dict[str, Any]:
    """Fallback TOML workspace discovery with recursive local `path` crate traversal."""
    result: Dict[str, Any] = {
        "dep_graph": {},
        "pkg_adj": {},
        "pkg_info": {},
        "ws_name_to_id": {},
        "local_non_ws_ids": [],
        "crate_dirs": {},
        "errors": [],
    }
    errors: List[str] = result["errors"]
    root_resolved = repo_root.resolve()
    root_cargo = root_resolved / "Cargo.toml"

    if not root_cargo.is_file():
        errors.append("missing root Cargo.toml")
        return result
    try:
        root_manifest = load_toml(root_cargo)
    except (OSError, ValueError, RuntimeError) as exc:
        errors.append(f"failed to parse root Cargo.toml: {exc}")
        return result

    ws = root_manifest.get("workspace")
    member_dirs: List[Path] = []
    seen_dirs: Set[Path] = set()
    ws_deps: Optional[Dict[str, object]] = None

    if isinstance(ws, dict):
        raw_ws_deps = ws.get("dependencies")
        ws_deps = raw_ws_deps if isinstance(raw_ws_deps, dict) else {}

        excluded_dirs: Set[Path] = set()
        raw_exclude = ws.get("exclude", [])
        if isinstance(raw_exclude, list):
            for pat in raw_exclude:
                exp, pat_errs = _expand_cargo_glob(root_resolved, str(pat))
                errors.extend(pat_errs)
                for p in exp:
                    excluded_dirs.add(p)

        raw_members = ws.get("members", [])
        if not isinstance(raw_members, list):
            errors.append("workspace.members must be a list")
            raw_members = []
        for pat in raw_members:
            pat_str = str(pat)
            is_glob = any(ch in pat_str for ch in "*?[")
            exp, pat_errs = _expand_cargo_glob(root_resolved, pat_str)
            errors.extend(pat_errs)
            if not is_glob:
                for p in exp:
                    if p in excluded_dirs:
                        continue
                    if not (p / "Cargo.toml").is_file():
                        errors.append(f"workspace member '{pat_str}' is missing Cargo.toml")
                        continue
                    if p not in seen_dirs:
                        seen_dirs.add(p)
                        member_dirs.append(p)
                if not exp and not pat_errs:
                    errors.append(f"workspace member '{pat_str}' does not exist")
            else:
                glob_found = 0
                for p in exp:
                    if p in excluded_dirs or not p.is_dir():
                        continue
                    if not (p / "Cargo.toml").is_file():
                        rel = str(p.relative_to(root_resolved))
                        errors.append(
                            f"workspace member directory '{rel}' matched by glob '{pat_str}' is missing Cargo.toml"
                        )
                        continue
                    glob_found += 1
                    if p not in seen_dirs:
                        seen_dirs.add(p)
                        member_dirs.append(p)
                if glob_found == 0 and not pat_errs:
                    errors.append(f"workspace member glob '{pat_str}' matched zero crates")

        if isinstance(root_manifest.get("package"), dict) and root_resolved not in excluded_dirs:
            if root_resolved not in seen_dirs:
                seen_dirs.add(root_resolved)
                member_dirs.append(root_resolved)
    elif isinstance(root_manifest.get("package"), dict):
        member_dirs.append(root_resolved)
    else:
        errors.append("root Cargo.toml contains neither [workspace] nor [package]")

    ws_dir_set = set(member_dirs)
    pkg_info: Dict[str, Dict[str, Any]] = {}
    pkg_adj: Dict[str, List[str]] = {}
    ws_name_to_id: Dict[str, str] = {}
    crate_dirs: Dict[str, Path] = {}
    local_non_ws_ids: List[str] = []
    dep_graph: Dict[str, List[str]] = {}
    dir_to_pid: Dict[Path, str] = {}
    pending_dirs: deque[Path] = deque(member_dirs)
    visited_dirs: Set[Path] = set()
    raw_name_deps_by_pid: Dict[str, Set[str]] = {}
    child_dirs_by_pid: Dict[str, Set[Path]] = {}

    while pending_dirs:
        cdir = pending_dirs.popleft().resolve()
        if cdir in visited_dirs:
            continue
        visited_dirs.add(cdir)
        is_ws = cdir in ws_dir_set
        cargo_path = cdir / "Cargo.toml"
        if not cargo_path.is_file():
            errors.append(f"missing Cargo.toml for local path crate: '{_rel_or_abs(cdir, root_resolved)}'")
            continue
        try:
            m = load_toml(cargo_path)
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"failed to parse '{_rel_or_abs(cargo_path, root_resolved)}': {exc}")
            continue
        pkg = m.get("package")
        raw_name = pkg.get("name") if isinstance(pkg, dict) else None
        if not isinstance(raw_name, str) or not raw_name.strip():
            errors.append(f"manifest '{_rel_or_abs(cargo_path, root_resolved)}' missing [package].name")
            continue
        name = raw_name.strip()
        pid = f"path+file://{cdir}#{name}"
        if is_ws:
            if name in ws_name_to_id:
                errors.append(f"duplicate workspace crate name: '{name}'")
                continue
            ws_name_to_id[name] = pid
            crate_dirs[name] = cdir
        else:
            local_non_ws_ids.append(pid)

        deps_names: Set[str] = set()
        child_paths: Set[Path] = set()
        _extract_deps_and_paths(
            m,
            deps_names,
            child_paths,
            manifest_dir=cdir,
            root_resolved=root_resolved,
            workspace_deps=ws_deps if is_ws else None,
            errors=errors,
            crate_name=name,
        )
        has_build_rs, is_proc_macro = _detect_risks_from_toml(m, cdir)
        pkg_info[pid] = {
            "id": pid,
            "name": name,
            "source": None,
            "is_workspace_member": is_ws,
            "is_local": True,
            "in_root": True,
            "manifest_path": cargo_path,
            "crate_dir": cdir,
            "has_build_rs": has_build_rs,
            "is_proc_macro": is_proc_macro,
        }
        dir_to_pid[cdir] = pid
        raw_name_deps_by_pid[pid] = deps_names
        child_dirs_by_pid[pid] = child_paths
        for cp in sorted(child_paths):
            if cp not in visited_dirs:
                pending_dirs.append(cp)

    for pid, info in list(pkg_info.items()):
        edges: Set[str] = set()
        for cp in child_dirs_by_pid.get(pid, set()):
            if cp in dir_to_pid:
                edges.add(dir_to_pid[cp])
        for dname in raw_name_deps_by_pid.get(pid, set()):
            target_id = ws_name_to_id.get(dname)
            if target_id is not None:
                edges.add(target_id)
            else:
                syn_id = f"ext:{dname}"
                edges.add(syn_id)
                pkg_info.setdefault(
                    syn_id,
                    {
                        "id": syn_id,
                        "name": dname,
                        "source": "external-toml",
                        "is_workspace_member": False,
                        "is_local": False,
                        "in_root": False,
                        "manifest_path": None,
                        "crate_dir": None,
                        "has_build_rs": False,
                        "is_proc_macro": False,
                    },
                )
        pkg_adj[pid] = sorted(edges)
        dep_graph[info["name"]] = sorted(raw_name_deps_by_pid.get(pid, set()))

    result["dep_graph"] = dep_graph
    result["pkg_adj"] = pkg_adj
    result["pkg_info"] = pkg_info
    result["ws_name_to_id"] = ws_name_to_id
    result["local_non_ws_ids"] = sorted(local_non_ws_ids)
    result["crate_dirs"] = crate_dirs
    return result


def find_shortest_paths(
    graph: Dict[str, List[str]], start: str, forbidden: Set[str]
) -> Dict[str, List[str]]:
    """Find shortest paths by node key from `start` to any key in `forbidden`."""
    hits: Dict[str, List[str]] = {}
    q: deque[Tuple[str, List[str]]] = deque()
    seen: Set[str] = {start}
    for dep in graph.get(start, []):
        q.append((dep, [start, dep]))
    while q:
        node, path = q.popleft()
        if node in forbidden and node not in hits:
            hits[node] = path
        if node in seen:
            continue
        seen.add(node)
        for nxt in graph.get(node, []):
            if nxt not in seen:
                q.append((nxt, path + [nxt]))
    return hits


def _find_forbidden_pkg_paths(
    pkg_adj: Dict[str, List[str]],
    pkg_info: Dict[str, Dict[str, Any]],
    start_id: str,
    forbidden_names: Set[str],
) -> Tuple[Dict[str, List[str]], List[str], List[str]]:
    """Traverse `pkg_adj` transitively from `start_id`, matching canonical package names.

    Returns `(forbidden_hits_by_name, all_transitive_canonical_names, local_non_ws_names)`.
    """
    forbidden_ids = {
        pid
        for pid, info in pkg_info.items()
        if info.get("name") in forbidden_names and pid != start_id
    }
    raw_hits = find_shortest_paths(pkg_adj, start_id, forbidden_ids)
    hits_by_name: Dict[str, List[str]] = {}
    for fpid, id_path in sorted(raw_hits.items()):
        fname = str(pkg_info[fpid]["name"])
        name_path = [str(pkg_info.get(p, {}).get("name", p)) for p in id_path]
        if fname not in hits_by_name or len(name_path) < len(hits_by_name[fname]):
            hits_by_name[fname] = name_path

    seen: Set[str] = set()
    q: deque[str] = deque(pkg_adj.get(start_id, []))
    transitive_names: Set[str] = set()
    local_non_ws_names: Set[str] = set()
    while q:
        cur = q.popleft()
        if cur in seen:
            continue
        seen.add(cur)
        info = pkg_info.get(cur)
        if info is not None:
            transitive_names.add(str(info["name"]))
            if info.get("is_local") and not info.get("is_workspace_member"):
                local_non_ws_names.add(str(info["name"]))
        for nxt in pkg_adj.get(cur, []):
            if nxt not in seen:
                q.append(nxt)

    return hits_by_name, sorted(transitive_names), sorted(local_non_ws_names)


def _scan_raw_string(source: str, start: int, hash_start: int) -> Optional[int]:
    """If source[hash_start:] is `#*\"...\"#*`, return end index after closing hashes."""
    n = len(source)
    j = hash_start
    while j < n and source[j] == "#":
        j += 1
    if j >= n or source[j] != '"':
        return None
    hashes = j - hash_start
    closing = '"' + ("#" * hashes)
    end_idx = source.find(closing, j + 1)
    if end_idx == -1:
        return n
    return end_idx + len(closing)


def _scan_quoted_string(source: str, quote_idx: int) -> int:
    """Scan a normal, byte, or C string starting at `quote_idx`."""
    n = len(source)
    i = quote_idx + 1
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    return n


def _scan_char_literal(source: str, quote_idx: int, *, force_literal: bool) -> Optional[int]:
    """Return end index if `quote_idx` starts a char/byte literal, else None (lifetime/label)."""
    n = len(source)
    if quote_idx + 1 >= n:
        return n if force_literal else None
    nxt = source[quote_idx + 1]
    if nxt == "\\":
        i = quote_idx + 2
        if i >= n:
            return n
        esc = source[i]
        if esc == "u" and i + 1 < n and source[i + 1] == "{":
            close_brace = source.find("}", i + 2)
            i = (close_brace + 1) if close_brace != -1 else n
        elif esc == "x":
            i += 3
        else:
            i += 1
        if i < n and source[i] == "'":
            return i + 1
        return i if force_literal else None
    if quote_idx + 2 < n and nxt not in ("'", "\n", "\r") and source[quote_idx + 2] == "'":
        return quote_idx + 3
    if force_literal:
        end_idx = source.find("'", quote_idx + 1)
        return (end_idx + 1) if end_idx != -1 else n
    return None


def strip_rust_code(source: str) -> str:
    """Replace Rust comments, strings, raw strings, and char/byte literals with spaces."""
    n = len(source)
    out: List[str] = []
    i = 0

    while i < n:
        ch = source[i]

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            if nl == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (nl - i))
            out.append("\n")
            i = nl + 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                    depth += 1
                    j += 2
                elif source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(_blank_preserving_newlines(source[i:j]))
            i = j
            continue

        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_cont(source[j]):
                j += 1
            word = source[i:j]
            if word in ("r", "br", "cr"):
                raw_end = _scan_raw_string(source, i, j)
                if raw_end is not None:
                    out.append(_blank_preserving_newlines(source[i:raw_end]))
                    i = raw_end
                    continue
            if word in ("b", "c") and j < n and source[j] == '"':
                str_end = _scan_quoted_string(source, j)
                out.append(_blank_preserving_newlines(source[i:str_end]))
                i = str_end
                continue
            if word == "b" and j < n and source[j] == "'":
                ch_end = _scan_char_literal(source, j, force_literal=True)
                assert ch_end is not None
                out.append(_blank_preserving_newlines(source[i:ch_end]))
                i = ch_end
                continue
            out.append(word)
            i = j
            continue

        if ch == '"':
            str_end = _scan_quoted_string(source, i)
            out.append(_blank_preserving_newlines(source[i:str_end]))
            i = str_end
            continue

        if ch == "'":
            ch_end = _scan_char_literal(source, i, force_literal=False)
            if ch_end is not None:
                out.append(_blank_preserving_newlines(source[i:ch_end]))
                i = ch_end
                continue
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _skip_ws(code: str, pos: int) -> int:
    n = len(code)
    while pos < n and code[pos].isspace():
        pos += 1
    return pos


def _skip_outer_attributes(code: str, pos: int) -> int:
    n = len(code)
    pos = _skip_ws(code, pos)
    while pos + 1 < n and code[pos] == "#" and code[pos + 1] == "[":
        depth = 1
        pos += 2
        while pos < n and depth > 0:
            if code[pos] == "[":
                depth += 1
            elif code[pos] == "]":
                depth -= 1
            pos += 1
        pos = _skip_ws(code, pos)
    return pos


def _item_requires_semicolon(code: str, pos: int) -> bool:
    n = len(code)
    cur = pos
    while cur < n:
        cur = _skip_ws(code, cur)
        m = IDENT_RE.match(code, cur)
        if not m:
            return False
        kw = m.group(0)
        cur = m.end()
        if kw == "pub":
            after = _skip_ws(code, cur)
            if after < n and code[after] == "(":
                depth = 1
                after += 1
                while after < n and depth > 0:
                    if code[after] == "(":
                        depth += 1
                    elif code[after] == ")":
                        depth -= 1
                    after += 1
                cur = after
            continue
        if kw in ("unsafe", "async", "default"):
            continue
        if kw == "const":
            nxt = IDENT_RE.match(code, _skip_ws(code, cur))
            if nxt and nxt.group(0) in ("fn", "unsafe", "extern"):
                return False
            return True
        return kw in ("use", "static", "type")
    return False


def _find_item_end(code: str, pos: int) -> int:
    n = len(code)
    cur = _skip_outer_attributes(code, pos)
    require_semi = _item_requires_semicolon(code, cur)
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    saw_brace = False
    while cur < n:
        ch = code[cur]
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "{" and paren_depth == 0 and bracket_depth == 0:
            brace_depth += 1
            saw_brace = True
        elif ch == "}" and paren_depth == 0 and bracket_depth == 0:
            if brace_depth > 0:
                brace_depth -= 1
                if brace_depth == 0 and saw_brace and not require_semi:
                    return cur + 1
        elif ch == ";" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            return cur + 1
        cur += 1
    return n


def strip_cfg_test_items(code: str) -> str:
    n = len(code)
    chars = list(code)
    search_from = 0
    while search_from < n:
        m = CFG_TEST_RE.search(code, search_from)
        if not m:
            break
        start = m.start()
        end = _find_item_end(code, m.end())
        for idx in range(start, end):
            if chars[idx] != "\n":
                chars[idx] = " "
        search_from = end
    return "".join(chars)


def _line_of(line_starts: Sequence[int], offset: int) -> int:
    lo = 0
    hi = len(line_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_starts[mid] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1
    return hi + 1


def _build_line_starts(text: str) -> List[int]:
    starts = [0]
    idx = 0
    while True:
        nl = text.find("\n", idx)
        if nl == -1:
            break
        starts.append(nl + 1)
        idx = nl + 1
    return starts


def _parse_use_tree(
    tokens: Sequence[Tuple[str, int]],
    idx: int,
    prefix: Tuple[str, ...],
    entries: List[Tuple[str, str, int, bool]],
) -> int:
    n = len(tokens)
    while idx < n:
        tok, tok_pos = tokens[idx]
        if tok == "}":
            return idx
        if tok == ",":
            idx += 1
            continue
        if tok == "{":
            idx += 1
            idx = _parse_use_tree(tokens, idx, prefix, entries)
            if idx < n and tokens[idx][0] == "}":
                idx += 1
            if idx < n and tokens[idx][0] == ",":
                idx += 1
            continue
        if tok == "*":
            if prefix:
                entries.append(("::".join(prefix), "*", tok_pos, True))
            idx += 1
            if idx < n and tokens[idx][0] == ",":
                idx += 1
            continue

        path_parts = list(prefix)
        first_pos = tok_pos
        if tok == "::":
            idx += 1
        while idx < n:
            part, part_pos = tokens[idx]
            if part in (",", "}", ";"):
                break
            if part == "{":
                idx += 1
                idx = _parse_use_tree(tokens, idx, tuple(path_parts), entries)
                if idx < n and tokens[idx][0] == "}":
                    idx += 1
                break
            if part == "*":
                if path_parts:
                    entries.append(("::".join(path_parts), "*", part_pos, True))
                idx += 1
                break
            if part == "as" and idx + 1 < n:
                alias = tokens[idx + 1][0]
                if path_parts and path_parts[-1] == "self":
                    path_parts = path_parts[:-1]
                if path_parts:
                    entries.append(("::".join(path_parts), alias, first_pos, False))
                idx += 2
                break
            if part == "::":
                idx += 1
                continue
            if not path_parts:
                first_pos = part_pos
            path_parts.append(part)
            idx += 1
            if idx < n and tokens[idx][0] == "::":
                idx += 1
                continue
            if idx < n and tokens[idx][0] == "as":
                continue
            if path_parts:
                is_self_leaf = path_parts[-1] == "self"
                canon_parts = path_parts[:-1] if is_self_leaf else path_parts
                if canon_parts:
                    entries.append(("::".join(canon_parts), canon_parts[-1], first_pos, False))
            break

        if idx < n and tokens[idx][0] == ",":
            idx += 1
    return idx


def _is_allowed_platform_fs_item(rest: str) -> bool:
    first = _strip_raw_ident(rest.split("::", 1)[0])
    return first in ALLOWED_PLATFORM_FS_TRAITS


def _scan_use_statements(code: str, line_starts: Sequence[int]) -> Tuple[
    Set[int],
    Set[int],
    List[Tuple[int, int]],
    Set[str],
    Set[str],
    Set[str],
    Set[str],
    Set[str],
    Set[str],
    Set[str],
    Set[str],
]:
    cmd_lines: Set[int] = set()
    fs_lines: Set[int] = set()
    use_spans: List[Tuple[int, int]] = []
    fs_mod_aliases: Set[str] = set()
    fs_item_aliases: Set[str] = set()
    cmd_type_aliases: Set[str] = set()
    process_mod_aliases: Set[str] = set()
    root_aliases: Set[str] = set()
    os_mod_aliases: Set[str] = set()
    os_plat_mod_aliases: Set[str] = set()
    platform_fs_mod_aliases: Set[str] = set()

    n = len(code)
    for m in USE_KW_RE.finditer(code):
        use_start = m.start()
        cur = m.end()
        brace_depth = 0
        semi_pos = -1
        while cur < n:
            ch = code[cur]
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                if brace_depth == 0:
                    break
                brace_depth -= 1
            elif ch == ";" and brace_depth == 0:
                semi_pos = cur
                break
            cur += 1
        if semi_pos == -1:
            continue
        use_spans.append((use_start, semi_pos + 1))
        body = code[m.end() : semi_pos]
        body_offset = m.end()
        tokens = [(tm.group(0), body_offset + tm.start()) for tm in TOKEN_RE.finditer(body)]
        entries: List[Tuple[str, str, int, bool]] = []
        _parse_use_tree(tokens, 0, (), entries)
        for full_path, local_name, pos, is_glob in entries:
            line = _line_of(line_starts, pos)
            clean_local = local_name if local_name not in ("_", "*") else ""
            if full_path in RAW_FS_MODULES:
                fs_lines.add(line)
                if clean_local:
                    fs_mod_aliases.add(clean_local)
            elif full_path.startswith("std::fs::") or full_path.startswith("tokio::fs::"):
                fs_lines.add(line)
                if clean_local:
                    fs_item_aliases.add(clean_local)
            elif (plat_m := PLATFORM_FS_USE_PATH_RE.match(full_path)) is not None:
                rest = plat_m.group("rest")
                if rest is None:
                    if is_glob:
                        fs_lines.add(line)
                    elif clean_local:
                        platform_fs_mod_aliases.add(clean_local)
                elif not _is_allowed_platform_fs_item(rest):
                    fs_lines.add(line)
                    if clean_local:
                        fs_item_aliases.add(clean_local)
            elif OS_PLAT_USE_PATH_RE.match(full_path) is not None:
                if clean_local:
                    os_plat_mod_aliases.add(clean_local)
            elif full_path in ("std::os", "tokio::os"):
                if clean_local:
                    os_mod_aliases.add(clean_local)
            elif full_path in RAW_COMMAND_TYPES or (
                full_path.startswith("std::process::Command::")
                or full_path.startswith("tokio::process::Command::")
            ):
                cmd_lines.add(line)
                if clean_local:
                    cmd_type_aliases.add(clean_local)
            elif full_path in ("std::process", "tokio::process"):
                if clean_local:
                    process_mod_aliases.add(clean_local)
            elif full_path in ("std", "tokio"):
                if clean_local:
                    root_aliases.add(clean_local)

    return (
        cmd_lines,
        fs_lines,
        use_spans,
        fs_mod_aliases,
        fs_item_aliases,
        cmd_type_aliases,
        process_mod_aliases,
        root_aliases,
        os_mod_aliases,
        os_plat_mod_aliases,
        platform_fs_mod_aliases,
    )


def _in_spans(offset: int, spans: Sequence[Tuple[int, int]]) -> bool:
    for start, end in spans:
        if start <= offset < end:
            return True
    return False


def _record_matches(
    pattern: re.Pattern[str],
    code: str,
    line_starts: Sequence[int],
    out_lines: Set[int],
    exclude_spans: Sequence[Tuple[int, int]] = (),
) -> None:
    for m in pattern.finditer(code):
        if exclude_spans and _in_spans(m.start(), exclude_spans):
            continue
        out_lines.add(_line_of(line_starts, m.start()))


def _record_platform_fs_matches(
    pattern: re.Pattern[str],
    code: str,
    line_starts: Sequence[int],
    out_lines: Set[int],
    exclude_spans: Sequence[Tuple[int, int]] = (),
) -> None:
    for m in pattern.finditer(code):
        if exclude_spans and _in_spans(m.start(), exclude_spans):
            continue
        item = _strip_raw_ident(m.group("item") or "")
        if item in ALLOWED_PLATFORM_FS_TRAITS:
            continue
        out_lines.add(_line_of(line_starts, m.start()))


def scan_rs_file(path: Path, rel_path: str) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    raw_text = path.read_text(encoding="utf-8")
    orig_lines = raw_text.splitlines()
    stripped = strip_rust_code(raw_text)
    prod_code = strip_cfg_test_items(stripped)
    line_starts = _build_line_starts(prod_code)

    (
        cmd_lines,
        fs_lines,
        use_spans,
        fs_mod_aliases,
        fs_item_aliases,
        cmd_type_aliases,
        process_mod_aliases,
        root_aliases,
        os_mod_aliases,
        os_plat_mod_aliases,
        platform_fs_mod_aliases,
    ) = _scan_use_statements(prod_code, line_starts)

    _record_matches(RAW_COMMAND_RE, prod_code, line_starts, cmd_lines, use_spans)
    _record_platform_fs_matches(PLATFORM_FS_DIRECT_RE, prod_code, line_starts, fs_lines, use_spans)

    for m in FS_MOD_CALL_RE.finditer(prod_code):
        if use_spans and _in_spans(m.start(), use_spans):
            continue
        prev = _strip_raw_ident(m.group("prev") or "")
        item = _strip_raw_ident(m.group("item") or "")
        if prev == "boundaries":
            continue
        if prev in PLATFORM_FS_MODULES:
            if item not in ALLOWED_PLATFORM_FS_TRAITS:
                fs_lines.add(_line_of(line_starts, m.start()))
            continue
        if not prev and "fs" in platform_fs_mod_aliases and item in ALLOWED_PLATFORM_FS_TRAITS:
            continue
        fs_lines.add(_line_of(line_starts, m.start()))

    if fs_mod_aliases:
        pat = re.compile(
            r"(?<![.\w:])(?:" + "|".join(re.escape(a) for a in sorted(fs_mod_aliases)) + r")\s*::"
        )
        _record_matches(pat, prod_code, line_starts, fs_lines, use_spans)

    if platform_fs_mod_aliases:
        alts = "|".join(re.escape(a) for a in sorted(platform_fs_mod_aliases))
        pat = re.compile(
            r"(?<![.\w:])(?:" + alts + r")\s*::(?:\s*(?P<item>(?:r#)?[A-Za-z_][A-Za-z0-9_]*))?"
        )
        _record_platform_fs_matches(pat, prod_code, line_starts, fs_lines, use_spans)

    if os_plat_mod_aliases:
        alts = "|".join(re.escape(a) for a in sorted(os_plat_mod_aliases))
        pat = re.compile(
            r"(?<![.\w:])(?:"
            + alts
            + r")\s*::\s*fs\s*::(?:\s*(?P<item>(?:r#)?[A-Za-z_][A-Za-z0-9_]*))?"
        )
        _record_platform_fs_matches(pat, prod_code, line_starts, fs_lines, use_spans)

    if os_mod_aliases:
        alts = "|".join(re.escape(a) for a in sorted(os_mod_aliases))
        pat = re.compile(
            r"(?<![.\w:])(?:"
            + alts
            + r")\s*::\s*(?:r#)?[A-Za-z_][A-Za-z0-9_]*\s*::\s*fs\s*::"
            r"(?:\s*(?P<item>(?:r#)?[A-Za-z_][A-Za-z0-9_]*))?"
        )
        _record_platform_fs_matches(pat, prod_code, line_starts, fs_lines, use_spans)

    if fs_item_aliases:
        pat = re.compile(
            r"(?<![.\w:])(?:"
            + "|".join(re.escape(a) for a in sorted(fs_item_aliases))
            + r")\s*(?:\(|::\s*<)"
        )
        _record_matches(pat, prod_code, line_starts, fs_lines, use_spans)

    if cmd_type_aliases:
        pat = re.compile(
            r"(?<![.\w:])(?:"
            + "|".join(re.escape(a) for a in sorted(cmd_type_aliases))
            + r")\s*::"
        )
        _record_matches(pat, prod_code, line_starts, cmd_lines, use_spans)

    if process_mod_aliases:
        pat = re.compile(
            r"(?<![.\w:])(?:"
            + "|".join(re.escape(a) for a in sorted(process_mod_aliases))
            + r")\s*::\s*Command\b"
        )
        _record_matches(pat, prod_code, line_starts, cmd_lines, use_spans)

    if root_aliases:
        alts = "|".join(re.escape(a) for a in sorted(root_aliases))
        fs_root_pat = re.compile(r"(?<![.\w:])(?:" + alts + r")\s*::\s*fs\b")
        plat_fs_root_pat = re.compile(
            r"(?<![.\w:])(?:"
            + alts
            + r")\s*::\s*os\s*::\s*(?:r#)?[A-Za-z_][A-Za-z0-9_]*\s*::\s*fs\s*::"
            r"(?:\s*(?P<item>(?:r#)?[A-Za-z_][A-Za-z0-9_]*))?"
        )
        cmd_root_pat = re.compile(
            r"(?<![.\w:])(?:" + alts + r")\s*::\s*process\s*::\s*Command\b"
        )
        _record_matches(fs_root_pat, prod_code, line_starts, fs_lines, use_spans)
        _record_platform_fs_matches(plat_fs_root_pat, prod_code, line_starts, fs_lines, use_spans)
        _record_matches(cmd_root_pat, prod_code, line_starts, cmd_lines, use_spans)

    def materialize(lines: Set[int]) -> List[Dict[str, object]]:
        items: List[Dict[str, object]] = []
        for ln in sorted(lines):
            snippet = orig_lines[ln - 1].strip()[:140] if 1 <= ln <= len(orig_lines) else ""
            items.append({"file": rel_path, "line": ln, "snippet": snippet})
        return items

    return materialize(cmd_lines), materialize(fs_lines)


def _run_local_path_clippy(
    root_resolved: Path,
    local_infos: List[Dict[str, Any]],
    *,
    toolchain: str,
    require_clippy_local: bool,
    errors: List[str],
) -> Dict[str, Any]:
    """Run `CLIPPY_CONF_DIR=<root> cargo +<toolchain> clippy` on every reachable non-workspace local path crate."""
    clippy_conf = root_resolved / "clippy.toml"
    report: Dict[str, Any] = {
        "toolchain": toolchain,
        "clippy_conf_dir": str(root_resolved),
        "checked_crates": [],
        "skipped_reason": None,
        "failures": [],
    }
    eligible = [
        info
        for info in local_infos
        if info.get("in_root") and isinstance(info.get("manifest_path"), Path)
    ]
    if not eligible:
        return report

    if not clippy_conf.is_file():
        msg = f"missing root clippy.toml required for local path crate Clippy checks: '{clippy_conf}'"
        report["skipped_reason"] = msg
        if require_clippy_local:
            errors.append(msg)
        return report

    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        msg = f"cargo binary not found; cannot run +{toolchain} clippy on local path crates"
        report["skipped_reason"] = msg
        if require_clippy_local:
            errors.append(msg)
        return report

    probe = subprocess.run(
        [cargo_bin, f"+{toolchain}", "clippy", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        msg = f"required Clippy toolchain '+{toolchain}' not available for local path crate checks"
        report["skipped_reason"] = msg
        if require_clippy_local:
            errors.append(msg)
        return report

    for info in eligible:
        cname = str(info["name"])
        mpath: Path = info["manifest_path"]
        rel_manifest = _rel_or_abs(mpath, root_resolved)
        env = dict(os.environ)
        env["CLIPPY_CONF_DIR"] = str(root_resolved)
        env["CARGO_NET_OFFLINE"] = "true"
        env["CARGO_TARGET_DIR"] = str(
            root_resolved / "target" / "km-local-clippy" / _safe_crate_slug(cname)
        )
        proc = subprocess.run(
            [
                cargo_bin,
                f"+{toolchain}",
                "clippy",
                "--manifest-path",
                str(mpath),
                "--all-targets",
                "--message-format=short",
                "--",
                "-D",
                "warnings",
            ],
            cwd=str(mpath.parent),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        report["checked_crates"].append({"crate": cname, "manifest": rel_manifest})
        if proc.returncode != 0:
            combined = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
            snippet = "\n".join(combined.splitlines()[:25])
            report["failures"].append(
                {
                    "crate": cname,
                    "manifest": rel_manifest,
                    "returncode": proc.returncode,
                    "output": snippet,
                }
            )
            errors.append(
                f"CLIPPY_CONF_DIR local-path clippy failed for '{cname}' ({rel_manifest})"
            )

    return report


def run_gate(
    repo_root: Path,
    *,
    use_cargo_metadata: Optional[bool] = None,
    require_clippy_local: bool = True,
    clippy_toolchain: str = DEFAULT_CLIPPY_TOOLCHAIN,
) -> Dict[str, object]:
    root_resolved = repo_root.resolve()
    if use_cargo_metadata is True:
        discovery_mode = "cargo_metadata"
        disc = _discover_via_cargo_metadata(root_resolved)
    elif use_cargo_metadata is False:
        discovery_mode = "toml_fallback"
        disc = _discover_via_toml(root_resolved)
    elif (root_resolved / "Cargo.lock").is_file() and shutil.which("cargo") is not None:
        discovery_mode = "cargo_metadata"
        disc = _discover_via_cargo_metadata(root_resolved)
    else:
        discovery_mode = "toml_fallback"
        disc = _discover_via_toml(root_resolved)

    dep_graph: Dict[str, List[str]] = disc["dep_graph"]
    pkg_adj: Dict[str, List[str]] = disc["pkg_adj"]
    pkg_info: Dict[str, Dict[str, Any]] = disc["pkg_info"]
    ws_name_to_id: Dict[str, str] = disc["ws_name_to_id"]
    local_non_ws_ids: List[str] = disc["local_non_ws_ids"]
    crate_dirs: Dict[str, Path] = disc["crate_dirs"]
    errors: List[str] = list(disc["errors"])

    if not crate_dirs and not errors:
        errors.append("workspace discovered zero crates")
    for req in REQUIRED_WORKSPACE_CRATES:
        if req not in ws_name_to_id:
            errors.append(f"missing required workspace crate '{req}'")

    def _manifest_rel(name: str, default: str) -> str:
        cdir = crate_dirs.get(name)
        if cdir is None:
            return default
        return _rel_or_abs(cdir / "Cargo.toml", root_resolved)

    # Full transitive isolation for km-mcp (keyed by Cargo package ID, canonical names only).
    mcp_id = ws_name_to_id.get("km-mcp")
    if mcp_id is not None:
        mcp_direct = sorted(
            {
                str(pkg_info[dpid]["name"])
                for dpid in pkg_adj.get(mcp_id, [])
                if dpid in pkg_info
            }
        )
        mcp_forbidden_paths, mcp_transitive, mcp_local_non_ws = _find_forbidden_pkg_paths(
            pkg_adj, pkg_info, mcp_id, set(FORBIDDEN_MCP_CRATES)
        )
    else:
        mcp_direct = []
        mcp_forbidden_paths = {}
        mcp_transitive = []
        mcp_local_non_ws = []

    mcp_has_error = (mcp_id is None) or any(e.startswith("km-mcp:") for e in errors)
    mcp_isolation = {
        "ok": len(mcp_forbidden_paths) == 0 and not mcp_has_error,
        "manifest": _manifest_rel("km-mcp", "crates/km-mcp/Cargo.toml"),
        "forbidden_crates": list(FORBIDDEN_MCP_CRATES),
        "direct_dependencies": mcp_direct,
        "transitive_dependencies": mcp_transitive,
        "local_path_dependencies": mcp_local_non_ws,
        "forbidden_hits": {k: v for k, v in sorted(mcp_forbidden_paths.items())},
    }

    # Full transitive isolation for km-mock (keyed by Cargo package ID, canonical names only).
    mock_id = ws_name_to_id.get("km-mock")
    if mock_id is not None:
        mock_direct = sorted(
            {
                str(pkg_info[dpid]["name"])
                for dpid in pkg_adj.get(mock_id, [])
                if dpid in pkg_info
            }
        )
        mock_forbidden_paths, mock_transitive, mock_local_non_ws = _find_forbidden_pkg_paths(
            pkg_adj, pkg_info, mock_id, set(FORBIDDEN_MOCK_CRATES)
        )
    else:
        mock_direct = []
        mock_forbidden_paths = {}
        mock_transitive = []
        mock_local_non_ws = []

    mock_has_error = (mock_id is None) or any(e.startswith("km-mock:") for e in errors)
    mock_isolation = {
        "ok": len(mock_forbidden_paths) == 0 and not mock_has_error,
        "manifest": _manifest_rel("km-mock", "crates/km-mock/Cargo.toml"),
        "forbidden_crates": list(FORBIDDEN_MOCK_CRATES),
        "direct_dependencies": mock_direct,
        "transitive_dependencies": mock_transitive,
        "local_path_dependencies": mock_local_non_ws,
        "forbidden_hits": {k: v for k, v in sorted(mock_forbidden_paths.items())},
    }

    # Audit ALL reachable local crates (workspace members AND excluded local path crates).
    local_non_ws_infos = [pkg_info[pid] for pid in local_non_ws_ids if pid in pkg_info]
    all_local_infos = sorted(
        (info for info in pkg_info.values() if info.get("is_local") and info.get("in_root")),
        key=lambda x: (0 if x.get("is_workspace_member") else 1, str(x["name"]), str(x["id"])),
    )

    unreviewed_build_rs: List[Dict[str, str]] = []
    unreviewed_proc_macro: List[Dict[str, str]] = []
    cmd_by_crate: Dict[str, List[Dict[str, object]]] = {}
    fs_by_crate: Dict[str, List[Dict[str, object]]] = {}
    scanned_local_non_ws_names: List[str] = []

    for info in all_local_infos:
        name = str(info["name"])
        is_ws = bool(info.get("is_workspace_member"))
        cdir: Optional[Path] = info.get("crate_dir")
        mpath: Optional[Path] = info.get("manifest_path")
        rel_manifest = _rel_or_abs(mpath, root_resolved) if mpath is not None else name
        audit_key = name if is_ws else f"local:{name} ({rel_manifest})"

        if info.get("has_build_rs") and name not in ALLOWED_LOCAL_BUILD_RS:
            unreviewed_build_rs.append(
                {"crate": name, "manifest": rel_manifest, "workspace_member": str(is_ws).lower()}
            )
            errors.append(f"unreviewed build.rs in reachable local crate '{name}' ({rel_manifest})")
        if info.get("is_proc_macro") and name not in ALLOWED_LOCAL_PROC_MACRO:
            unreviewed_proc_macro.append(
                {"crate": name, "manifest": rel_manifest, "workspace_member": str(is_ws).lower()}
            )
            errors.append(
                f"unreviewed proc-macro target in reachable local crate '{name}' ({rel_manifest})"
            )

        if not is_ws:
            scanned_local_non_ws_names.append(name)

        # Only genuine workspace members may claim ALLOWED_IO_CRATES exemptions.
        if is_ws and name in ALLOWED_IO_CRATES:
            continue
        if cdir is None:
            continue

        c_hits: List[Dict[str, object]] = []
        f_hits: List[Dict[str, object]] = []
        src_dir = cdir / "src"
        if src_dir.is_dir():
            for rs_file in sorted(src_dir.rglob("*.rs")):
                rel = _rel_or_abs(rs_file, root_resolved)
                ch, fh = scan_rs_file(rs_file, rel)
                c_hits.extend(ch)
                f_hits.extend(fh)
        cmd_by_crate[audit_key] = c_hits
        fs_by_crate[audit_key] = f_hits

    # Codex 440 line 15: lint every reachable non-workspace local path crate with CLIPPY_CONF_DIR.
    local_path_clippy = _run_local_path_clippy(
        root_resolved,
        local_non_ws_infos,
        toolchain=clippy_toolchain,
        require_clippy_local=require_clippy_local,
        errors=errors,
    )

    raw_command_total = sum(len(v) for v in cmd_by_crate.values())
    raw_fs_total = sum(len(v) for v in fs_by_crate.values())
    all_ok = (
        len(errors) == 0
        and bool(mcp_isolation["ok"])
        and bool(mock_isolation["ok"])
        and len(unreviewed_build_rs) == 0
        and len(unreviewed_proc_macro) == 0
        and len(local_path_clippy["failures"]) == 0
        and raw_command_total == 0
        and raw_fs_total == 0
    )

    return {
        "ok": all_ok,
        "discovery_mode": discovery_mode,
        "errors": errors,
        "workspace_crates": sorted(crate_dirs.keys()),
        "reachable_local_path_crates": sorted(scanned_local_non_ws_names),
        "local_crate_risks": {
            "allowed_build_rs": sorted(ALLOWED_LOCAL_BUILD_RS),
            "allowed_proc_macro": sorted(ALLOWED_LOCAL_PROC_MACRO),
            "unreviewed_build_rs": unreviewed_build_rs,
            "unreviewed_proc_macro": unreviewed_proc_macro,
        },
        "local_path_clippy": local_path_clippy,
        "family_enforcement": {
            "enforced": list(ENFORCED_FAMILIES),
            "not_enforced_by_rust_gate": list(NOT_ENFORCED_FAMILIES),
        },
        "sink_inventory": {
            "raw_command_types": list(RAW_COMMAND_TYPES),
            "raw_fs_modules": list(RAW_FS_MODULES),
            "platform_fs_modules": sorted(PLATFORM_FS_MODULES),
            "platform_fs_sink_funcs": sorted(PLATFORM_FS_SINK_FUNCS),
            "allowed_platform_fs_traits": sorted(ALLOWED_PLATFORM_FS_TRAITS),
        },
        "km_mcp_isolation": mcp_isolation,
        "km_mock_isolation": mock_isolation,
        "audit_outside_allowed_io_crates": {
            "allowed_io_crates": sorted(ALLOWED_IO_CRATES),
            "raw_command_total": raw_command_total,
            "raw_command_by_crate_count": {k: len(v) for k, v in cmd_by_crate.items()},
            "raw_command_hits": cmd_by_crate,
            "raw_fs_total": raw_fs_total,
            "raw_fs_by_crate_count": {k: len(v) for k, v in fs_by_crate.items()},
            "raw_fs_hits": fs_by_crate,
        },
    }


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="Rust workspace trust-boundary gate.")
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Path to Rust workspace root (defaults to repository root).",
    )
    parser.add_argument(
        "--clippy-toolchain",
        default=DEFAULT_CLIPPY_TOOLCHAIN,
        help="Rustup toolchain for CLIPPY_CONF_DIR local-path crate checks (default: 1.93).",
    )
    parser.add_argument(
        "--allow-missing-clippy-local",
        action="store_true",
        help="Warn instead of failing closed if the Clippy toolchain is unavailable for local path crates.",
    )
    parser.add_argument(
        "repo_root",
        nargs="?",
        type=Path,
        default=None,
        help="Optional positional path to Rust workspace root.",
    )
    args = parser.parse_args(argv[1:])
    if args.root is not None and args.repo_root is not None:
        parser.error("Specify either --root or positional repo_root, not both.")
    target = args.root or args.repo_root or Path(__file__).resolve().parents[1]
    report = run_gate(
        target.resolve(),
        require_clippy_local=not args.allow_missing_clippy_local,
        clippy_toolchain=args.clippy_toolchain,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
