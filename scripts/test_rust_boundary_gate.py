#!/usr/bin/env python3
"""Tests for scripts/rust_boundary_gate.py covering Codex 428/435/438/440 controls.

Covers all 4 Codex 438/440 architectural controls:
1. Control 1 (Positive): real workspace passes + clean excluded local helper path
   crate (zero forbidden deps, zero raw effects, no build.rs/proc-macro) passes
   full graph + source + CLIPPY_CONF_DIR Clippy.
2. Control 2 (Negatives):
   - Exact Codex 435 probe #1: km-mcp -> excluded wrapper -> keeper-sdk
   - Exact Codex 435 probe #2: km-mcp -> excluded wrapper calling std::fs::write
   - Exact Codex 438 probe #2: excluded local wrapper caught by CLIPPY_CONF_DIR
     `cargo +1.93 clippy --manifest-path`
   - Unreviewed build.rs in local path crate
   - Unreviewed proc-macro = true in local path crate
   - Out-of-root local path crate (fail closed)
   - Spoofed excluded local path crate named `km-core` (cannot claim ALLOWED_IO_CRATES)
   - Raw std::os::unix::fs::symlink (plus clean PermissionsExt positive control)
   - Workspace-member glob with raw std::fs::write + empty workspace / missing required crate
   - Workspace-inherited alias hiding forbidden SDK (`kpr = { package = "keeper-sdk" }`)
   - Unresolved `workspace = true` dependency
   - Real `cargo +1.93 clippy -- -D warnings` exact-path `std::fs::write` failure probe
     (and assertion that root `clippy.toml` contains zero wildcards!)
3. Control 3 (Ablation A): disabling regex-only scanning on a workspace crate
   still fails via `cargo +1.93 clippy` exact-path lint.
4. Control 4 (Ablation B): disabling transitive `resolve.nodes` traversal in a
   disposable check causes the Codex 435 `wrapper -> keeper-sdk` negative to fail
   its assertion (proving the transitive graph check is load-bearing).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Optional
from unittest import mock

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import rust_boundary_gate as gate  # noqa: E402

ROOT_CLIPPY_TOML = REPO_ROOT / "clippy.toml"
CARGO_BIN = shutil.which("cargo")


def _has_clippy_193() -> bool:
    if CARGO_BIN is None:
        return False
    proc = subprocess.run(
        [CARGO_BIN, "+1.93", "clippy", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _copy_clippy_toml(ws_root: Path) -> None:
    _write(ws_root / "clippy.toml", ROOT_CLIPPY_TOML.read_text(encoding="utf-8"))


def _generate_lockfile(ws_root: Path) -> None:
    assert CARGO_BIN is not None
    proc = subprocess.run(
        [CARGO_BIN, "generate-lockfile", "--offline", "--manifest-path", str(ws_root / "Cargo.toml")],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"cargo generate-lockfile --offline failed:\n{proc.stderr}\n{proc.stdout}")


def _make_base_workspace(
    ws_root: Path,
    *,
    mcp_deps: str = "",
    mcp_src: str = "pub fn ok() -> usize { 1 }\n",
    mock_deps: str = "",
    mock_src: str = "pub fn mock() -> usize { 2 }\n",
    extra_exclude: str = "",
    ws_deps_toml: str = "",
    with_clippy_toml: bool = True,
    members: str = '["crates/km-mcp", "crates/km-mock"]',
) -> None:
    exclude_block = f"exclude = [{extra_exclude}]\n" if extra_exclude else ""
    ws_deps_block = f"\n[workspace.dependencies]\n{ws_deps_toml}\n" if ws_deps_toml else ""
    _write(
        ws_root / "Cargo.toml",
        f'[workspace]\nresolver = "2"\nmembers = {members}\n{exclude_block}{ws_deps_block}',
    )
    _write(
        ws_root / "crates/km-mcp/Cargo.toml",
        '[package]\nname = "km-mcp"\nversion = "0.1.0"\nedition = "2021"\n\n'
        f"[dependencies]\n{mcp_deps}",
    )
    _write(ws_root / "crates/km-mcp/src/lib.rs", mcp_src)
    _write(
        ws_root / "crates/km-mock/Cargo.toml",
        '[package]\nname = "km-mock"\nversion = "0.1.0"\nedition = "2021"\n\n'
        f"[dependencies]\n{mock_deps}",
    )
    _write(ws_root / "crates/km-mock/src/lib.rs", mock_src)
    if with_clippy_toml:
        _copy_clippy_toml(ws_root)


def _run_clippy_with_root_conf(
    crate_manifest: Path,
    conf_dir: Path,
    target_dir: Path,
) -> subprocess.CompletedProcess[str]:
    assert CARGO_BIN is not None
    env = dict(os.environ)
    env["CLIPPY_CONF_DIR"] = str(conf_dir)
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    return subprocess.run(
        [
            CARGO_BIN,
            "+1.93",
            "clippy",
            "--manifest-path",
            str(crate_manifest),
            "--all-targets",
            "--message-format=short",
            "--",
            "-D",
            "warnings",
        ],
        cwd=str(crate_manifest.parent),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class TestRustBoundaryGate(unittest.TestCase):
    # ------------------------------------------------------------------
    # clippy.toml hygiene: exact paths only, zero wildcards
    # ------------------------------------------------------------------
    def test_clippy_toml_has_zero_wildcards_and_exact_paths(self) -> None:
        self.assertTrue(ROOT_CLIPPY_TOML.is_file(), "root clippy.toml missing")
        self.assertIsNotNone(tomllib, "Python 3.11+ tomllib required")
        data = tomllib.loads(ROOT_CLIPPY_TOML.read_text(encoding="utf-8"))
        methods = data.get("disallowed-methods", [])
        types = data.get("disallowed-types", [])
        self.assertTrue(methods, "disallowed-methods must be non-empty")
        self.assertTrue(types, "disallowed-types must be non-empty")
        method_paths = set()
        for entry in methods:
            p = entry["path"] if isinstance(entry, dict) else str(entry)
            self.assertNotIn("*", p, f"wildcard disallowed-methods entry forbidden: {p}")
            method_paths.add(p)
        type_paths = set()
        for entry in types:
            p = entry["path"] if isinstance(entry, dict) else str(entry)
            self.assertNotIn("*", p, f"wildcard disallowed-types entry forbidden: {p}")
            type_paths.add(p)
        required_methods = {
            "std::fs::write",
            "std::fs::read",
            "std::fs::read_to_string",
            "std::fs::remove_file",
            "std::fs::remove_dir",
            "std::fs::remove_dir_all",
            "std::fs::create_dir",
            "std::fs::create_dir_all",
            "std::fs::rename",
            "std::fs::copy",
            "std::fs::hard_link",
            "std::fs::symlink_metadata",
            "std::fs::OpenOptions::open",
            "std::os::unix::fs::symlink",
            "std::os::windows::fs::symlink_file",
            "std::os::windows::fs::symlink_dir",
            "std::process::Command::new",
            "tokio::fs::write",
            "tokio::process::Command::new",
        }
        self.assertTrue(
            required_methods.issubset(method_paths),
            f"missing exact clippy paths: {sorted(required_methods - method_paths)}",
        )
        self.assertIn("std::process::Command", type_paths)
        self.assertIn("tokio::process::Command", type_paths)

    # ------------------------------------------------------------------
    # Control 1 (Positive): real workspace + clean excluded helper crate
    # ------------------------------------------------------------------
    def test_control1_positive_real_workspace(self) -> None:
        report = gate.run_gate(REPO_ROOT)
        self.assertTrue(report["ok"], f"real workspace gate failed: {report['errors']}")
        self.assertEqual(report["discovery_mode"], "cargo_metadata")
        self.assertEqual(report["km_mcp_isolation"]["forbidden_hits"], {})
        self.assertEqual(report["km_mock_isolation"]["forbidden_hits"], {})
        self.assertEqual(report["audit_outside_allowed_io_crates"]["raw_command_total"], 0)
        self.assertEqual(report["audit_outside_allowed_io_crates"]["raw_fs_total"], 0)
        self.assertEqual(report["local_crate_risks"]["unreviewed_build_rs"], [])
        self.assertEqual(report["local_crate_risks"]["unreviewed_proc_macro"], [])
        self.assertEqual(
            report["family_enforcement"]["enforced"],
            ["F05", "F06", "F11", "F13"],
        )
        self.assertEqual(
            report["family_enforcement"]["not_enforced_by_rust_gate"],
            ["F02", "F07", "F08", "F10", "F16", "F24"],
        )

    def test_family_enforcement_cli_json_honest_parity_status(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/rust_boundary_gate.py"), "--root", str(REPO_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"gate failed:\n{proc.stderr}\n{proc.stdout}")
        import json

        payload = json.loads(proc.stdout)
        fe = payload["family_enforcement"]
        self.assertEqual(fe["enforced"], ["F05", "F06", "F11", "F13"])
        self.assertEqual(
            fe["not_enforced_by_rust_gate"],
            ["F02", "F07", "F08", "F10", "F16", "F24"],
        )
        self.assertTrue(
            set(fe["enforced"]).isdisjoint(set(fe["not_enforced_by_rust_gate"]))
        )
        self.assertTrue(payload["km_mcp_isolation"]["ok"])
        self.assertTrue(payload["km_mock_isolation"]["ok"])
        self.assertEqual(payload["audit_outside_allowed_io_crates"]["raw_command_total"], 0)
        self.assertEqual(payload["audit_outside_allowed_io_crates"]["raw_fs_total"], 0)

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control1_positive_clean_excluded_local_helper_path_crate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='helper = { path = "../../third_party/helper" }\n',
                mcp_src="pub fn f() -> u32 { helper::add(2, 3) }\n",
                extra_exclude='"third_party/helper"',
            )
            _write(
                root / "third_party/helper/Cargo.toml",
                '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(
                root / "third_party/helper/src/lib.rs",
                "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
            )
            _generate_lockfile(root)
            report = gate.run_gate(root)
            self.assertTrue(report["ok"], f"clean helper should pass: {report}")
            self.assertEqual(report["discovery_mode"], "cargo_metadata")
            self.assertIn("helper", report["reachable_local_path_crates"])
            self.assertEqual(
                [c["crate"] for c in report["local_path_clippy"]["checked_crates"]],
                ["helper"],
            )
            self.assertEqual(report["local_path_clippy"]["failures"], [])

    # ------------------------------------------------------------------
    # Control 2 (Negatives): Codex 435, 438, build.rs, proc-macro, 428
    # ------------------------------------------------------------------
    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_codex435_probe1_transitive_excluded_wrapper_to_keeper_sdk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='aliased_wrap = { package = "wrapper", path = "../../third_party/wrapper" }\n',
                mcp_src="pub fn f() -> u32 { aliased_wrap::call() }\n",
                extra_exclude='"third_party/wrapper", "third_party/keeper-sdk"',
            )
            _write(
                root / "third_party/wrapper/Cargo.toml",
                '[package]\nname = "wrapper"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nrenamed_kpr = { package = "keeper-sdk", path = "../keeper-sdk" }\n',
            )
            _write(
                root / "third_party/wrapper/src/lib.rs",
                "pub fn call() -> u32 { renamed_kpr::val() }\n",
            )
            _write(
                root / "third_party/keeper-sdk/Cargo.toml",
                '[package]\nname = "keeper-sdk"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(
                root / "third_party/keeper-sdk/src/lib.rs",
                "pub fn val() -> u32 { 7 }\n",
            )
            _generate_lockfile(root)
            report = gate.run_gate(root)
            self.assertFalse(report["ok"])
            self.assertEqual(report["discovery_mode"], "cargo_metadata")
            hits = report["km_mcp_isolation"]["forbidden_hits"]
            self.assertIn("keeper-sdk", hits, f"expected keeper-sdk hit, got {report}")
            self.assertEqual(hits["keeper-sdk"], ["km-mcp", "wrapper", "keeper-sdk"])

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_codex435_probe2_and_codex438_probe2_excluded_wrapper_raw_fs_and_clippy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='wrapper = { path = "../../third_party/wrapper" }\n',
                mcp_src="pub fn f() { wrapper::f(); }\n",
                extra_exclude='"third_party/wrapper"',
            )
            _write(
                root / "third_party/wrapper/Cargo.toml",
                '[package]\nname = "wrapper"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(
                root / "third_party/wrapper/src/lib.rs",
                'pub fn f() { let _ = std::fs::write("/tmp/mcp-side-effect", b"x"); }\n',
            )
            _generate_lockfile(root)
            report = gate.run_gate(root)
            self.assertFalse(report["ok"])
            # Layer 1: source scanner flags excluded local wrapper crate
            self.assertGreater(report["audit_outside_allowed_io_crates"]["raw_fs_total"], 0)
            fs_hits = report["audit_outside_allowed_io_crates"]["raw_fs_hits"]
            self.assertTrue(
                any("wrapper" in k and len(v) > 0 for k, v in fs_hits.items()),
                f"expected wrapper raw FS hit, got {fs_hits}",
            )
            # Layer 2 (Codex 440 line 15 / 438 probe #2): CLIPPY_CONF_DIR clippy catches it
            clippy_failures = report["local_path_clippy"]["failures"]
            self.assertEqual(len(clippy_failures), 1, f"expected clippy failure: {report['local_path_clippy']}")
            self.assertEqual(clippy_failures[0]["crate"], "wrapper")
            self.assertIn("disallowed", clippy_failures[0]["output"])

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_unreviewed_build_rs_in_local_path_crate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='helper = { path = "../../third_party/helper" }\n',
                mcp_src="pub fn f() -> u32 { helper::ok() }\n",
                extra_exclude='"third_party/helper"',
            )
            _write(
                root / "third_party/helper/Cargo.toml",
                '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(root / "third_party/helper/build.rs", "fn main() {}\n")
            _write(root / "third_party/helper/src/lib.rs", "pub fn ok() -> u32 { 1 }\n")
            _generate_lockfile(root)
            report = gate.run_gate(root)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [x["crate"] for x in report["local_crate_risks"]["unreviewed_build_rs"]],
                ["helper"],
            )

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_unreviewed_proc_macro_in_local_path_crate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='my_macro = { path = "../../third_party/my_macro" }\n',
                mcp_src="pub fn f() -> u32 { 1 }\n",
                extra_exclude='"third_party/my_macro"',
            )
            _write(
                root / "third_party/my_macro/Cargo.toml",
                '[package]\nname = "my_macro"\nversion = "0.1.0"\nedition = "2021"\n\n'
                "[lib]\nproc-macro = true\n",
            )
            _write(
                root / "third_party/my_macro/src/lib.rs",
                "extern crate proc_macro;\n"
                "#[proc_macro]\n"
                "pub fn noop(item: proc_macro::TokenStream) -> proc_macro::TokenStream { item }\n",
            )
            _generate_lockfile(root)
            report = gate.run_gate(root)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [x["crate"] for x in report["local_crate_risks"]["unreviewed_proc_macro"]],
                ["my_macro"],
            )

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_out_of_root_local_path_crate_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            ws = parent / "ws"
            outside = parent / "outside_helper"
            _write(
                outside / "Cargo.toml",
                '[package]\nname = "outside_helper"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(outside / "src/lib.rs", "pub fn x() -> u32 { 1 }\n")
            _make_base_workspace(
                ws,
                mcp_deps='outside_helper = { path = "../../../outside_helper" }\n',
                mcp_src="pub fn f() -> u32 { outside_helper::x() }\n",
            )
            _generate_lockfile(ws)
            report = gate.run_gate(ws)
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("outside repo root" in e for e in report["errors"]),
                f"expected out-of-root error, got {report['errors']}",
            )

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_spoofed_excluded_km_core_cannot_bypass_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='km-core = { path = "../../third_party/km-core" }\n',
                mcp_src="pub fn f() { km_core::boom(); }\n",
                extra_exclude='"third_party/km-core"',
            )
            _write(
                root / "third_party/km-core/Cargo.toml",
                '[package]\nname = "km-core"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(
                root / "third_party/km-core/src/lib.rs",
                'pub fn boom() { let _ = std::fs::write("/tmp/x", b"y"); }\n',
            )
            _generate_lockfile(root)
            report = gate.run_gate(root)
            self.assertFalse(report["ok"])
            self.assertGreater(report["audit_outside_allowed_io_crates"]["raw_fs_total"], 0)
            self.assertEqual(len(report["local_path_clippy"]["failures"]), 1)

    def test_control2_codex428_symlink_vs_permissions_ext(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_src='pub fn bad() { let _ = std::os::unix::fs::symlink("x", "y"); }\n',
                mock_src=(
                    "use std::os::unix::fs::PermissionsExt;\n"
                    "pub fn mode_ok(m: &std::fs::Permissions) -> u32 { m.mode() }\n"
                ),
            )
            report = gate.run_gate(root, use_cargo_metadata=False, require_clippy_local=False)
            self.assertFalse(report["ok"])
            self.assertEqual(report["audit_outside_allowed_io_crates"]["raw_fs_by_crate_count"]["km-mcp"], 1)
            # Clean PermissionsExt import alone must NOT trigger raw FS violation (note: mock uses std::fs::Permissions type)
            root2 = Path(td) / "clean"
            _make_base_workspace(
                root2,
                mock_src="use std::os::unix::fs::PermissionsExt;\npub fn ok() -> u32 { 0 }\n",
            )
            rep2 = gate.run_gate(root2, use_cargo_metadata=False, require_clippy_local=False)
            self.assertTrue(rep2["ok"], f"PermissionsExt should be allowed: {rep2}")

    def test_control2_codex428_glob_and_empty_and_workspace_alias_toml_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Glob discovers new crate with raw FS write
            r1 = Path(td) / "glob"
            _make_base_workspace(
                r1,
                members='["crates/*"]',
                mcp_src='pub fn bad() { let _ = std::fs::write("a", b"b"); }\n',
            )
            rep1 = gate.run_gate(r1, use_cargo_metadata=False, require_clippy_local=False)
            self.assertFalse(rep1["ok"])
            self.assertGreater(rep1["audit_outside_allowed_io_crates"]["raw_fs_total"], 0)

            # 2. Empty workspace fails closed
            r2 = Path(td) / "empty"
            _write(r2 / "Cargo.toml", "[workspace]\nmembers = []\n")
            rep2 = gate.run_gate(r2, use_cargo_metadata=False, require_clippy_local=False)
            self.assertFalse(rep2["ok"])
            self.assertTrue(rep2["errors"])

            # 3. Workspace-inherited alias hiding forbidden SDK
            r3 = Path(td) / "alias"
            _make_base_workspace(
                r3,
                ws_deps_toml='kpr = { package = "keeper-sdk", version = "0.1" }\n',
                mcp_deps="kpr = { workspace = true }\n",
            )
            rep3 = gate.run_gate(r3, use_cargo_metadata=False, require_clippy_local=False)
            self.assertFalse(rep3["ok"])
            self.assertIn("keeper-sdk", rep3["km_mcp_isolation"]["forbidden_hits"])

            # 4. Unresolved workspace = true fails closed
            r4 = Path(td) / "unres"
            _make_base_workspace(r4, mcp_deps="ghost = { workspace = true }\n")
            rep4 = gate.run_gate(r4, use_cargo_metadata=False, require_clippy_local=False)
            self.assertFalse(rep4["ok"])
            self.assertTrue(any("unresolved workspace dependency" in e for e in rep4["errors"]))

    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control2_exact_path_clippy_rejects_planted_std_fs_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            crate = root / "planted"
            _write(
                crate / "Cargo.toml",
                '[package]\nname = "planted"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(
                crate / "src/lib.rs",
                'pub fn write_it() { let _ = std::fs::write("/tmp/nope", b"x"); }\n',
            )
            proc = _run_clippy_with_root_conf(
                crate / "Cargo.toml", REPO_ROOT, root / "target"
            )
            self.assertNotEqual(proc.returncode, 0, "exact-path clippy.toml must reject std::fs::write")
            self.assertIn("disallowed", proc.stderr + proc.stdout)

    # ------------------------------------------------------------------
    # Control 3 (Ablation A): disabling regex scan still fails via Clippy
    # ------------------------------------------------------------------
    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control3_ablation_a_disable_regex_still_caught_by_clippy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_src='pub fn sneaky() { let _ = std::fs::write("/tmp/ablation-a", b"x"); }\n',
            )
            _generate_lockfile(root)
            # Ablate the regex/source scanner so it reports zero raw FS hits.
            with mock.patch.object(gate, "scan_rs_file", return_value=([], [])):
                ablated_report = gate.run_gate(root)
            self.assertTrue(
                ablated_report["ok"],
                "expected regex ablation to miss workspace crate in gate-only mode",
            )
            # Compiler layer (exact-path clippy.toml + cargo +1.93 clippy -D warnings) still catches it!
            proc = _run_clippy_with_root_conf(
                root / "crates/km-mcp/Cargo.toml", root, root / "target"
            )
            self.assertNotEqual(
                proc.returncode,
                0,
                "Ablation A failed: Clippy did not catch std::fs::write after regex scan disabled",
            )
            self.assertIn("disallowed", proc.stderr + proc.stdout)

    # ------------------------------------------------------------------
    # Control 4 (Ablation B): disabling transitive resolve.nodes misses 435
    # ------------------------------------------------------------------
    @unittest.skipUnless(CARGO_BIN is not None and _has_clippy_193(), "cargo +1.93 clippy required")
    def test_control4_ablation_b_disable_transitive_traversal_misses_codex435(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_base_workspace(
                root,
                mcp_deps='wrapper = { path = "../../third_party/wrapper" }\n',
                mcp_src="pub fn f() -> u32 { wrapper::call() }\n",
                extra_exclude='"third_party/wrapper", "third_party/keeper-sdk"',
            )
            _write(
                root / "third_party/wrapper/Cargo.toml",
                '[package]\nname = "wrapper"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nkeeper-sdk = { path = "../keeper-sdk" }\n',
            )
            _write(
                root / "third_party/wrapper/src/lib.rs",
                "pub fn call() -> u32 { keeper_sdk::val() }\n",
            )
            _write(
                root / "third_party/keeper-sdk/Cargo.toml",
                '[package]\nname = "keeper-sdk"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            _write(root / "third_party/keeper-sdk/src/lib.rs", "pub fn val() -> u32 { 7 }\n")
            _generate_lockfile(root)

            # Full gate catches transitive wrapper -> keeper-sdk.
            full_report = gate.run_gate(root)
            self.assertFalse(full_report["ok"])
            self.assertIn("keeper-sdk", full_report["km_mcp_isolation"]["forbidden_hits"])

            # Direct-only ablation misses transitive wrapper -> keeper-sdk, proving traversal is load-bearing.
            def direct_only(
                graph: Dict[str, list[str]], start: str, forbidden: set[str]
            ) -> Dict[str, list[str]]:
                return {
                    dep: [start, dep]
                    for dep in graph.get(start, [])
                    if dep in forbidden
                }

            with mock.patch.object(gate, "find_shortest_paths", side_effect=direct_only):
                ablated_report = gate.run_gate(root)
            self.assertEqual(
                ablated_report["km_mcp_isolation"]["forbidden_hits"],
                {},
                "Ablation B expected direct-only traversal to miss wrapper -> keeper-sdk",
            )
            self.assertTrue(
                ablated_report["ok"],
                "Ablation B expected gate to turn falsely green without transitive traversal",
            )


if __name__ == "__main__":
    unittest.main()
