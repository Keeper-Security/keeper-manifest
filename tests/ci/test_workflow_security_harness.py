#!/usr/bin/env python3
"""Stdlib-only security and build-gate regression tests for GitHub Actions.

Covers findings F1-F9 across ``.github/workflows/`` and ``.github/actions/``.
Set ``KM_CI_HARNESS_ROOT`` to point the suite at an alternate checkout (used
for planted-regression verification against an unhardened commit).
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
ROOT = Path(os.environ.get("KM_CI_HARNESS_ROOT", str(DEFAULT_ROOT))).resolve()
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
ACTIONS_DIR = ROOT / ".github" / "actions"

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DANGEROUS_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment")
WRITE_PERM_VALUE_RE = re.compile(r"^\s*(write|write-all)\s*$", re.IGNORECASE)
EXPR_INJECTION_RE = re.compile(
    r"\$\{\{\s*(github\.event\.|inputs\.|github\.head_ref\b)"
)
JQ_ASSIGN_RE = re.compile(
    r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?\$\(\s*jq\b"""
)
ARITH_VAR_RE = re.compile(r"\$\(\(([^)]*)\)\)")
CHECKOUT_USES_RE = re.compile(r"^actions/checkout@")
SETUP_UV_USES_RE = re.compile(r"^astral-sh/setup-uv@")
SECRET_REF_RE = re.compile(r"\bsecrets\.(?!GITHUB_TOKEN\b|RELEASE_PLEASE_TOKEN\b)([A-Z0-9_]+)")


def _iter_yaml_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    files: list[Path] = []
    for ext in ("*.yml", "*.yaml"):
        files.extend(directory.glob(ext))
    return sorted(files)


def _iter_action_files() -> list[Path]:
    if not ACTIONS_DIR.is_dir():
        return []
    files: list[Path] = []
    for name in ("action.yml", "action.yaml"):
        files.extend(ACTIONS_DIR.glob(f"*/{name}"))
    return sorted(files)


def _strip_comment(line: str) -> str:
    """Strip trailing YAML comments outside single/double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _extract_block(lines: list[str], key: str, top_indent: int = 0) -> list[str]:
    """Return raw lines belonging to the first mapping key at ``top_indent``."""
    out: list[str] = []
    in_block = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if in_block:
                out.append(line)
            continue
        ind = _indent(line)
        if not in_block:
            if ind == top_indent and re.match(rf"^{re.escape(key)}\s*:", stripped):
                in_block = True
                out.append(line)
        else:
            if ind <= top_indent:
                break
            out.append(line)
    return out


def _extract_jobs(lines: list[str]) -> dict[str, list[str]]:
    """Split a workflow's ``jobs:`` mapping into ``{job_id: raw_lines}``."""
    jobs_block = _extract_block(lines, "jobs", top_indent=0)
    if not jobs_block:
        return {}
    jobs: dict[str, list[str]] = {}
    current: str | None = None
    for line in jobs_block[1:]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if current is not None:
                jobs[current].append(line)
            continue
        ind = _indent(line)
        if ind == 2:
            match = re.match(r"^([A-Za-z0-9_-]+)\s*:", stripped)
            if match:
                current = match.group(1)
                jobs[current] = [line]
                continue
        if current is not None:
            jobs[current].append(line)
    return jobs


def _extract_run_and_script_blocks(lines: list[str]) -> list[tuple[int, str]]:
    """Return ``(line_no_1based, text)`` for every ``run:`` and ``script:`` value."""
    blocks: list[tuple[int, str]] = []
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        no_comment = _strip_comment(line)
        match = re.match(r"^(\s*)(?:-\s+)?(run|script)\s*:\s*(.*)$", no_comment)
        if match:
            base_indent = len(match.group(1))
            if match.group(0).lstrip().startswith("- "):
                base_indent += 2
            rhs = match.group(3).strip()
            if rhs in ("|", "|-", "|+", ">", ">-", ">+"):
                body: list[str] = []
                idx += 1
                while idx < total:
                    nxt = lines[idx]
                    if nxt.strip() == "":
                        body.append("")
                        idx += 1
                        continue
                    if _indent(nxt) <= base_indent:
                        break
                    body.append(nxt)
                    idx += 1
                blocks.append((idx, "\n".join(body)))
                continue
            blocks.append((idx + 1, rhs))
        idx += 1
    return blocks


def _iter_uses_steps(lines: list[str]) -> list[tuple[int, str, dict[str, str]]]:
    """Return ``(line_no, uses_ref, with_map)`` for each step containing ``uses:``."""
    results: list[tuple[int, str, dict[str, str]]] = []
    total = len(lines)
    idx = 0
    while idx < total:
        raw = _strip_comment(lines[idx])
        match = re.match(r"^(\s*)(?:-\s+)?uses\s*:\s*(\S+)\s*$", raw)
        if match:
            uses_line = idx + 1
            uses_ref = match.group(2).strip("'\"")
            base_indent = len(match.group(1))
            is_list_item = raw.lstrip().startswith("- ")
            key_indent = base_indent + 2 if is_list_item else base_indent
            with_map: dict[str, str] = {}
            probe = idx + 1
            in_with = False
            with_indent = -1
            while probe < total:
                nxt_raw = _strip_comment(lines[probe])
                if not nxt_raw.strip():
                    probe += 1
                    continue
                nxt_ind = _indent(nxt_raw)
                if nxt_ind < key_indent:
                    break
                if nxt_ind == base_indent and nxt_raw.lstrip().startswith("- "):
                    break
                if not in_with:
                    if nxt_ind == key_indent and re.match(r"^with\s*:\s*$", nxt_raw.strip()):
                        in_with = True
                        with_indent = key_indent
                    elif nxt_ind == key_indent:
                        break
                else:
                    if nxt_ind <= with_indent:
                        break
                    kv = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$", nxt_raw)
                    if kv:
                        with_map[kv.group(1)] = kv.group(2).strip().strip("'\"")
                probe += 1
            results.append((uses_line, uses_ref, with_map))
        idx += 1
    return results


def _parse_needs_list(job_lines: list[str]) -> list[str]:
    for idx, line in enumerate(job_lines):
        stripped = _strip_comment(line).strip()
        if _indent(line) == 4 and stripped.startswith("needs:"):
            rhs = stripped[len("needs:") :].strip()
            if rhs.startswith("[") and rhs.endswith("]"):
                inner = rhs[1:-1].strip()
                return [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]
            if rhs:
                return [rhs.strip("'\"")]
            items: list[str] = []
            for nxt in job_lines[idx + 1 :]:
                s = _strip_comment(nxt).strip()
                if not s:
                    continue
                if _indent(nxt) <= 4:
                    break
                if s.startswith("- "):
                    items.append(s[2:].strip().strip("'\""))
            return items
    return []


def _parse_job_if(job_lines: list[str]) -> str:
    for idx, line in enumerate(job_lines):
        stripped = _strip_comment(line).strip()
        if _indent(line) == 4 and stripped.startswith("if:"):
            rhs = stripped[len("if:") :].strip()
            if rhs in (">-", ">", "|-", "|"):
                parts: list[str] = []
                for nxt in job_lines[idx + 1 :]:
                    if not nxt.strip():
                        continue
                    if _indent(nxt) <= 4:
                        break
                    parts.append(_strip_comment(nxt).strip())
                return " ".join(parts)
            return rhs
    return ""


def _parse_job_permissions(job_lines: list[str]) -> dict[str, str]:
    perms: dict[str, str] = {}
    in_perms = False
    for line in job_lines:
        stripped = _strip_comment(line).strip()
        if not stripped:
            continue
        ind = _indent(line)
        if not in_perms:
            if ind == 4 and stripped.startswith("permissions:"):
                rhs = stripped[len("permissions:") :].strip()
                if rhs:
                    perms["__scalar__"] = rhs
                    return perms
                in_perms = True
        else:
            if ind <= 4:
                break
            kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$", stripped)
            if kv:
                perms[kv.group(1)] = kv.group(2).strip().strip("'\"")
    return perms


def _parse_top_permissions(lines: list[str]) -> dict[str, str] | None:
    block = _extract_block(lines, "permissions", top_indent=0)
    if not block:
        return None
    first = _strip_comment(block[0]).strip()
    rhs = first[len("permissions:") :].strip()
    if rhs:
        return {"__scalar__": rhs}
    perms: dict[str, str] = {}
    for line in block[1:]:
        stripped = _strip_comment(line).strip()
        if not stripped:
            continue
        kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$", stripped)
        if kv:
            perms[kv.group(1)] = kv.group(2).strip().strip("'\"")
    return perms


class WorkflowSecurityHarnessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflows = _iter_yaml_files(WORKFLOWS_DIR)
        cls.actions = _iter_action_files()
        cls.all_yaml = cls.workflows + cls.actions
        assert cls.workflows, f"no workflows found under {WORKFLOWS_DIR}"
        assert cls.actions, f"no actions found under {ACTIONS_DIR}"

    def _read_lines(self, path: Path) -> list[str]:
        return path.read_text(encoding="utf-8").splitlines()

    def _rel(self, path: Path) -> str:
        return str(path.relative_to(ROOT))

    # --- F4: build.needs gates rust and sast ---
    def test_f4_ci_build_requires_rust_and_sast(self) -> None:
        ci_lines = self._read_lines(WORKFLOWS_DIR / "ci.yml")
        jobs = _extract_jobs(ci_lines)
        self.assertIn("build", jobs, "ci.yml missing build job")
        self.assertIn("rust", jobs, "ci.yml missing rust job")
        self.assertIn("sast", jobs, "ci.yml missing sast job")
        needs = _parse_needs_list(jobs["build"])
        self.assertIn("rust", needs, f"build.needs omits rust: {needs}")
        self.assertIn("sast", needs, f"build.needs omits sast: {needs}")
        build_if = _parse_job_if(jobs["build"])
        self.assertIn(
            "needs.rust.result == 'success'",
            build_if,
            f"build.if must guard needs.rust.result == 'success', got: {build_if!r}",
        )
        self.assertIn(
            "needs.sast.result == 'success'",
            build_if,
            f"build.if must guard needs.sast.result == 'success', got: {build_if!r}",
        )

    # --- Supply chain: 40-char SHA-pinned external actions ---
    def test_all_external_uses_are_sha_pinned(self) -> None:
        unpinned: list[str] = []
        for path in self.all_yaml:
            for lineno, ref, _ in _iter_uses_steps(self._read_lines(path)):
                if ref.startswith("./"):
                    continue
                if "@" not in ref:
                    unpinned.append(f"{self._rel(path)}:{lineno}: {ref}")
                    continue
                _, pin = ref.rsplit("@", 1)
                if not SHA40_RE.match(pin):
                    unpinned.append(f"{self._rel(path)}:{lineno}: {ref}")
        self.assertEqual(unpinned, [], f"unpinned external actions: {unpinned}")

    # --- F9: persist-credentials: false and least-privilege permissions ---
    def test_f9_every_checkout_disables_persist_credentials(self) -> None:
        missing: list[str] = []
        for path in self.all_yaml:
            for lineno, ref, with_map in _iter_uses_steps(self._read_lines(path)):
                if CHECKOUT_USES_RE.match(ref):
                    if with_map.get("persist-credentials", "").lower() != "false":
                        missing.append(f"{self._rel(path)}:{lineno}: {ref}")
        self.assertEqual(missing, [], f"actions/checkout missing persist-credentials: false: {missing}")

    def test_f9_workflows_declare_readonly_top_level_permissions(self) -> None:
        violations: list[str] = []
        for path in self.workflows:
            perms = _parse_top_permissions(self._read_lines(path))
            if perms is None:
                violations.append(f"{self._rel(path)}: missing top-level permissions:")
                continue
            for scope, val in perms.items():
                if WRITE_PERM_VALUE_RE.match(val):
                    violations.append(f"{self._rel(path)}: top-level write permission {scope}: {val}")
        self.assertEqual(violations, [], f"top-level permission violations: {violations}")

    # --- Trigger safety ---
    def test_no_dangerous_triggers(self) -> None:
        found: list[str] = []
        for path in self.workflows:
            on_block = _extract_block(self._read_lines(path), "on", top_indent=0)
            text = "\n".join(_strip_comment(line) for line in on_block)
            for trigger in DANGEROUS_TRIGGERS:
                if re.search(rf"\b{trigger}\b", text):
                    found.append(f"{self._rel(path)}: {trigger}")
        self.assertEqual(found, [], f"forbidden workflow triggers: {found}")

    # --- Expression injection in run:/script: ---
    def test_no_untrusted_expression_interpolation_in_run_or_script(self) -> None:
        hits: list[str] = []
        for path in self.all_yaml:
            for lineno, body in _extract_run_and_script_blocks(self._read_lines(path)):
                match = EXPR_INJECTION_RE.search(body)
                if match:
                    hits.append(f"{self._rel(path)}:~{lineno}: {match.group(0)}")
        self.assertEqual(hits, [], f"expression interpolation in shell/script: {hits}")

    # --- F3 & F5: no unhashed pip install -e, no mutable git+https, no jq-to-arithmetic ---
    def test_f3_no_unhashed_pip_install_editable_or_git(self) -> None:
        violations: list[str] = []
        allowed_upstream = (
            ".github/workflows/ci.yml",
            "uv pip install -r Commander/requirements.txt",
        )
        for path in self.all_yaml:
            rel = self._rel(path)
            for lineno, body in _extract_run_and_script_blocks(self._read_lines(path)):
                if re.search(r"\bpip\s+install\b[^\n]*\s-e\b", body):
                    violations.append(f"{rel}:~{lineno}: pip install -e")
                if re.search(r"\bpip\s+install\b[^\n]*git\+https://", body):
                    violations.append(f"{rel}:~{lineno}: unhashed git+https pip install")
                for line in body.splitlines():
                    s = _strip_comment(line).strip()
                    if re.search(r"\bpip\s+install\b", s) and "--require-hashes" not in s:
                        if (rel, s) == allowed_upstream:
                            continue
                        violations.append(f"{rel}:~{lineno}: pip install without --require-hashes: {s}")
        self.assertEqual(violations, [], f"unsafe pip install: {violations}")

    def test_f3_no_bash_arithmetic_on_jq_output(self) -> None:
        violations: list[str] = []
        for path in self.all_yaml:
            jq_vars: set[str] = set()
            blocks = _extract_run_and_script_blocks(self._read_lines(path))
            for _, body in blocks:
                for line in body.splitlines():
                    m = JQ_ASSIGN_RE.match(line)
                    if m:
                        jq_vars.add(m.group(1))
            if not jq_vars:
                continue
            for lineno, body in blocks:
                for expr in ARITH_VAR_RE.findall(body):
                    for var in jq_vars:
                        if re.search(rf"\b{re.escape(var)}\b", expr):
                            violations.append(f"{self._rel(path)}:~{lineno}: $(({expr})) uses jq var {var}")
        self.assertEqual(violations, [], f"bash arithmetic on jq output: {violations}")

    # --- F1 & F8: no unguarded workflow_dispatch with secrets ---
    def test_f1_f8_no_unguarded_workflow_dispatch_with_secrets(self) -> None:
        violations: list[str] = []
        for path in self.workflows:
            lines = self._read_lines(path)
            on_block = _extract_block(lines, "on", top_indent=0)
            on_text = "\n".join(_strip_comment(line) for line in on_block)
            has_dispatch = bool(re.search(r"\bworkflow_dispatch\b", on_text))
            if path.name in ("keeper-manifest-example.yml", "live-smoke.yml") and has_dispatch:
                violations.append(f"{self._rel(path)}: workflow_dispatch must be removed")
            if not has_dispatch:
                continue
            if path.name == "publish.yml":
                # Tag-authorized release workflow verifies refs/tags/$SELECTED_TAG and main ancestry.
                text = "\n".join(lines)
                if 'WORKFLOW_REF" == "refs/tags/$SELECTED_TAG"' not in text:
                    violations.append(f"{self._rel(path)}: missing refs/tags authorization guard")
                continue
            for job_id, job_lines in _extract_jobs(lines).items():
                if SECRET_REF_RE.search("\n".join(job_lines)):
                    job_if = _parse_job_if(job_lines)
                    if "ref_protected" not in job_if or "refs/heads/main" not in job_if:
                        violations.append(
                            f"{self._rel(path)} job {job_id}: uses secrets under workflow_dispatch without ref_protected && refs/heads/main"
                        )
        self.assertEqual(violations, [], f"unguarded workflow_dispatch with secrets: {violations}")

    def test_f1_f8_scheduled_credential_jobs_require_protected_main(self) -> None:
        example_jobs = _extract_jobs(self._read_lines(WORKFLOWS_DIR / "keeper-manifest-example.yml"))
        self.assertIn("keeper-manifest-drift", example_jobs)
        drift_if = _parse_job_if(example_jobs["keeper-manifest-drift"])
        self.assertIn("schedule", drift_if)
        self.assertIn("github.ref_protected", drift_if)
        self.assertIn("refs/heads/main", drift_if)

        live_jobs = _extract_jobs(self._read_lines(WORKFLOWS_DIR / "live-smoke.yml"))
        self.assertIn("check-creds", live_jobs)
        check_if = _parse_job_if(live_jobs["check-creds"])
        self.assertIn("github.ref_protected", check_if)
        self.assertIn("refs/heads/main", check_if)

    # --- F2: PR plan vs comment privilege separation ---
    def test_f2_pr_plan_jobs_are_readonly_and_split_commenting(self) -> None:
        plan_pr_jobs = _extract_jobs(self._read_lines(WORKFLOWS_DIR / "keeper-manifest-plan-on-pr.yml"))
        for job_id, job_lines in plan_pr_jobs.items():
            perms = _parse_job_permissions(job_lines)
            for scope, val in perms.items():
                self.assertFalse(
                    WRITE_PERM_VALUE_RE.match(val),
                    f"keeper-manifest-plan-on-pr.yml job {job_id} grants write {scope}: {val}",
                )

        example_lines = self._read_lines(WORKFLOWS_DIR / "keeper-manifest-example.yml")
        example_jobs = _extract_jobs(example_lines)
        plan_job = example_jobs["keeper-manifest-plan"]
        for scope, val in _parse_job_permissions(plan_job).items():
            self.assertFalse(
                WRITE_PERM_VALUE_RE.match(val),
                f"keeper-manifest-example.yml plan job grants write {scope}: {val}",
            )
        self.assertIn('post_comment: "false"', "\n".join(plan_job))
        self.assertIn("keeper-manifest-plan-comment", example_jobs)
        self.assertTrue((ACTIONS_DIR / "keeper-manifest-plan-comment" / "action.yml").is_file())

    # --- F5: offline-only keeper-manifest action ---
    def test_f5_keeper_manifest_action_is_offline_only(self) -> None:
        text = (ACTIONS_DIR / "keeper-manifest" / "action.yml").read_text(encoding="utf-8")
        for forbidden in ("keeper-email:", "keeper-password:", "keeper-totp-secret:", "git+https://"):
            self.assertNotIn(forbidden, text, f"keeper-manifest/action.yml contains forbidden {forbidden!r}")
        self.assertIn("--provider mock", text)
        self.assertIn("python3 -I -P", text)

    # --- F6: numeric-only Markdown, bot-author filter, O_NOFOLLOW, always() cleanup ---
    def test_f6_drift_and_comment_actions_harden_output_and_cleanup(self) -> None:
        drift_text = (ACTIONS_DIR / "keeper-manifest-drift" / "action.yml").read_text(encoding="utf-8")
        for leaked in ("uid_ref", "keeper_uid", ".title | cell", ".reason | cell"):
            self.assertNotIn(leaked, drift_text, f"drift action leaks {leaked!r}")
        self.assertIn('select(.user.login == "github-actions[bot]")', drift_text)
        self.assertIn("O_NOFOLLOW", drift_text)
        self.assertIn("0o600", drift_text)
        self.assertIn("always()", drift_text)
        self.assertIn("keeper-manifest-drift-ksm.json", drift_text)
        self.assertIn("--only-binary=:all:", drift_text)

        comment_text = (ACTIONS_DIR / "keeper-manifest-plan-comment" / "action.yml").read_text(encoding="utf-8")
        self.assertIn('select(.user.login == "github-actions[bot]")', comment_text)
        self.assertIn("always()", comment_text)

        plan_text = (ACTIONS_DIR / "keeper-manifest-plan" / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("gh api", plan_text, "plan action must not call gh api directly")
        self.assertIn("always()", plan_text)

    # --- F7 & F8: cache disabled on publish/sbom/credentialed jobs, release integrity ---
    def test_f7_f8_enable_cache_false_on_credentialed_and_publish_jobs(self) -> None:
        targets = [
            WORKFLOWS_DIR / "publish.yml",
            WORKFLOWS_DIR / "sbom.yml",
            WORKFLOWS_DIR / "live-smoke.yml",
            ACTIONS_DIR / "keeper-manifest-plan" / "action.yml",
        ]
        violations: list[str] = []
        for path in targets:
            for lineno, ref, with_map in _iter_uses_steps(self._read_lines(path)):
                if SETUP_UV_USES_RE.match(ref):
                    if with_map.get("enable-cache", "").lower() != "false":
                        violations.append(f"{self._rel(path)}:{lineno}: enable-cache must be false")
        self.assertEqual(violations, [], f"cache enabled on sensitive jobs: {violations}")

    def test_f7_publish_and_sbom_integrity(self) -> None:
        pub = (WORKFLOWS_DIR / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("SHA256SUMS.txt", pub)
        self.assertIn("attestations: true", pub)
        self.assertNotIn('case "$TAG"', pub)
        self.assertNotIn("set -eux", pub)
        self.assertRegex(pub, r"SELECTED_TAG.*=~")

        sbom = (WORKFLOWS_DIR / "sbom.yml").read_text(encoding="utf-8")
        self.assertNotIn('case "$TAG"', sbom)
        self.assertRegex(sbom, r"TAG.*=~")

    def test_f8_live_smoke_checks_grep_exit_codes_and_drops_inputs(self) -> None:
        live = (WORKFLOWS_DIR / "live-smoke.yml").read_text(encoding="utf-8")
        on_block = "\n".join(_extract_block(live.splitlines(), "on", top_indent=0))
        self.assertNotIn("schema_family", on_block)
        self.assertNotIn("schema_version", on_block)
        grep_ifs = len(re.findall(r"^\s*if grep\b", live, re.MULTILINE))
        elif_checks = len(re.findall(r'elif \[ "\$\?" -ne 1 \]', live))
        self.assertGreaterEqual(grep_ifs, 4)
        self.assertEqual(
            grep_ifs,
            elif_checks,
            f"live-smoke.yml has {grep_ifs} grep checks but only {elif_checks} exit-code guards",
        )

    def test_no_shell_xtrace_in_workflows(self) -> None:
        hits: list[str] = []
        for path in self.all_yaml:
            for lineno, body in _extract_run_and_script_blocks(self._read_lines(path)):
                if re.search(r"\bset\s+-[a-z]*x", body):
                    hits.append(f"{self._rel(path)}:~{lineno}")
        self.assertEqual(hits, [], f"set -x enabled (token leak risk): {hits}")


if __name__ == "__main__":
    unittest.main()
