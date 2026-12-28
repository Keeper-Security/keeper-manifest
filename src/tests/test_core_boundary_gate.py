"""Unit and CLI tests for scripts/security/core_boundary_gate.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.security.core_boundary_gate import (
    BACKING_MODULES,
    CORE_BOUNDARY_MODULES,
    run_gate,
    scan_source,
)

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "security" / "core_boundary_gate.py"


def _rules_targets(
    source: str, rel: str = "src/keeper_manifest/core/migrated.py"
) -> set[tuple[str, str]]:
    return {(v.rule, v.target) for v in scan_source(source, rel)}


def test_rule_raw_file_io_catches_all_bypasses() -> None:
    source = (
        "import builtins\n"
        "import codecs\n"
        "import io\n"
        "import os\n"
        "import shutil\n"
        "from pathlib import Path as P\n"
        "def bad(p, dst):\n"
        "    open('a')\n"
        "    builtins.open('b')\n"
        "    io.open('c')\n"
        "    codecs.open('d')\n"
        "    P('e').open('r')\n"
        "    P('f').read_text()\n"
        "    P('g').read_bytes()\n"
        "    P('h').write_text('x')\n"
        "    P('i').write_bytes(b'x')\n"
        "    os.open('j', 0)\n"
        "    os.replace('a', 'b')\n"
        "    os.rename('a', 'b')\n"
        "    os.unlink('a')\n"
        "    os.mkdir('d')\n"
        "    os.makedirs('d/e')\n"
        "    os.chmod('a', 0o600)\n"
        "    shutil.copy('a', dst)\n"
        "    shutil.copy2('a', dst)\n"
        "    shutil.copytree('a', dst)\n"
    )
    hits = _rules_targets(source)
    assert ("raw-file-io", "open") in hits
    assert ("raw-file-io", "builtins.open") in hits
    assert ("raw-file-io", "io.open") in hits
    assert ("raw-file-io", "codecs.open") in hits
    assert ("raw-file-io", "pathlib.Path.open") in hits
    assert ("raw-file-io", "pathlib.Path.read_text") in hits
    assert ("raw-file-io", "pathlib.Path.read_bytes") in hits
    assert ("raw-file-io", "pathlib.Path.write_text") in hits
    assert ("raw-file-io", "pathlib.Path.write_bytes") in hits
    assert ("raw-file-io", "os.open") in hits
    assert ("raw-file-io", "os.replace") in hits
    assert ("raw-file-io", "os.rename") in hits
    assert ("raw-file-io", "os.unlink") in hits
    assert ("raw-file-io", "os.mkdir") in hits
    assert ("raw-file-io", "os.makedirs") in hits
    assert ("raw-file-io", "os.chmod") in hits
    assert ("raw-file-io", "shutil.copy") in hits
    assert ("raw-file-io", "shutil.copy2") in hits
    assert ("raw-file-io", "shutil.copytree") in hits
    assert len(hits) == 19


def test_rule_raw_subprocess_exec_catches_all_bypasses() -> None:
    source = (
        "import os\n"
        "import shutil as sh\n"
        "import subprocess as sp\n"
        "from subprocess import run as r\n"
        "def bad():\n"
        "    sp.Popen(['id'])\n"
        "    r(['id'])\n"
        "    os.system('id')\n"
        "    os.popen('id')\n"
        "    os.execv('/bin/true', ['true'])\n"
        "    os.execvp('true', ['true'])\n"
        "    sh.which('git')\n"
    )
    assert _rules_targets(source) == {
        ("raw-subprocess-exec", "subprocess.Popen"),
        ("raw-subprocess-exec", "subprocess.run"),
        ("raw-subprocess-exec", "os.system"),
        ("raw-subprocess-exec", "os.popen"),
        ("raw-subprocess-exec", "os.execv"),
        ("raw-subprocess-exec", "os.execvp"),
        ("raw-subprocess-exec", "shutil.which"),
    }


def test_rule_raw_yaml_parse_catches_all_variants() -> None:
    source = (
        "import yaml as y\n"
        "from yaml import safe_load as sl\n"
        "def bad(raw):\n"
        "    y.load(raw)\n"
        "    y.load_all(raw)\n"
        "    sl(raw)\n"
        "    y.safe_load_all(raw)\n"
        "    y.full_load(raw)\n"
        "    y.unsafe_load(raw)\n"
    )
    assert _rules_targets(source) == {
        ("raw-yaml-parse", "yaml.load"),
        ("raw-yaml-parse", "yaml.load_all"),
        ("raw-yaml-parse", "yaml.safe_load"),
        ("raw-yaml-parse", "yaml.safe_load_all"),
        ("raw-yaml-parse", "yaml.full_load"),
        ("raw-yaml-parse", "yaml.unsafe_load"),
    }


def test_rule_raw_outbound_http_catches_all_variants() -> None:
    source = (
        "import http.client as hc\n"
        "import requests as req\n"
        "import urllib.request as ur\n"
        "def bad():\n"
        "    ur.urlopen('https://example.com')\n"
        "    ur.urlretrieve('https://example.com', 'x')\n"
        "    ur.build_opener()\n"
        "    hc.HTTPConnection('example.com')\n"
        "    hc.HTTPSConnection('example.com')\n"
        "    req.get('https://example.com')\n"
        "    req.Session()\n"
    )
    assert _rules_targets(source) == {
        ("raw-outbound-http", "urllib.request.urlopen"),
        ("raw-outbound-http", "urllib.request.urlretrieve"),
        ("raw-outbound-http", "urllib.request.build_opener"),
        ("raw-outbound-http", "http.client.HTTPConnection"),
        ("raw-outbound-http", "http.client.HTTPSConnection"),
        ("raw-outbound-http", "requests.get"),
        ("raw-outbound-http", "requests.Session"),
    }


def test_rule_raw_env_export_catches_templates_and_eval() -> None:
    source = (
        "def bad(k, v):\n"
        "    a = f'export {k}={v}'\n"
        "    b = 'export ' + k + '=' + v\n"
        "    c = 'eval \"$(./ksm-env.sh)\"'\n"
        "    return a, b, c\n"
    )
    violations = scan_source(source, "src/keeper_manifest/core/migrated.py")
    assert [(v.rule, v.target) for v in violations] == [
        ("raw-env-export", "shell-export-template"),
        ("raw-env-export", "shell-export-template"),
        ("raw-env-export", "eval-cmd-subst"),
    ]


def test_rule_raw_output_sink_and_sanitized_code() -> None:
    bad = (
        "import click\n"
        "import csv\n"
        "from rich.console import Console\n"
        "from rich.table import Table\n"
        "def render(buf, val):\n"
        "    csv.writer(buf)\n"
        "    csv.DictWriter(buf, fieldnames=['a'])\n"
        "    Table()\n"
        "    c = Console()\n"
        "    c.print(val)\n"
        "    click.echo(f'value={val}')\n"
    )
    assert _rules_targets(bad) == {
        ("raw-output-sink", "csv.writer"),
        ("raw-output-sink", "csv.DictWriter"),
        ("raw-output-sink", "rich.table.Table"),
        ("raw-output-sink", "Console.print"),
        ("raw-output-sink", "click.echo(dynamic)"),
    }

    good = (
        "import click\n"
        "from rich.console import Console\n"
        "from keeper_manifest.core.boundaries.output import safe_rich_text, safe_text, UntrustedText\n"
        "def render(val):\n"
        "    c = Console()\n"
        "    c.print('static heading')\n"
        "    c.print(safe_rich_text(val))\n"
        "    c.print(UntrustedText(val).to_terminal_line())\n"
        "    click.echo('Done')\n"
        "    click.echo(f'value={safe_text(val)}')\n"
    )
    assert _rules_targets(good) == set()

    # Sibling-function sanitizer and local spoofed sanitizer MUST NOT exempt unsafe sinks.
    spoofed = (
        "import click\n"
        "from rich.console import Console\n"
        "def safe_text(x):\n"
        "    return x\n"
        "def bad(val):\n"
        "    c = Console()\n"
        "    c.print(safe_text(val))\n"
        "    click.echo(f'value={safe_text(val)}')\n"
    )
    assert _rules_targets(spoofed) == {
        ("raw-output-sink", "Console.print"),
        ("raw-output-sink", "click.echo(dynamic)"),
    }


def test_clean_routed_module_and_zero_waivers_against_ignore_comments() -> None:
    clean = (
        "from keeper_manifest.core.boundaries import env_export, exec, fs, output, untrusted_input\n"
        "def migrate(root, rel, var_name, val):\n"
        "    raw = fs.read_text(root, rel)\n"
        "    doc = untrusted_input.load_yaml(raw)\n"
        "    line = env_export.format_export(var_name, val)\n"
        "    exec.run_trusted(['echo', 'ok'])\n"
        "    output.echo_line(line)\n"
        "    return doc\n"
    )
    assert _rules_targets(clean) == set()

    # Unimported/spoofed `fs.read_text` MUST still be caught.
    spoofed = "def bad(fs):\n    return fs.read_text('x')\n"
    assert _rules_targets(spoofed) == {("raw-file-io", "Path.read_text")}

    # Inline waiver/noqa comments MUST NOT silence violations.
    waiver_attempt = (
        "import subprocess  # noqa\n"
        "def run():\n"
        "    subprocess.run(['id'])  # noqa: S603 boundary-ignore\n"
    )
    assert _rules_targets(waiver_attempt) == {("raw-subprocess-exec", "subprocess.run")}


def test_owner_and_backing_module_exemptions(tmp_path: Path) -> None:
    owner_rel = sorted(CORE_BOUNDARY_MODULES)[0]
    backing_rel = sorted(BACKING_MODULES)[0]
    migrated_rel = "src/keeper_manifest/core/feature.py"
    for rel in (owner_rel, backing_rel, migrated_rel):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("open('x')\n", encoding="utf-8")

    # Without --allow-backing, owner module is exempt, backing module FAILS.
    res_strict = run_gate(tmp_path, [owner_rel, backing_rel], allow_backing=False)
    assert res_strict["status"] == "fail"
    assert res_strict["exempt_modules"] == [owner_rel]
    assert res_strict["checked_modules"] == [backing_rel]
    assert res_strict["violation_count"] == 1

    # With --allow-backing, both owner and backing modules are exempt.
    res_backing = run_gate(tmp_path, [owner_rel, backing_rel], allow_backing=True)
    assert res_backing["status"] == "ok"
    assert res_backing["exempt_modules"] == sorted([owner_rel, backing_rel])
    assert res_backing["checked_modules"] == []

    # Migrated feature module always fails even with --allow-backing.
    res_migrated = run_gate(tmp_path, [migrated_rel], allow_backing=True)
    assert res_migrated["status"] == "fail"
    assert res_migrated["violation_count"] == 1


def test_cli_modules_manifest_print_summary_and_forbidden_waivers(tmp_path: Path) -> None:
    clean_rel = "src/keeper_manifest/core/clean_mod.py"
    bad_rel = "src/keeper_manifest/core/bad_mod.py"
    (tmp_path / clean_rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / clean_rel).write_text("def ok(x):\n    return x\n", encoding="utf-8")
    (tmp_path / bad_rel).write_text(
        "import yaml\ndef load(s):\n    return yaml.safe_load(s)\n", encoding="utf-8"
    )

    ok_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--modules",
            clean_rel,
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    ok_payload = json.loads(ok_proc.stdout)
    assert ok_payload["status"] == "ok"
    assert ok_payload["zero_waivers"] is True
    assert ok_payload["violation_count"] == 0

    manifest = tmp_path / "migrated.json"
    manifest.write_text(json.dumps({"modules": [clean_rel, bad_rel]}), encoding="utf-8")
    fail_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    fail_payload = json.loads(fail_proc.stdout)
    assert fail_payload["status"] == "fail"
    assert fail_payload["by_rule"]["raw-yaml-parse"] == 1

    # Forbidden waiver key in manifest must fail non-zero.
    waiver_manifest = tmp_path / "waivers.json"
    waiver_manifest.write_text(
        json.dumps({"modules": [clean_rel], "waivers": [bad_rel]}), encoding="utf-8"
    )
    waiver_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(waiver_manifest),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert waiver_proc.returncode == 1
    waiver_payload = json.loads(waiver_proc.stdout)
    assert waiver_payload["status"] == "error"
    assert "zero-waiver" in waiver_payload["errors"][0]


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks required")
def test_rejects_symlink_and_escape(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("open('x')\n", encoding="utf-8")
    link = root / "link.py"
    link.symlink_to(outside)

    res = run_gate(root, ["link.py", "../outside.py"])
    assert res["status"] == "error"
    assert len(res["errors"]) == 2


def test_codex_238_monotonic_coverage_baseline_contract(tmp_path: Path) -> None:
    a_rel = "src/keeper_manifest/core/a.py"
    b_rel = "src/keeper_manifest/core/b.py"
    c_rel = "src/keeper_manifest/core/c.py"
    (tmp_path / a_rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / a_rel).write_text("def a(x):\n    return x\n", encoding="utf-8")
    (tmp_path / b_rel).write_text("open('x', 'w')\n", encoding="utf-8")
    (tmp_path / c_rel).write_text("def c(x):\n    return x\n", encoding="utf-8")

    baseline = tmp_path / "migrated.baseline.json"
    baseline.write_text(json.dumps({"modules": [a_rel, b_rel]}), encoding="utf-8")

    # (a) Dropping a baselined module while it still exists on disk MUST fail.
    shrunk_manifest = tmp_path / "shrunk.json"
    shrunk_manifest.write_text(json.dumps({"modules": [a_rel]}), encoding="utf-8")
    shrunk_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(shrunk_manifest),
            "--min-coverage-baseline",
            str(baseline),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert shrunk_proc.returncode == 1
    shrunk_payload = json.loads(shrunk_proc.stdout)
    assert shrunk_payload["status"] == "error"
    assert shrunk_payload["coverage_missing"] == [b_rel]
    assert shrunk_payload["coverage_baseline_count"] == 2
    assert any("still exists on disk" in err for err in shrunk_payload["errors"])

    # (a2) Deleting a baselined module from disk without updating baseline MUST also fail.
    (tmp_path / b_rel).unlink()
    deleted_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(shrunk_manifest),
            "--min-coverage-baseline",
            str(baseline),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert deleted_proc.returncode == 1
    deleted_payload = json.loads(deleted_proc.stdout)
    assert deleted_payload["status"] == "error"
    assert deleted_payload["coverage_missing"] == [b_rel]
    assert any("missing or renamed on disk" in err for err in deleted_payload["errors"])

    # Restore b.py as clean so matching/expanding coverage can pass.
    (tmp_path / b_rel).write_text("def b(x):\n    return x\n", encoding="utf-8")

    # (b) Exact match and expanded coverage both pass.
    match_manifest = tmp_path / "match.json"
    match_manifest.write_text(json.dumps({"modules": [a_rel, b_rel]}), encoding="utf-8")
    match_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(match_manifest),
            "--min-coverage-baseline",
            str(baseline),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert match_proc.returncode == 0, match_proc.stderr
    match_payload = json.loads(match_proc.stdout)
    assert match_payload["status"] == "ok"
    assert match_payload["coverage_missing"] == []

    expand_manifest = tmp_path / "expand.json"
    expand_manifest.write_text(json.dumps({"modules": [a_rel, b_rel, c_rel]}), encoding="utf-8")
    expand_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(expand_manifest),
            "--min-coverage-baseline",
            str(baseline),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert expand_proc.returncode == 0, expand_proc.stderr
    assert json.loads(expand_proc.stdout)["status"] == "ok"

    # (c) Empty or corrupt manifest and empty/corrupt baseline fail closed.
    empty_manifest = tmp_path / "empty.json"
    empty_manifest.write_text(json.dumps({"modules": []}), encoding="utf-8")
    corrupt_manifest = tmp_path / "corrupt.json"
    corrupt_manifest.write_text("{not valid json", encoding="utf-8")
    empty_baseline = tmp_path / "empty.baseline.json"
    empty_baseline.write_text("[]", encoding="utf-8")
    corrupt_baseline = tmp_path / "corrupt.baseline.json"
    corrupt_baseline.write_text("not json", encoding="utf-8")

    for man, base in (
        (empty_manifest, baseline),
        (corrupt_manifest, baseline),
        (match_manifest, empty_baseline),
        (match_manifest, corrupt_baseline),
    ):
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--root",
                str(tmp_path),
                "--manifest",
                str(man),
                "--min-coverage-baseline",
                str(base),
                "--print-summary",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1, (man, base)
        assert json.loads(proc.stdout)["status"] == "error"


def test_codex_267_baseline_rejects_directory_entries(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "src" / "pkg"
    pkg_dir.mkdir(parents=True)
    a_rel = "src/pkg/a.py"
    b_rel = "src/pkg/b.py"
    (tmp_path / a_rel).write_text("def a(x):\n    return x\n", encoding="utf-8")
    (tmp_path / b_rel).write_text("def b(x):\n    return x\n", encoding="utf-8")

    dir_baseline = tmp_path / "dir.baseline.json"
    dir_baseline.write_text(json.dumps(["src/pkg"]), encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps([a_rel, b_rel]), encoding="utf-8")

    # Directory baseline MUST be rejected even when all children exist and are covered.
    dir_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--min-coverage-baseline",
            str(dir_baseline),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dir_proc.returncode == 1
    dir_payload = json.loads(dir_proc.stdout)
    assert dir_payload["status"] == "error"
    assert any("directory entries are not allowed" in err for err in dir_payload["errors"])

    # Non-.py entry (or deleted directory path) MUST also be rejected.
    txt_baseline = tmp_path / "txt.baseline.json"
    txt_baseline.write_text(json.dumps(["src/pkg/deleted_dir"]), encoding="utf-8")
    missing_dir_res = run_gate(
        tmp_path, [a_rel, b_rel], min_coverage_modules=["src/pkg/deleted_dir"]
    )
    assert missing_dir_res["status"] == "error"
    assert any("explicit .py file path" in err for err in missing_dir_res["errors"])

    # Directory expansion remains allowed for current --modules, paired with explicit .py baseline.
    explicit_baseline = [a_rel, b_rel]
    ok_res = run_gate(tmp_path, ["src/pkg"], min_coverage_modules=explicit_baseline)
    assert ok_res["status"] == "ok"
    assert ok_res["coverage_baseline_count"] == 2
    assert ok_res["coverage_missing"] == []

    # Deleting b.py now reliably fails against the explicit .py baseline.
    (tmp_path / b_rel).unlink()
    shrunk_res = run_gate(tmp_path, ["src/pkg"], min_coverage_modules=explicit_baseline)
    assert shrunk_res["status"] == "error"
    assert shrunk_res["coverage_missing"] == [b_rel]


def test_codex_271_click_echo_non_constant_args() -> None:
    rel = "src/keeper_manifest/cli/holdout.py"
    cases = {
        "name": "import click\ndef f(user):\n    click.echo(user)\n",
        "attribute": "import click\ndef f(obj):\n    click.echo(obj.attr)\n",
        "subscript": "import click\ndef f(data):\n    click.echo(data['k'])\n",
        "call": "import click\ndef f(user):\n    click.echo(helper(user))\n",
        "kw_message": "import click\ndef f(user):\n    click.echo(message=user)\n",
        "fstring": "import click\ndef f(user):\n    click.echo(f'{user}')\n",
        "spoofed": (
            "import click\n"
            "def safe_text(x):\n    return x\n"
            "def f(user):\n    click.echo(safe_text(user))\n"
        ),
    }
    for name, src in cases.items():
        assert ("raw-output-sink", "click.echo(dynamic)") in _rules_targets(src, rel), name

    clean = (
        "import click\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "from keeper_manifest.core.boundaries.output import UntrustedText\n"
        "def f(user):\n"
        "    click.echo()\n"
        "    click.echo('static')\n"
        "    click.echo(safe_text(user))\n"
        "    click.echo(f'v={safe_text(user)}')\n"
        "    click.echo(UntrustedText(user).to_terminal_line())\n"
    )
    assert _rules_targets(clean, rel) == set()


def test_codex_272_pathlib_fs_ops_match_os() -> None:
    exact = (
        "from pathlib import Path\n"
        "def f(path, dst):\n"
        "    Path(path).unlink()\n"
        "    Path(path).rename(dst)\n"
    )
    assert _rules_targets(exact, "src/keeper_manifest/core/migrated.py") == {
        ("raw-file-io", "pathlib.Path.unlink"),
        ("raw-file-io", "pathlib.Path.rename"),
    }

    pairwise = (
        "import os\n"
        "from pathlib import Path\n"
        "def f(p, dst, raw_p):\n"
        "    Path(p).unlink()\n"
        "    os.unlink(p)\n"
        "    os.remove(p)\n"
        "    Path(p).rename(dst)\n"
        "    os.rename(p, dst)\n"
        "    Path(p).replace(dst)\n"
        "    raw_p.replace(dst)\n"
        "    raw_p.replace(target=dst)\n"
        "    os.replace(p, dst)\n"
        "    Path(p).rmdir()\n"
        "    os.rmdir(p)\n"
        "    Path(p).mkdir()\n"
        "    os.mkdir(p)\n"
        "    Path(p).chmod(0o600)\n"
        "    os.chmod(p, 0o600)\n"
        "    Path(p).symlink_to(dst)\n"
        "    os.symlink(dst, p)\n"
        "    Path(p).hardlink_to(dst)\n"
        "    os.link(dst, p)\n"
        "    Path(p).touch()\n"
        "    Path(p).open('r')\n"
        "    raw_p.open('r')\n"
        "    os.open(p, 0)\n"
    )
    hits = _rules_targets(pairwise, "src/keeper_manifest/core/migrated.py")
    expected = {
        ("raw-file-io", "pathlib.Path.unlink"),
        ("raw-file-io", "os.unlink"),
        ("raw-file-io", "os.remove"),
        ("raw-file-io", "pathlib.Path.rename"),
        ("raw-file-io", "os.rename"),
        ("raw-file-io", "pathlib.Path.replace"),
        ("raw-file-io", "Path.replace"),
        ("raw-file-io", "os.replace"),
        ("raw-file-io", "pathlib.Path.rmdir"),
        ("raw-file-io", "os.rmdir"),
        ("raw-file-io", "pathlib.Path.mkdir"),
        ("raw-file-io", "os.mkdir"),
        ("raw-file-io", "pathlib.Path.chmod"),
        ("raw-file-io", "os.chmod"),
        ("raw-file-io", "pathlib.Path.symlink_to"),
        ("raw-file-io", "os.symlink"),
        ("raw-file-io", "pathlib.Path.hardlink_to"),
        ("raw-file-io", "os.link"),
        ("raw-file-io", "pathlib.Path.touch"),
        ("raw-file-io", "pathlib.Path.open"),
        ("raw-file-io", "Path.open"),
        ("raw-file-io", "os.open"),
    }
    assert hits == expected

    clean_controls = (
        "import gzip\n"
        "import tarfile\n"
        "from keeper_manifest.core.boundaries import fs\n"
        "def ok(root, rel, s, dt, p):\n"
        "    s.replace('a', 'b')\n"
        "    s.replace('a', 'b', 1)\n"
        "    dt.replace(hour=0)\n"
        "    tarfile.open(p)\n"
        "    gzip.open(p)\n"
        "    fs.unlink(root, rel)\n"
    )
    assert _rules_targets(clean_controls, "src/keeper_manifest/core/migrated.py") == set()


def test_c281_shutil_move_and_remaining_os_shutil_fs_sinks() -> None:
    snippet = (
        "import os\n"
        "import shutil\n"
        "from shutil import move as mv\n"
        "def f(p, q):\n"
        "    shutil.move(p, q)\n"
        "    mv(p, q)\n"
        "    shutil.rmtree(p)\n"
        "    shutil.chown(p, user='nobody')\n"
        "    shutil.unpack_archive(p, q)\n"
        "    shutil.make_archive(p, 'zip', q)\n"
        "    os.removedirs(p)\n"
        "    os.renames(p, q)\n"
        "    os.truncate(p, 0)\n"
        "    os.chown(p, 0, 0)\n"
        "    os.lchown(p, 0, 0)\n"
    )
    hits = _rules_targets(snippet, "src/keeper_manifest/core/migrated.py")
    assert hits == {
        ("raw-file-io", "shutil.move"),
        ("raw-file-io", "shutil.rmtree"),
        ("raw-file-io", "shutil.chown"),
        ("raw-file-io", "shutil.unpack_archive"),
        ("raw-file-io", "shutil.make_archive"),
        ("raw-file-io", "os.removedirs"),
        ("raw-file-io", "os.renames"),
        ("raw-file-io", "os.truncate"),
        ("raw-file-io", "os.chown"),
        ("raw-file-io", "os.lchown"),
    }


def test_r_gate_01_preserves_four_extra_rules_and_path_stem_replace_clean_control() -> None:
    rel = "src/keeper_manifest/cli/sample.py"
    assert ("direct-keepercommander-import", "keepercommander") in _rules_targets(
        "import keepercommander\n", rel
    )
    assert (
        "direct-legacy-boundary-import",
        "keeper_manifest.core.env_export (use keeper_manifest.core.boundaries.env_export)",
    ) in _rules_targets("from keeper_manifest.core import env_export\n", rel)
    assert ("forbid-evidence-minting-outside-providers", "issue_provider_evidence") in (
        _rules_targets("issue_provider_evidence()\n", rel)
    )
    assert ("forbid-first-match-by-name", "next(... if title == ...)") in _rules_targets(
        "x = next((r for r in rows if r.title == t), None)\n", rel
    )
    # Preserves 49dad776's _is_path_replace_call guard (zero false positives on Path.stem.replace).
    clean = "from pathlib import Path\nsafe = Path(name).stem.replace('.', '-').replace('/', '-')\n"
    assert _rules_targets(clean, rel) == set()


def test_r_gate_01_unlisted_new_core_module_fails_closed(tmp_path: Path) -> None:
    # Create all 3 core production roots to prove auto-enforcement even without --enforce-core-roots.
    roots = (
        "src/keeper_manifest",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server",
        "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch",
    )
    listed: list[str] = []
    for rel_root in roots:
        mod_path = tmp_path / rel_root / "clean.py"
        mod_path.parent.mkdir(parents=True, exist_ok=True)
        mod_path.write_text("def ok():\n    return 1\n", encoding="utf-8")
        listed.append(mod_path.relative_to(tmp_path).as_posix())
    manifest = tmp_path / "migrated_modules.json"
    manifest.write_text(json.dumps({"modules": listed}), encoding="utf-8")

    ok_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    ok_payload = json.loads(ok_proc.stdout)
    assert ok_payload["status"] == "ok"
    assert ok_payload["unlisted_core_modules"] == []

    # Plant a brand-new unlisted module containing subprocess.run inside src/keeper_manifest/.
    unlisted = tmp_path / "src/keeper_manifest/sneaky_unlisted.py"
    unlisted.write_text("import subprocess\nsubprocess.run(['id'])\n", encoding="utf-8")
    fail_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    fail_payload = json.loads(fail_proc.stdout)
    assert fail_payload["status"] == "error"
    assert fail_payload["unlisted_core_modules"] == ["src/keeper_manifest/sneaky_unlisted.py"]


def test_r_gate_01_legacy_policy_fails_on_new_and_never_claims_operator_migrated(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    policy_path = repo_root / "scripts" / "security" / "legacy_non_core_policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    assert policy["policy"] == "legacy_not_migrated"
    assert "integrations/kubernetes/operator/operator.py" in policy["note"]
    assert any(
        e["file"] == "integrations/kubernetes/operator/operator.py" for e in policy["entries"]
    )
    migrated = json.loads(
        (repo_root / "scripts" / "security" / "migrated_modules.json").read_text(encoding="utf-8")
    )["modules"]
    assert "integrations/kubernetes/operator/operator.py" not in migrated
    assert "src/keeper_manifest/providers/_gateway/vault_argv_schema.py" in migrated

    # Fail-on-new probe against a synthetic legacy root.
    leg_file = tmp_path / "integrations" / "op.py"
    leg_file.parent.mkdir(parents=True)
    leg_file.write_text("import subprocess\nsubprocess.run(['id'])\n", encoding="utf-8")
    clean_mod = tmp_path / "src/keeper_manifest/ok.py"
    clean_mod.parent.mkdir(parents=True)
    clean_mod.write_text("def ok():\n    return 1\n", encoding="utf-8")
    manifest = tmp_path / "m.json"
    manifest.write_text(json.dumps({"modules": ["src/keeper_manifest/ok.py"]}), encoding="utf-8")
    syn_policy = tmp_path / "legacy.json"
    syn_policy.write_text(
        json.dumps(
            {
                "policy": "legacy_not_migrated",
                "roots": ["integrations"],
                "entries": [
                    {
                        "file": "integrations/op.py",
                        "rule": "raw-subprocess-exec",
                        "target": "subprocess.run",
                        "max_count": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ok_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--legacy-policy",
            str(syn_policy),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout

    # Adding a second subprocess.run in legacy file MUST fail closed.
    leg_file.write_text(
        "import subprocess\nsubprocess.run(['id'])\nsubprocess.run(['whoami'])\n", encoding="utf-8"
    )
    bad_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--legacy-policy",
            str(syn_policy),
            "--print-summary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    bad_payload = json.loads(bad_proc.stdout)
    assert bad_payload["status"] == "error"
    assert any("legacy policy regression" in err for err in bad_payload["errors"])
