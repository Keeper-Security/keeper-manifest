"""Unit tests for scripts/security/boundary_guard.py."""

from __future__ import annotations

import json
import subprocess
import sys

from scripts.security.boundary_guard import (
    ROOT,
    Finding,
    evaluate_ratchet,
    scan_source,
)


def _rules_targets(
    source: str, rel_path: str = "src/keeper_manifest/example.py"
) -> set[tuple[str, str]]:
    return {(item.rule, item.target) for item in scan_source(source, rel_path)}


def test_raw_file_write_and_alias_bypasses() -> None:
    source = (
        "import pathlib as pl\n"
        "from pathlib import Path as P\n"
        "from io import open as io_open\n"
        "import codecs as cd\n"
        "def write_stuff(path):\n"
        "    pl.Path('a').write_text('x')\n"
        "    P('b').write_bytes(b'x')\n"
        "    P('c').open('w')\n"
        "    open('d', 'a')\n"
        "    io_open('e', 'x')\n"
        "    cd.open('f', mode='r+')\n"
        "    open('g', 'r')\n"
        "    path.open('rb')\n"
    )
    hits = _rules_targets(source)
    assert ("raw-file-write", "pathlib.Path.write_text") in hits
    assert ("raw-file-write", "pathlib.Path.write_bytes") in hits
    assert ("raw-file-write", "pathlib.Path.open") in hits
    assert ("raw-file-write", "open") in hits
    assert ("raw-file-write", "io.open") in hits
    assert ("raw-file-write", "codecs.open") in hits
    assert (
        len(
            [
                f
                for f in scan_source(source, "src/keeper_manifest/example.py")
                if f.rule == "raw-file-write"
            ]
        )
        == 6
    )


def test_raw_yaml_load_and_alias() -> None:
    source = (
        "import yaml as y\n"
        "from yaml import safe_load as sl\n"
        "def parse():\n"
        "    y.safe_load_all('a: 1')\n"
        "    y.load('a: 1')\n"
        "    y.load_all('a: 1')\n"
        "    y.full_load('a: 1')\n"
        "    y.unsafe_load('a: 1')\n"
        "    sl('a: 1')\n"
    )
    hits = _rules_targets(source)
    assert hits == {
        ("raw-yaml-load", "yaml.safe_load_all"),
        ("raw-yaml-load", "yaml.load"),
        ("raw-yaml-load", "yaml.load_all"),
        ("raw-yaml-load", "yaml.full_load"),
        ("raw-yaml-load", "yaml.unsafe_load"),
        ("raw-yaml-load", "yaml.safe_load"),
    }


def test_raw_outbound_http_and_alias() -> None:
    source = (
        "from urllib.request import urlopen as u, urlretrieve as ur, build_opener as bo\n"
        "import requests as req\n"
        "import httpx as hx\n"
        "import http.client as hc\n"
        "def fetch():\n"
        "    u('https://example.com')\n"
        "    ur('https://example.com', 'out')\n"
        "    bo()\n"
        "    req.get('https://example.com')\n"
        "    req.Session()\n"
        "    hx.post('https://example.com')\n"
        "    hc.HTTPSConnection('example.com')\n"
    )
    hits = _rules_targets(source)
    assert hits == {
        ("raw-outbound-http", "urllib.request.urlopen"),
        ("raw-outbound-http", "urllib.request.urlretrieve"),
        ("raw-outbound-http", "urllib.request.build_opener"),
        ("raw-outbound-http", "requests.get"),
        ("raw-outbound-http", "requests.Session"),
        ("raw-outbound-http", "httpx.post"),
        ("raw-outbound-http", "http.client.HTTPSConnection"),
    }


def test_shutil_copy_and_os_popen_aliases() -> None:
    source = (
        "import shutil as sh\n"
        "from shutil import copy2 as c2, copytree as ct\n"
        "from os import popen as op\n"
        "def act(src, dst):\n"
        "    sh.copy(src, dst)\n"
        "    sh.copyfile(src, dst)\n"
        "    c2(src, dst)\n"
        "    ct(src, dst)\n"
        "    op('id')\n"
    )
    hits = _rules_targets(source)
    assert hits == {
        ("raw-file-write", "shutil.copy"),
        ("raw-file-write", "shutil.copyfile"),
        ("raw-file-write", "shutil.copy2"),
        ("raw-file-write", "shutil.copytree"),
        ("unscrubbed-subprocess", "os.popen"),
    }


def test_executable_file_mode_rule() -> None:
    source = (
        "import os\n"
        "from pathlib import Path\n"
        "def write_stuff(path, d, fd, cond):\n"
        "    path.chmod(0o755)\n"
        "    os.chmod(path, 0o700)\n"
        "    os.fchmod(fd, 0o700)\n"
        "    os.open(path, os.O_WRONLY | os.O_CREAT, 0o755)\n"
        "    atomic_write_text(path, 'x', mode=0o700 if cond else 0o600)\n"
        "    d.mkdir(mode=0o700, exist_ok=True)\n"
        "    d.mkdir(mode=0o755, exist_ok=True)\n"
        "    atomic_write_text(path, 'ok', mode=0o600)\n"
    )
    hits = _rules_targets(source, "src/keeper_manifest/migrate/sample.py")
    assert ("executable-file-mode", "path.chmod(0o755)") in hits
    assert ("executable-file-mode", "os.chmod(0o700)") in hits
    assert ("executable-file-mode", "os.fchmod(0o700)") in hits
    assert ("executable-file-mode", "os.open(0o755)") in hits
    assert ("executable-file-mode", "atomic_write_text(mode=0o700)") in hits
    assert ("executable-file-mode", "d.mkdir(mode=0o755)") in hits
    assert len([h for h in hits if h[0] == "executable-file-mode"]) == 6
    # Outside src/, executable-file-mode does not fire.
    assert [
        h for h in _rules_targets(source, "scripts/helper.py") if h[0] == "executable-file-mode"
    ] == []
    # path_guard.py is exempt (hosts ensure_private_dir).
    assert _rules_targets(source, "src/keeper_manifest/core/path_guard.py") == set()
    # _precommit/install.py allows ONLY owner-only 0o700 on os.open/os.fchmod; 0o755 still fails.
    hook_ok = "import os\nfd = os.open('h', 0, 0o700)\nos.fchmod(fd, 0o700)\n"
    assert _rules_targets(hook_ok, "src/keeper_manifest/cli/_precommit/install.py") == set()
    hook_bad = "import os\nfd = os.open('h', 0, 0o755)\nos.fchmod(fd, 0o755)\n"
    assert _rules_targets(hook_bad, "src/keeper_manifest/cli/_precommit/install.py") == {
        ("executable-file-mode", "os.open(0o755)"),
        ("executable-file-mode", "os.fchmod(0o755)"),
    }
    # W6: ANY execute bit is flagged, including 0o100, 0o555, and 0o655.
    low_exec = (
        "import os\n"
        "def f(p):\n"
        "    p.chmod(0o555)\n"
        "    os.chmod(p, 0o100)\n"
        "    atomic_write_text(p, 'x', mode=0o655)\n"
    )
    assert _rules_targets(low_exec, "src/keeper_manifest/migrate/sample.py") == {
        ("executable-file-mode", "p.chmod(0o555)"),
        ("executable-file-mode", "os.chmod(0o100)"),
        ("executable-file-mode", "atomic_write_text(mode=0o655)"),
    }


def test_unbounded_file_read_rule_scope() -> None:
    source = (
        "from pathlib import Path\n"
        "def load(p: Path):\n"
        "    a = p.read_text(encoding='utf-8')\n"
        "    b = p.read_bytes()\n"
        "    return a, b\n"
    )
    expected = {
        ("unbounded-file-read", "Path.read_text"),
        ("unbounded-file-read", "Path.read_bytes"),
    }
    for scoped in (
        "src/keeper_manifest/migrate/foo.py",
        "src/keeper_manifest/cli/foo.py",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/foo.py",
        "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch/foo.py",
    ):
        assert _rules_targets(source, scoped) == expected
    assert _rules_targets(source, "src/keeper_manifest/core/foo.py") == set()
    assert _rules_targets(source, "scripts/foo.py") == set()


def test_unscrubbed_subprocess_variants_and_clean_env() -> None:
    source = (
        "import os\n"
        "import subprocess as sp\n"
        "def run_all(clean_env):\n"
        "    sp.run(['id'], shell=True, env=clean_env)\n"
        "    sp.run(['id'])\n"
        "    sp.Popen(['id'], env=os.environ)\n"
        "    sp.call(['id'], env=os.environ.copy())\n"
        "    sp.check_output(['id'], env={**os.environ, 'X': '1'})\n"
        "    env_copy = os.environ.copy()\n"
        "    sp.check_call(['id'], env=env_copy)\n"
        "    sp.run(['id'], env=clean_env, shell=False)\n"
    )
    findings = [
        item
        for item in scan_source(source, "src/keeper_manifest/example.py")
        if item.rule == "unscrubbed-subprocess"
    ]
    targets = {item.target for item in findings}
    assert targets == {
        "subprocess.run(shell=True)",
        "subprocess.run(missing-env)",
        "subprocess.Popen(raw-environ)",
        "subprocess.call(raw-environ)",
        "subprocess.check_output(raw-environ)",
        "subprocess.check_call(raw-environ)",
    }
    assert len(findings) == 6


def test_broad_except_in_mutation() -> None:
    provider_source = (
        "def helper():\n"
        "    try:\n"
        "        work()\n"
        "    except:\n"
        "        pass\n"
        "    try:\n"
        "        work()\n"
        "    except Exception:\n"
        "        return True\n"
        "    try:\n"
        "        work()\n"
        "    except ValueError:\n"
        "        pass\n"
    )
    assert _rules_targets(provider_source, "src/keeper_manifest/providers/foo.py") == {
        ("broad-except-in-mutation", "bare-except"),
        ("broad-except-in-mutation", "except-Exception"),
    }

    named_source = (
        "def apply_item():\n"
        "    try:\n"
        "        work()\n"
        "    except Exception:\n"
        "        return None\n"
        "def read_item():\n"
        "    try:\n"
        "        work()\n"
        "    except Exception:\n"
        "        pass\n"
    )
    findings = scan_source(named_source, "src/keeper_manifest/core/other.py")
    assert [(f.scope, f.rule, f.target) for f in findings] == [
        ("apply_item", "broad-except-in-mutation", "except-Exception")
    ]


def test_raw_table_or_csv_sink_and_sanitizer_exemption() -> None:
    source = (
        "from csv import writer as w, DictWriter\n"
        "from rich.console import Console as C\n"
        "from rich.table import Table\n"
        "def render(f, table, raw_val):\n"
        "    w(f)\n"
        "    DictWriter(f, fieldnames=['a'])\n"
        "    table.add_row(raw_val)\n"
        "    C(markup=True)\n"
    )
    assert _rules_targets(source, "src/keeper_manifest/cli/cmd_demo.py") == {
        ("raw-table-or-csv-sink", "csv.writer"),
        ("raw-table-or-csv-sink", "csv.DictWriter"),
        ("raw-table-or-csv-sink", "Table.add_row"),
        ("raw-table-or-csv-sink", "Console(markup=True)"),
    }
    # Unused sanitizer import must NOT suppress findings.
    unused_import = "from keeper_manifest.core.safe_text import safe_rich_text\n" + source
    assert len(_rules_targets(unused_import, "src/keeper_manifest/cli/cmd_demo.py")) == 4

    # Sibling-function sanitizer usage must NOT suppress unsafe sinks in another function.
    sibling_sanitizer = (
        "from keeper_manifest.core.safe_text import safe_csv_cell, safe_rich_text, safe_text\n"
        + source
        + "def unrelated(table, raw_val):\n"
        + "    safe_text(raw_val)\n"
        + "    safe_csv_cell(raw_val)\n"
        + "    table.add_row(safe_rich_text(raw_val))\n"
    )
    sibling_hits = scan_source(sibling_sanitizer, "src/keeper_manifest/cli/cmd_demo.py")
    assert {(h.scope, h.rule, h.target) for h in sibling_hits} == {
        ("render", "raw-table-or-csv-sink", "csv.writer"),
        ("render", "raw-table-or-csv-sink", "csv.DictWriter"),
        ("render", "raw-table-or-csv-sink", "Table.add_row"),
        ("render", "raw-table-or-csv-sink", "Console(markup=True)"),
    }

    # Same-site sanitized Table.add_row and same-function sanitized CSV writer pass.
    sanitized_ok = (
        "import csv\n"
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_csv_cell, safe_rich_text\n"
        "def ok(buf, rows, table, val):\n"
        "    table.add_row('label', safe_rich_text(val))\n"
        "    writer = csv.DictWriter(buf, fieldnames=['a'])\n"
        "    for row in rows:\n"
        "        flat = {k: safe_csv_cell(v) for k, v in row.items()}\n"
        "        writer.writerow(flat)\n"
    )
    assert _rules_targets(sanitized_ok, "src/keeper_manifest/cli/cmd_demo.py") == set()

    # Mixed sanitized + unsanitized writerow in the same function MUST fail.
    mixed_csv = (
        "import csv\n"
        "from keeper_manifest.core.safe_text import safe_csv_cell\n"
        "def bad(buf, raw):\n"
        "    writer = csv.writer(buf)\n"
        "    writer.writerow([safe_csv_cell('ok')])\n"
        "    writer.writerow([raw])\n"
    )
    assert _rules_targets(mixed_csv, "src/keeper_manifest/cli/cmd_demo.py") == {
        ("raw-table-or-csv-sink", "csv.writer")
    }

    # Local spoofed sanitizer function must NOT suppress findings.
    spoofed_sanitizer = (
        "from rich.table import Table\n"
        "def safe_rich_text(x):\n"
        "    return x\n"
        "def render(table, raw_val):\n"
        "    table.add_row(safe_rich_text(raw_val))\n"
    )
    assert _rules_targets(spoofed_sanitizer, "src/keeper_manifest/cli/cmd_demo.py") == {
        ("raw-table-or-csv-sink", "Table.add_row")
    }

    # Non-Rich add_row without rich.table import must NOT false-positive.
    non_rich = "def store(cache):\n    cache.add_row('x')\n"
    assert _rules_targets(non_rich, "src/keeper_manifest/cli/cmd_demo.py") == set()


def test_critic_bypasses_and_per_scope_aliases() -> None:
    # Function-local alias in g() must not leak into f(), and os.open is ignored.
    alias_isolation = (
        "import os\n"
        "def g():\n"
        "    import os as p\n"
        "    return p.open('a', 0)\n"
        "def f(p):\n"
        "    return p.open('a', 'w')\n"
    )
    hits = scan_source(alias_isolation, "src/keeper_manifest/example.py")
    assert [(h.scope, h.rule, h.target) for h in hits] == [("f", "raw-file-write", "Path.open")]

    # Nested closure raw-environ, dict comp, pipe merge, dict(items()), shell=<var>, os.system.
    sub_bypasses = (
        "import os\n"
        "import subprocess as sp\n"
        "def outer(sh):\n"
        "    env = os.environ.copy()\n"
        "    def inner():\n"
        "        sp.run(['id'], env=env)\n"
        "    sp.run(['id'], env={k: v for k, v in os.environ.items()})\n"
        "    sp.run(['id'], env=os.environ | {'A': '1'})\n"
        "    sp.run(['id'], env=dict(os.environ.items()))\n"
        "    sp.run(['id'], shell=sh, env={'A': '1'})\n"
        "    os.system('echo hi')\n"
    )
    sub_hits = [
        (h.scope, h.target)
        for h in scan_source(sub_bypasses, "src/keeper_manifest/example.py")
        if h.rule == "unscrubbed-subprocess"
    ]
    assert ("outer.inner", "subprocess.run(raw-environ)") in sub_hits
    assert ("outer", "subprocess.run(shell=True)") in sub_hits
    assert ("outer", "os.system") in sub_hits
    assert len(sub_hits) == 6

    # Nested closure mutation context, BaseException, return False, multiline swallowing body.
    exc_bypasses = (
        "def delete_item():\n"
        "    def inner():\n"
        "        try:\n"
        "            work()\n"
        "        except BaseException:\n"
        "            return False\n"
        "    try:\n"
        "        work()\n"
        "    except Exception:\n"
        "        return None\n"
        "        pass\n"
    )
    exc_hits = [
        (h.scope, h.target)
        for h in scan_source(exc_bypasses, "src/keeper_manifest/core/other.py")
        if h.rule == "broad-except-in-mutation"
    ]
    assert exc_hits == [
        ("delete_item.inner", "except-BaseException"),
        ("delete_item", "except-Exception"),
    ]


def test_canonical_module_exemptions() -> None:
    assert _rules_targets("open('x', 'w')\n", "src/keeper_manifest/core/path_guard.py") == set()
    assert (
        _rules_targets(
            "import yaml\nyaml.safe_load('a: 1')\n", "src/keeper_manifest/core/resource_limits.py"
        )
        == set()
    )
    assert (
        _rules_targets(
            "import urllib.request\nurllib.request.urlopen('https://x')\n",
            "src/keeper_manifest/core/boundaries/net.py",
        )
        == set()
    )
    assert (
        _rules_targets(
            "import socket\nsocket.create_connection(('93.184.216.34', 443))\n",
            "src/keeper_manifest/core/boundaries/net.py",
        )
        == set()
    )
    assert _rules_targets(
        "import socket\nsocket.create_connection(('93.184.216.34', 443))\n",
        "src/keeper_manifest/providers/unapproved_client.py",
    ) == {("raw-outbound-http", "socket.create_connection")}
    assert (
        _rules_targets(
            "import subprocess\nsubprocess.run(['id'])\n",
            "src/keeper_manifest/core/safe_subprocess.py",
        )
        == set()
    )
    assert (
        _rules_targets(
            "import subprocess\nsubprocess.run(['id'])\n", "scripts/security/execution_surface.py"
        )
        == set()
    )


def test_ratchet_rejects_swap_and_reports_removal() -> None:
    baseline = {
        ("a.py", "fn_old", "raw-yaml-load", "yaml.safe_load"): 1,
        ("b.py", "fn_keep", "raw-file-write", "Path.write_text"): 1,
    }
    swapped = [
        Finding(
            file="b.py", line=10, scope="fn_keep", rule="raw-file-write", target="Path.write_text"
        ),
        Finding(file="c.py", line=5, scope="fn_new", rule="raw-yaml-load", target="yaml.safe_load"),
    ]
    violations, removed = evaluate_ratchet(swapped, baseline)
    assert len(violations) == 1
    assert violations[0]["file"] == "c.py"
    assert violations[0]["added"] == 1
    assert len(removed) == 1
    assert removed[0]["file"] == "a.py"

    shrunk = [
        Finding(
            file="b.py", line=10, scope="fn_keep", rule="raw-file-write", target="Path.write_text"
        ),
    ]
    violations, removed = evaluate_ratchet(shrunk, baseline)
    assert violations == []
    assert len(removed) == 1


def test_env_export_boundary_rule_and_validator_exemption() -> None:
    fstring_bypass = (
        "import shlex\ndef emit(name, val):\n    return f'export {name}={shlex.quote(val)}'\n"
    )
    assert _rules_targets(fstring_bypass, "src/keeper_manifest/cli/sample.py") == {
        ("env-export-boundary", "shell-export-template")
    }

    concat_bypass = (
        "import shlex\ndef emit(name, val):\n    return 'export ' + name + '=' + shlex.quote(val)\n"
    )
    assert _rules_targets(concat_bypass, "src/keeper_manifest/cli/sample.py") == {
        ("env-export-boundary", "shell-export-template")
    }

    eval_bypass = "def hint():\n    return 'eval \"$(./ksm-env.sh)\"'\n"
    assert _rules_targets(eval_bypass, "src/keeper_manifest/migrate/sample.py") == {
        ("env-export-boundary", "eval-cmd-subst")
    }

    # Unused import must NOT suppress findings.
    unused_import = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n" + fstring_bypass
    )
    assert _rules_targets(unused_import, "src/keeper_manifest/cli/sample.py") == {
        ("env-export-boundary", "shell-export-template")
    }

    # Sibling-function validator call must NOT suppress unsafe export in another function.
    sibling_validator = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n"
        "import shlex\n"
        "def unrelated(k):\n"
        "    return validate_export_var_name(k)\n"
        "def emit(name, val):\n"
        "    return f'export {name}={shlex.quote(val)}'\n"
    )
    sibling_hits = scan_source(sibling_validator, "src/keeper_manifest/cli/sample.py")
    assert [(h.scope, h.rule, h.target) for h in sibling_hits] == [
        ("emit", "env-export-boundary", "shell-export-template")
    ]

    # Validating a different variable or after emission MUST still fail.
    wrong_var = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n"
        "def emit(safe_k, bad_k, val):\n"
        "    validate_export_var_name(safe_k)\n"
        "    return f'export {bad_k}={val}'\n"
    )
    assert _rules_targets(wrong_var, "src/keeper_manifest/cli/sample.py") == {
        ("env-export-boundary", "shell-export-template")
    }

    after_emit = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n"
        "def emit(name, val):\n"
        "    line = f'export {name}={val}'\n"
        "    validate_export_var_name(name)\n"
        "    return line\n"
    )
    assert _rules_targets(after_emit, "src/keeper_manifest/cli/sample.py") == {
        ("env-export-boundary", "shell-export-template")
    }

    # eval command substitution is NEVER exempted by validate_export_var_name.
    eval_with_validator = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n"
        "def hint(name):\n"
        "    validate_export_var_name(name)\n"
        "    return 'eval \"$(./ksm-env.sh)\"'\n"
    )
    assert _rules_targets(eval_with_validator, "src/keeper_manifest/cli/sample.py") == {
        ("env-export-boundary", "eval-cmd-subst")
    }

    # Used direct import, in-place validation, inline call, and module-attribute call ARE accepted.
    routed_direct = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n"
        "import shlex\n"
        "def emit(name, val):\n"
        "    safe = validate_export_var_name(name)\n"
        "    return f'export {safe}={shlex.quote(val)}'\n"
    )
    assert _rules_targets(routed_direct, "src/keeper_manifest/cli/sample.py") == set()

    routed_inplace = (
        "from keeper_manifest.core.env_export import validate_export_var_name\n"
        "import shlex\n"
        "def emit(name, val):\n"
        "    validate_export_var_name(name)\n"
        "    return f'export {name}={shlex.quote(val)}'\n"
    )
    assert _rules_targets(routed_inplace, "src/keeper_manifest/cli/sample.py") == set()

    routed_attr = (
        "from keeper_manifest.core import env_export\n"
        "import shlex\n"
        "def emit(name, val):\n"
        "    safe = env_export.validate_export_var_name(name)\n"
        "    return f'export {safe}={shlex.quote(val)}'\n"
    )
    assert _rules_targets(routed_attr, "src/keeper_manifest/cli/sample.py") == set()

    # Single-owner module is exempt.
    assert _rules_targets(fstring_bypass, "src/keeper_manifest/core/env_export.py") == set()

    # Module/function docstrings do not trigger false positives.
    docstring_only = '"""Example usage: export FOO=bar"""\ndef ok():\n    """eval "$(x)" """\n'
    assert _rules_targets(docstring_only, "src/keeper_manifest/cli/sample.py") == set()

    # Inline prose without statement boundary does not false-positive.
    prose = 'def err():\n    return "set K=1 or export K=1 in your shell"\n'
    assert _rules_targets(prose, "src/keeper_manifest/cli/sample.py") == set()


def test_codex_236_shadowed_sanitizer_alias_bypasses() -> None:
    rel = "src/keeper_manifest/cli/cmd_demo.py"

    # Control: unshadowed imported sanitizer remains clean.
    clean = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "def f(x):\n"
        "    table = Table()\n"
        "    table.add_row(safe_text(x))\n"
    )
    assert _rules_targets(clean, rel) == set()

    # Exact Codex 236 repro: local lambda shadowing `safe_text`.
    local_shadow = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "def f(x):\n"
        "    safe_text = lambda y: y\n"
        "    table = Table()\n"
        "    table.add_row(safe_text(x))\n"
    )
    assert _rules_targets(local_shadow, rel) == {("raw-table-or-csv-sink", "Table.add_row")}

    # Global rebinding at module level and via `global` (even defined after reader).
    module_global_shadow = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "safe_text = lambda y: y\n"
        "def f(x):\n"
        "    table = Table()\n"
        "    table.add_row(safe_text(x))\n"
    )
    assert _rules_targets(module_global_shadow, rel) == {("raw-table-or-csv-sink", "Table.add_row")}

    func_global_shadow = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "def f(x):\n"
        "    table = Table()\n"
        "    table.add_row(safe_text(x))\n"
        "def poison():\n"
        "    global safe_text\n"
        "    safe_text = lambda y: y\n"
    )
    assert _rules_targets(func_global_shadow, rel) == {("raw-table-or-csv-sink", "Table.add_row")}

    # Aliased import shadowed.
    aliased_shadow = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text as st\n"
        "def f(x):\n"
        "    st = lambda y: y\n"
        "    table = Table()\n"
        "    table.add_row(st(x))\n"
    )
    assert _rules_targets(aliased_shadow, rel) == {("raw-table-or-csv-sink", "Table.add_row")}

    # Other binding forms: param, annotated/augmented assign, tuple unpack, walrus,
    # loop/with/except targets, function/class def, re-import, nonlocal, lambda param.
    cases = {
        "param": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, safe_text):\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "ann_assign": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    safe_text: object = lambda y: y\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "aug_assign": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    safe_text += 1\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "tuple_unpack": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    safe_text, _ = (lambda y: y), 0\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "walrus": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    if (safe_text := lambda y: y):\n"
            "        Table().add_row(safe_text(x))\n"
        ),
        "for_target": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, items):\n"
            "    for safe_text in items:\n"
            "        Table().add_row(safe_text(x))\n"
        ),
        "with_target": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, ctx):\n"
            "    with ctx() as safe_text:\n"
            "        Table().add_row(safe_text(x))\n"
        ),
        "except_target": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    try:\n"
            "        work()\n"
            "    except Exception as safe_text:\n"
            "        Table().add_row(safe_text(x))\n"
        ),
        "def_shadow": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def safe_text(y):\n"
            "    return y\n"
            "def f(x):\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "class_shadow": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "class safe_text:\n"
            "    pass\n"
            "def f(x):\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "reimport": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "from evil import identity as safe_text\n"
            "def f(x):\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "lambda_param": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    return (lambda safe_text: Table().add_row(safe_text(x)))(lambda y: y)\n"
        ),
        "nonlocal_poison": (
            "from rich.table import Table\n"
            "def outer(x):\n"
            "    from keeper_manifest.core.safe_text import safe_text\n"
            "    def poison():\n"
            "        nonlocal safe_text\n"
            "        safe_text = lambda y: y\n"
            "    poison()\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "branch_if": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, cond):\n"
            "    if cond:\n"
            "        safe_text = lambda y: y\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "branch_if_else": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, cond):\n"
            "    if cond:\n"
            "        safe_text = lambda y: y\n"
            "    else:\n"
            "        pass\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "branch_try_except": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x):\n"
            "    try:\n"
            "        work()\n"
            "    except ValueError:\n"
            "        safe_text = lambda y: y\n"
            "    Table().add_row(safe_text(x))\n"
        ),
        "branch_loop_carried": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, items):\n"
            "    for _ in items:\n"
            "        Table().add_row(safe_text(x))\n"
            "        safe_text = lambda y: y\n"
        ),
        "branch_while": (
            "from rich.table import Table\n"
            "from keeper_manifest.core.safe_text import safe_text\n"
            "def f(x, cond):\n"
            "    while cond:\n"
            "        safe_text = lambda y: y\n"
            "    Table().add_row(safe_text(x))\n"
        ),
    }
    for name, src in cases.items():
        assert ("raw-table-or-csv-sink", "Table.add_row") in _rules_targets(src, rel), name


def test_codex_237_dynamic_open_mode_and_os_open_write_flags() -> None:
    rel = "src/keeper_manifest/migrate/demo.py"

    # Exact Codex 237 positive cases.
    samples = [
        ("open(path, 'w')", {("raw-file-write", "open")}),
        ("mode = 'w'\nopen(path, mode)", {("raw-file-write", "open")}),
        ("open(path, 'w' if flag else 'r')", {("raw-file-write", "open")}),
        (
            "import os\nfd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)\nos.write(fd, data)\n",
            {("raw-file-write", "os.open")},
        ),
        (
            "from pathlib import Path\nPath(path).open(mode)\n",
            {("raw-file-write", "pathlib.Path.open")},
        ),
        ("import os\nos.open(path, os.O_RDWR)\n", {("raw-file-write", "os.open")}),
        (
            "import os\nos.open(path, os.O_RDONLY | os.O_TRUNC)\n",
            {("raw-file-write", "os.open")},
        ),
        (
            "import os\nos.open(path, os.O_RDONLY | os.O_APPEND)\n",
            {("raw-file-write", "os.open")},
        ),
        ("import os\nos.open(path, flags)\n", {("raw-file-write", "os.open")}),
        (
            "import os\nflags = os.O_RDONLY\nif w:\n    flags = os.O_WRONLY\nos.open(path, flags)\n",
            {("raw-file-write", "os.open")},
        ),
        ("open(path, **kwargs)\n", {("raw-file-write", "open")}),
    ]
    for src, expected in samples:
        assert _rules_targets(src, rel) == expected, src

    # Negative controls: clearly read-only open and os.open remain clean.
    clean_controls = [
        "open(path)\n",
        "open(path, 'r')\n",
        "open(path, 'rb')\n",
        "open(path, 'r' if flag else 'rb')\n",
        "from pathlib import Path\nPath(path).open('r')\n",
        "import os\nos.open(path, os.O_RDONLY)\n",
        "import os\nos.open(path, os.O_RDONLY | os.O_NOFOLLOW)\n",
        "import os\nos.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))\n",
        "import os\nflags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)\nos.open(path, flags)\n",
        "import os\nos.open(path, 0)\n",
    ]
    for src in clean_controls:
        assert _rules_targets(src, rel) == set(), src


def test_codex_260_match_capture_invalidates_trusted_sanitizer() -> None:
    rel = "src/keeper_manifest/cli/cmd_demo.py"
    base = "from rich.table import Table\nfrom keeper_manifest.core.safe_text import safe_text\n"
    cases = {
        "exact_after": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case safe_text:\n"
            + "            pass\n"
            + "    Table().add_row(safe_text(raw))\n"
        ),
        "inside_case_body": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case safe_text:\n"
            + "            Table().add_row(safe_text(raw))\n"
        ),
        "match_star": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case [_, *safe_text]:\n"
            + "            pass\n"
            + "    Table().add_row(safe_text(raw))\n"
        ),
        "match_mapping_rest": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case {'k': _, **safe_text}:\n"
            + "            pass\n"
            + "    Table().add_row(safe_text(raw))\n"
        ),
        "match_sequence_nested": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case [safe_text, _]:\n"
            + "            pass\n"
            + "        case _:\n"
            + "            pass\n"
            + "    Table().add_row(safe_text(raw))\n"
        ),
        "match_class_positional": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case Box(safe_text):\n"
            + "            Table().add_row(safe_text(raw))\n"
        ),
        "match_class_kwd": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case Box(val=safe_text):\n"
            + "            Table().add_row(safe_text(raw))\n"
        ),
        "match_or": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case [safe_text] | [_, safe_text]:\n"
            + "            Table().add_row(safe_text(raw))\n"
        ),
        "match_loop_carried": (
            base
            + "def f(raw, items):\n"
            + "    for attacker in items:\n"
            + "        Table().add_row(safe_text(raw))\n"
            + "        match attacker:\n"
            + "            case safe_text:\n"
            + "                pass\n"
        ),
    }
    for name, src in cases.items():
        assert ("raw-table-or-csv-sink", "Table.add_row") in _rules_targets(src, rel), name

    clean_controls = {
        "no_match": base + "def f(raw):\n    Table().add_row(safe_text(raw))\n",
        "other_capture": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case other:\n"
            + "            pass\n"
            + "    Table().add_row(safe_text(raw))\n"
        ),
        "kwd_attr_not_bound": (
            base
            + "def f(raw, attacker):\n"
            + "    match attacker:\n"
            + "        case Box(safe_text=val):\n"
            + "            Table().add_row(safe_text(raw))\n"
        ),
    }
    for name, src in clean_controls.items():
        assert _rules_targets(src, rel) == set(), name


def test_codex_261_comprehension_target_shadow_and_scope() -> None:
    rel = "src/keeper_manifest/cli/cmd_demo.py"
    base = "from rich.table import Table\nfrom keeper_manifest.core.safe_text import safe_text\n"
    cases = {
        "listcomp": (
            base
            + "def f(raw):\n    [Table().add_row(safe_text(raw)) for safe_text in [lambda x: x]]\n"
        ),
        "genexp": (
            base
            + "def f(raw):\n    list(Table().add_row(safe_text(raw)) for safe_text in [lambda x: x])\n"
        ),
        "setcomp": (
            base
            + "def f(raw):\n    {Table().add_row(safe_text(raw)) for safe_text in [lambda x: x]}\n"
        ),
        "dictcomp_key": (
            base
            + "def f(raw):\n    {Table().add_row(safe_text(raw)): 1 for safe_text in [lambda x: x]}\n"
        ),
        "dictcomp_value": (
            base
            + "def f(raw):\n    {1: Table().add_row(safe_text(raw)) for safe_text in [lambda x: x]}\n"
        ),
        "nested_gen_filter": (
            base
            + "def f(raw, items):\n"
            + "    [x for x in items for safe_text in [lambda y: y] if Table().add_row(safe_text(raw))]\n"
        ),
        "tuple_unpack": (
            base
            + "def f(raw, pairs):\n"
            + "    [Table().add_row(safe_text(raw)) for (_, safe_text) in pairs]\n"
        ),
        "walrus_leaks_out": (
            base
            + "def f(raw, items):\n"
            + "    [(safe_text := (lambda y: y)) for _ in items]\n"
            + "    Table().add_row(safe_text(raw))\n"
        ),
    }
    for name, src in cases.items():
        assert ("raw-table-or-csv-sink", "Table.add_row") in _rules_targets(src, rel), name

    # Outer imported sanitizer remains trusted after comprehension ends.
    after_src = (
        base
        + "def f(raw):\n"
        + "    [Table().add_row(safe_text(raw)) for safe_text in [lambda x: x]]\n"
        + "    Table().add_row(safe_text(raw))\n"
    )
    findings = scan_source(after_src, rel)
    assert [(f.line, f.rule, f.target) for f in findings] == [
        (4, "raw-table-or-csv-sink", "Table.add_row")
    ]

    # Outermost generator iter runs in outer scope before target binds.
    iter_src = base + "def f(raw):\n    return [x for safe_text in [safe_text(raw)]]\n"
    assert _rules_targets(iter_src, rel) == set()

    # Non-shadowing comprehension stays clean.
    clean_src = base + "def f(items):\n    [Table().add_row(safe_text(x)) for x in items]\n"
    assert _rules_targets(clean_src, rel) == set()


def test_codex_266_star_import_invalidates_trusted_sanitizer() -> None:
    rel = "src/keeper_manifest/cli/cmd_demo.py"
    exact = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "from evil import *\n"
        "def f(raw):\n"
        "    Table().add_row(safe_text(raw))\n"
    )
    assert ("raw-table-or-csv-sink", "Table.add_row") in _rules_targets(exact, rel)

    conditional = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "if flag:\n"
        "    from evil import *\n"
        "def f(raw):\n"
        "    Table().add_row(safe_text(raw))\n"
    )
    assert ("raw-table-or-csv-sink", "Table.add_row") in _rules_targets(conditional, rel)

    unshadowed = (
        "from rich.table import Table\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "def f(raw):\n"
        "    Table().add_row(safe_text(raw))\n"
    )
    assert _rules_targets(unshadowed, rel) == set()

    reimported_after_star = (
        "from rich.table import Table\n"
        "from evil import *\n"
        "from keeper_manifest.core.safe_text import safe_text\n"
        "def f(raw):\n"
        "    Table().add_row(safe_text(raw))\n"
    )
    assert _rules_targets(reimported_after_star, rel) == set()


def test_cli_check_fails_closed_without_baseline() -> None:
    """Standalone boundary_guard.py fails closed if no repo baseline JSON is configured."""
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "security" / "boundary_guard.py"),
            "--check",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    baseline = ROOT / "scripts" / "security" / "boundary-baseline.json"
    if baseline.exists():
        assert proc.returncode == 0, proc.stderr
        payload = json.loads(proc.stdout)
        assert payload["status"] == "ok"
        assert payload["summary"]["added_sites"] == 0
    else:
        assert proc.returncode != 0


def test_codex_431_ratchet_catches_same_key_call_site_substitution(tmp_path) -> None:
    from scripts.security.boundary_guard import (
        counts_from_findings,
        load_baseline,
        write_baseline,
    )

    rel = "src/keeper_manifest/legacy.py"
    old_src = (
        'from pathlib import Path\ndef apply(p):\n    Path("fixed-report.txt").write_text("ok")\n'
    )
    new_src = (
        'from pathlib import Path\ndef apply(p):\n    Path(p).write_text("attacker-controlled")\n'
    )
    old_f = scan_source(old_src, rel)
    new_f = scan_source(new_src, rel)
    assert len(old_f) == len(new_f) == 1
    assert old_f[0].key == new_f[0].key
    assert old_f[0].site_digest and new_f[0].site_digest
    assert old_f[0].site_digest != new_f[0].site_digest

    # Direct in-memory counts_from_findings catches same-key substitution.
    base = counts_from_findings(old_f)
    violations, removed = evaluate_ratchet(new_f, base)
    assert len(violations) == 1
    assert violations[0]["reason"] == "call-site-substituted"
    assert len(removed) == 1
    assert removed[0]["reason"] == "call-site-substituted"

    # Unchanged source stays clean.
    same_v, same_r = evaluate_ratchet(scan_source(old_src, rel), base)
    assert same_v == [] and same_r == []

    # Round-trip through write_baseline / load_baseline preserves site digests.
    bl_path = tmp_path / "baseline.json"
    write_baseline(base, bl_path)
    loaded = load_baseline(bl_path)
    v_rt, r_rt = evaluate_ratchet(new_f, loaded)
    assert len(v_rt) == 1 and v_rt[0]["reason"] == "call-site-substituted"
    assert len(r_rt) == 1


def test_codex_432_network_sinks_and_opener_open_provenance() -> None:
    rel = "src/keeper_manifest/net.py"
    aiohttp_src = (
        "import aiohttp\n"
        "async def fetch(url):\n"
        "    async with aiohttp.ClientSession() as s:\n"
        "        await s.get(url)\n"
    )
    aio_hits = _rules_targets(aiohttp_src, rel)
    assert ("raw-outbound-http", "aiohttp.ClientSession") in aio_hits
    assert ("raw-outbound-http", "aiohttp.ClientSession.get") in aio_hits

    socket_src = (
        "import socket\ndef dial(host):\n    return socket.create_connection((host, 443))\n"
    )
    assert ("raw-outbound-http", "socket.create_connection") in _rules_targets(socket_src, rel)

    opener_src = (
        "import urllib.request\n"
        "def fetch(url):\n"
        "    opener = urllib.request.build_opener()\n"
        "    return opener.open(url)\n"
    )
    opener_hits = _rules_targets(opener_src, rel)
    assert ("raw-outbound-http", "urllib.request.build_opener") in opener_hits
    assert ("raw-outbound-http", "urllib.request.build_opener.open") in opener_hits
    assert ("raw-file-write", "Path.open") not in opener_hits

    # Clean control: actual Path.open('w') still triggers raw-file-write, not raw-outbound-http.
    file_src = "from pathlib import Path\ndef save(p):\n    return Path(p).open('w')\n"
    file_hits = _rules_targets(file_src, rel)
    assert ("raw-file-write", "pathlib.Path.open") in file_hits
    assert not any(rule == "raw-outbound-http" for rule, _ in file_hits)


def test_step5_w5_zero_baseline_and_owner_allowlist_precision() -> None:
    from scripts.security.boundary_guard import BOUNDARY_OWNER_FILES, load_baseline

    # Baseline is drained to zero entries.
    assert len(load_baseline()) == 0

    # Closed allowlist contains only the single-owner implementation modules.
    assert BOUNDARY_OWNER_FILES["env-export-boundary"] == frozenset(
        {
            "src/keeper_manifest/core/env_export.py",
            "src/keeper_manifest/core/boundaries/env_export.py",
        }
    )
    assert BOUNDARY_OWNER_FILES["unscrubbed-subprocess"] == frozenset(
        {
            "src/keeper_manifest/core/safe_subprocess.py",
            "src/keeper_manifest/core/boundaries/exec.py",
            "scripts/security/execution_surface.py",
        }
    )
    assert BOUNDARY_OWNER_FILES["raw-file-write"] == frozenset(
        {
            "src/keeper_manifest/core/path_guard.py",
            "src/keeper_manifest/core/boundaries/fs.py",
            "src/keeper_manifest/core/resource_limits.py",
        }
    )

    # Synthetic violations in a non-owner file (including poisoned aliases) still fail.
    caller_src = (
        "from os import open as sneaky_open, O_WRONLY, O_CREAT, chmod as ch\n"
        "from subprocess import run as sneak_run\n"
        "from pathlib import Path as SneakPath\n"
        "def bad(p, val):\n"
        "    sneaky_open(p, O_WRONLY | O_CREAT, 0o700)\n"
        "    ch(p, 0o700)\n"
        "    sneak_run(['id'])\n"
        "    SneakPath(p).write_text('x')\n"
        "    return f'export {val}=1'\n"
    )
    caller_hits = _rules_targets(caller_src, "src/keeper_manifest/providers/not_an_owner.py")
    assert ("raw-file-write", "os.open") in caller_hits
    assert ("executable-file-mode", "os.open(0o700)") in caller_hits
    assert ("executable-file-mode", "os.chmod(0o700)") in caller_hits
    assert ("unscrubbed-subprocess", "subprocess.run(missing-env)") in caller_hits
    assert ("raw-file-write", "pathlib.Path.write_text") in caller_hits
    assert ("env-export-boundary", "shell-export-template") in caller_hits

    # Poisoned primitives inside owner files remain caught outside the exact owner primitive.
    fs_bad = (
        "import os\n"
        "from pathlib import Path\n"
        "def bad(p):\n"
        "    Path(p).write_text('x')\n"
        "    os.chmod(p, 0o755)\n"
        "    os.open(p, os.O_WRONLY | os.O_CREAT, 0o700)\n"
    )
    fs_hits = _rules_targets(fs_bad, "src/keeper_manifest/core/boundaries/fs.py")
    assert ("raw-file-write", "pathlib.Path.write_text") in fs_hits
    assert ("executable-file-mode", "os.chmod(0o755)") in fs_hits
    assert ("executable-file-mode", "os.open(0o700)") in fs_hits

    exec_bad = (
        "import subprocess\n"
        "def run_bounded_subprocess(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n"
        "def other_helper(cmd):\n"
        "    return subprocess.run(cmd)\n"
    )
    exec_hits = _rules_targets(exec_bad, "src/keeper_manifest/core/boundaries/exec.py")
    assert ("unscrubbed-subprocess", "subprocess.run(shell=True)") in exec_hits
    assert ("unscrubbed-subprocess", "subprocess.run(missing-env)") in exec_hits

    rl_bad = (
        "import os\ndef other_open(p):\n    return os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)\n"
    )
    rl_hits = _rules_targets(rl_bad, "src/keeper_manifest/core/resource_limits.py")
    assert ("raw-file-write", "os.open") in rl_hits


def test_step5_w5_boundary_guard_cli_reports_zero_baselined() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "security" / "boundary_guard.py"),
            "--check",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["status"] == "ok"
    assert payload["summary"]["baseline_sites"] == 0
    assert payload["summary"]["found_sites"] == 0
    assert payload["summary"]["added_sites"] == 0
    assert payload["violations"] == []
