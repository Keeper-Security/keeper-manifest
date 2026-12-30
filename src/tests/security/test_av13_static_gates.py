"""Positive and negative unit tests for AV #13 static AST rules in Python gates."""

from __future__ import annotations

from scripts.security import boundary_guard, core_boundary_gate


def _bg_rules(
    source: str, rel: str = "src/keeper_manifest/providers/example.py"
) -> list[tuple[str, str]]:
    return [(f.rule, f.target) for f in boundary_guard.scan_source(source, rel)]


def _cbg_rules(
    source: str, rel: str = "src/keeper_manifest/core/example.py"
) -> set[tuple[str, str]]:
    return {(v.rule, v.target) for v in core_boundary_gate.scan_source(source, rel)}


def test_boundary_guard_fail_open_priv_bool_default_positive() -> None:
    bad = (
        "def resolve(row, flag, x):\n"
        "    a = row.get('cascade', True)\n"
        "    b = row.get('manage_users', default=True)\n"
        "    c = row.get('can_edit') or True\n"
        "    d = flag or True if row.get('can_share') else False\n"
        "    is_admin = x or True\n"
        "    restrict_edit = row.get(k, True)\n"
        "    e = row.get('allow_export', True)\n"
        "    f = row.get('is_owner') or True\n"
        "    return a, b, c, d, is_admin, restrict_edit, e, f\n"
    )
    hits = _bg_rules(bad)
    priv_hits = [target for rule, target in hits if rule == "fail-open-priv-bool-default"]
    assert ".get('cascade', True)" in priv_hits
    assert ".get('manage_users', True)" in priv_hits
    assert "can_edit or True" in priv_hits
    assert "is_admin or True" in priv_hits
    assert "restrict_edit=.get(..., True)" in priv_hits
    assert ".get('allow_export', True)" in priv_hits
    assert "is_owner or True" in priv_hits


def test_boundary_guard_fail_open_priv_bool_default_negative() -> None:
    good = (
        "def resolve(row, ui_flag, allow_retry, allow_logging):\n"
        "    a = row.get('cascade', False)\n"
        "    b = row.get('manage_users') or False\n"
        "    c = row.get('verbose', True)\n"
        "    d = ui_flag or True\n"
        "    e = allow_retry or True\n"
        "    f = row.get('allow_logging', True)\n"
        "    g = row.get('allow_ui', True)\n"
        "    h = row.get('is_ownership_marker', True)\n"
        "    return a, b, c, d, e, f, g, h\n"
    )
    hits = [f for f in _bg_rules(good) if f[0] == "fail-open-priv-bool-default"]
    assert hits == []


def test_boundary_guard_lossy_priv_flag_collapse_positive() -> None:
    bad = (
        "def collapse(roles, shares, perms):\n"
        "    a = any(r.get('cascade') for r in roles)\n"
        "    b = any(bool(s.can_edit) for s in shares)\n"
        "    c = all(p['manage_users'] for p in perms)\n"
        "    d = any(r.is_admin or r.can_share for r in roles)\n"
        "    e = all(r.get('restrict_view') == True for r in roles)\n"
        "    return a, b, c, d, e\n"
    )
    hits = _bg_rules(bad)
    collapse_hits = [target for rule, target in hits if rule == "lossy-priv-flag-collapse"]
    assert "any(...cascade...)" in collapse_hits
    assert "any(...can_edit...)" in collapse_hits
    assert "all(...manage_users...)" in collapse_hits
    assert "any(...is_admin...)" in collapse_hits
    assert "all(...restrict_view...)" in collapse_hits


def test_boundary_guard_lossy_priv_flag_collapse_negative() -> None:
    good = (
        "def validate(native, payload, fields, lines, allow_keeper_uri):\n"
        "    t1 = any(type(native.get(k)) is not bool for k in ('manage_records', 'manage_users'))\n"
        "    t2 = all(isinstance(payload.get(k), bool) for k in ('can_edit', 'can_share'))\n"
        "    post = all(\n"
        "        native[k] is bool(payload.get(k, False))\n"
        "        for k in ('manage_records', 'manage_users')\n"
        "    )\n"
        "    drift = any(\n"
        "        bool(payload[f]) != bool(native[f])\n"
        "        for f in ('restrict_edit', 'restrict_share')\n"
        "    )\n"
        "    marker = any(is_ownership_marker_label(f.get('label')) for f in fields)\n"
        "    outer = all(allow_keeper_uri and bool(line) for line in lines)\n"
        "    return t1, t2, post, drift, marker, outer\n"
    )
    hits = [f for f in _bg_rules(good) if f[0] == "lossy-priv-flag-collapse"]
    assert hits == []


def test_core_boundary_gate_expanded_name_keys_and_dict_comp() -> None:
    bad = (
        "def resolve(rows, roles, teams, users, nodes, policies, target):\n"
        "    a = next((r for r in rows if r.display_name == target), None)\n"
        "    b = next((r for r in rows if r.get('displayname') == target), None)\n"
        "    c = next((r for r in rows if r['username'].lower() == target), None)\n"
        "    d = next((r for r in rows if r.alias == target), None)\n"
        "    e = next((r for r in rows if r.user_email.casefold() == target), None)\n"
        "    f = next((r for r in rows if r.policy_name == target), None)\n"
        "    g = {r.name.lower(): r for r in roles}\n"
        "    h = {t.get('display_name'): t for t in teams}\n"
        "    i = {u.username.strip(): u for u in users}\n"
        "    j = {n['node_name']: n for n in nodes}\n"
        "    k = {p.policy_name: p for p in policies}\n"
        "    return a, b, c, d, e, f, g, h, i, j, k\n"
    )
    hits = _cbg_rules(bad)
    assert ("forbid-first-match-by-name", "next(... if display_name == ...)") in hits
    assert ("forbid-first-match-by-name", "next(... if displayname == ...)") in hits
    assert ("forbid-first-match-by-name", "next(... if username == ...)") in hits
    assert ("forbid-first-match-by-name", "next(... if alias == ...)") in hits
    assert ("forbid-first-match-by-name", "next(... if user_email == ...)") in hits
    assert ("forbid-first-match-by-name", "next(... if policy_name == ...)") in hits
    assert ("forbid-name-keyed-dict-comp", "{name: ... for ...}") in hits
    assert ("forbid-name-keyed-dict-comp", "{display_name: ... for ...}") in hits
    assert ("forbid-name-keyed-dict-comp", "{username: ... for ...}") in hits
    assert ("forbid-name-keyed-dict-comp", "{node_name: ... for ...}") in hits
    assert ("forbid-name-keyed-dict-comp", "{policy_name: ... for ...}") in hits

    good = (
        "def safe(roles, eso_stores, uid):\n"
        "    a = next((r for r in roles if r.uid_ref == uid), None)\n"
        "    b = {r.uid_ref: r for r in roles}\n"
        "    c = {store.name: store for store in eso_stores}\n"
        "    return a, b, c\n"
    )
    assert _cbg_rules(good) == set()
