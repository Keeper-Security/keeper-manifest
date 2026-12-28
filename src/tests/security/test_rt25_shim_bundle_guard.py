"""Security and normal-use regression tests for RT-25 (shim/_bundle.py output_dir guards)."""

from __future__ import annotations

from pathlib import Path

import pytest

from keeper_manifest.shim._bundle import _bundle_output_dir


@pytest.mark.parametrize(
    "bad_dir",
    [
        ".git",
        ".git/hooks",
        "sub/.git/hooks",
        "node_modules",
        "sub/node_modules/pkg",
        "CON",
    ],
)
def test_rt25_rejects_forbidden_output_dirs_explicit_and_manifest(
    tmp_path: Path,
    bad_dir: str,
) -> None:
    with pytest.raises(ValueError, match="forbidden|reserved|alternate"):
        _bundle_output_dir({}, tmp_path / bad_dir, base_dir=tmp_path)

    with pytest.raises(ValueError, match="forbidden|reserved|alternate"):
        _bundle_output_dir({"output_dir": bad_dir}, None, base_dir=tmp_path)


def test_rt25_rejects_manifest_dot_root(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="root"):
        _bundle_output_dir({"output_dir": "."}, None, base_dir=tmp_path)
    with pytest.raises(ValueError, match="root"):
        _bundle_output_dir({"output_dir": "./sub/.."}, None, base_dir=tmp_path)


def test_rt25_rejects_symlink_output_dir_and_ancestor(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_dir = tmp_path / "sym-out"
    sym_dir.symlink_to(outside)

    with pytest.raises(ValueError, match="symlink"):
        _bundle_output_dir({}, sym_dir, base_dir=tmp_path)
    with pytest.raises(ValueError, match="symlink"):
        _bundle_output_dir({}, sym_dir / "nested", base_dir=tmp_path)
    with pytest.raises(ValueError, match="symlink"):
        _bundle_output_dir({"output_dir": "sym-out"}, None, base_dir=tmp_path)
    with pytest.raises(ValueError, match="symlink"):
        _bundle_output_dir({"output_dir": "sym-out/nested"}, None, base_dir=tmp_path)


def test_rt25_allows_normal_subdir_and_operator_dot_dir(tmp_path: Path) -> None:
    explicit_sub = tmp_path / "evidence-out"
    assert _bundle_output_dir({}, explicit_sub, base_dir=tmp_path) == explicit_sub

    explicit_dot = tmp_path / ".compliance"
    assert _bundle_output_dir({}, explicit_dot, base_dir=tmp_path) == explicit_dot

    manifest_sub = _bundle_output_dir(
        {"output_dir": "compliance-evidence"}, None, base_dir=tmp_path
    )
    assert manifest_sub == (tmp_path / "compliance-evidence").resolve()

    manifest_dot = _bundle_output_dir({"output_dir": ".compliance"}, None, base_dir=tmp_path)
    assert manifest_dot == (tmp_path / ".compliance").resolve()


@pytest.mark.parametrize(
    "bad_dir",
    [
        "node_module\u017f",  # long s U+017F -> node_modules
        ".hu\u017fky",  # long s U+017F -> .husky
        "lib/\u017fite-packages",  # long s U+017F -> site-packages
        ".\u212aeeper",  # Kelvin sign U+212A -> .keeper
        "out\u00a0dir",  # NBSP
        "out\u200bdir",  # ZWSP
        "out\ufeffdir",  # BOM
        "out.",  # trailing dot
        "out ",  # trailing space
    ],
)
def test_rt25_rejects_unicode_casefold_invisible_and_trailing_bypass(
    tmp_path: Path,
    bad_dir: str,
) -> None:
    with pytest.raises(ValueError):
        _bundle_output_dir({}, tmp_path / bad_dir, base_dir=tmp_path)

    with pytest.raises(ValueError):
        _bundle_output_dir({"output_dir": bad_dir}, None, base_dir=tmp_path)


def test_rt25_rejects_samefile_alias_to_protected_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    protected = tmp_path / ".git"
    protected.mkdir()
    alias = tmp_path / "benign-alias"
    alias.mkdir()

    real_samefile = os.path.samefile

    def _fake_samefile(a: object, b: object) -> bool:
        if Path(str(a)) == alias.resolve() and Path(str(b)) == protected.resolve():
            return True
        if Path(str(a)) == alias and Path(str(b)) == protected:
            return True
        return real_samefile(a, b)  # type: ignore[arg-type]

    monkeypatch.setattr(os.path, "samefile", _fake_samefile)

    with pytest.raises(ValueError, match="same file as forbidden path"):
        _bundle_output_dir({}, alias, base_dir=tmp_path)

    with pytest.raises(ValueError, match="same file as forbidden path"):
        _bundle_output_dir({"output_dir": "benign-alias"}, None, base_dir=tmp_path)
