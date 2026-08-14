"""Audit built release artifacts for author-only files."""

from __future__ import annotations

import argparse
import tarfile
import zipfile
from pathlib import Path

FORBIDDEN_ROOTS = {".internal", "demo", "keeper-alignment", "preview"}


def _strip_sdist_root(path: str) -> str:
    parts = [part for part in path.replace("\\", "/").split("/") if part and part != "."]
    if len(parts) > 1 and parts[0].startswith("keeper_manifest-"):
        parts = parts[1:]
    return "/".join(parts)


def _artifact_members(path: Path) -> list[str]:
    if path.name.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(path, "r:*") as archive:
            return [
                _strip_sdist_root(member.name) for member in archive.getmembers() if member.isfile()
            ]
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            return [
                _strip_sdist_root(name) for name in archive.namelist() if not name.endswith("/")
            ]
    raise ValueError(f"unsupported artifact type: {path}")


def _is_forbidden(member: str) -> bool:
    parts = [part for part in member.split("/") if part]
    if not parts:
        return False
    if parts[0] in FORBIDDEN_ROOTS:
        return True
    if any(part == ".internal" for part in parts):
        return True
    if parts[-1] in {"SCAFFOLD.md", ".DS_Store"}:
        return True
    return parts[0].startswith("LLM_SCAFFOLD")


def audit_artifacts(paths: list[Path]) -> list[str]:
    """Return forbidden member paths, raising AssertionError when any exist."""
    failures: list[str] = []
    for artifact in paths:
        for member in _artifact_members(artifact):
            if _is_forbidden(member):
                failures.append(f"{artifact.name}: {member}")
    if failures:
        raise AssertionError("forbidden release artifact paths:\n" + "\n".join(failures))
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", nargs="+", type=Path)
    args = parser.parse_args(argv)

    try:
        audit_artifacts(args.artifacts)
    except (AssertionError, ValueError) as exc:
        print(str(exc))
        return 1
    print(f"release artifact audit clean ({len(args.artifacts)} artifact(s))")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
