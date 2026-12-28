#!/usr/bin/env python3
"""Fail-closed bot release PR merge; run only from a trusted main checkout.

No PR code is executed or written locally. All reads use pinned GitHub refs.
Unknown release shapes, API truncation, and merge queues require human handling.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

BRANCH = "release-please--branches--main--components--keeper-manifest"
WORKSPACE = {
    "keeper-manifest": ".",
    "keeper-manifest-mcp-server": "src/keeper-manifest-mcp-server",
    "keeper-manifest-drift-watch": "src/keeper-manifest-drift-watch",
}
PYPROJECTS = {name: f"{path}/pyproject.toml".removeprefix("./") for name, path in WORKSPACE.items()}
INITS = (
    "src/keeper_manifest/__init__.py",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py",
)
MANIFEST = ".release-please-manifest.json"
ALLOWLIST = frozenset((*PYPROJECTS.values(), *INITS, MANIFEST, "uv.lock", "CHANGELOG.md"))
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-?rc([1-9]\d*))?")
SHA = re.compile(r"[0-9a-f]{40}")
TIMEOUT = 45 * 60
WORKFLOWS = ("ci.yml", "secret-scan.yml")
SYNC_PATHS = frozenset((*PYPROJECTS.values(), "uv.lock"))
MAX_PAYLOAD = 8_000_000
_ALLOWED_GH_ENV_KEYS: frozenset[str] = frozenset(
    {
        "APPDATA",
        "COMSPEC",
        "GH_CONFIG_DIR",
        "GH_HOST",
        "GH_REPO",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOCALAPPDATA",
        "LOGNAME",
        "PATHEXT",
        "SYSTEMROOT",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "USERPROFILE",
        "WINDIR",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    }
)
_TRUSTED_SYSTEM_PATH_DIRS_POSIX: tuple[str, ...] = (
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/home/linuxbrew/.linuxbrew/bin",
)
_DARWIN_TRUSTED_PREFIXES: tuple[Path, ...] = (
    Path("/opt/homebrew"),
    Path("/usr/local"),
    Path("/Library/Frameworks/Python.framework"),
)
_DARWIN_ADMIN_GIDS: frozenset[int] = frozenset({0, 80})
_MAX_SYMLINK_HOPS = 40


def _euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


def _is_mode_writable_untrusted(path: str, st: os.stat_result) -> bool:
    if st.st_mode & 0o002:
        return True
    if st.st_mode & 0o020:
        if sys.platform == "darwin" and st.st_gid in _DARWIN_ADMIN_GIDS:
            cand = Path(os.path.abspath(path))
            if any(cand == p or cand.is_relative_to(p) for p in _DARWIN_TRUSTED_PREFIXES):
                return False
        return True
    return False


def _query_win32_system_dir(func: object) -> str | None:
    """Query a Win32 directory API safely; fail closed on errors or invalid paths."""
    if not callable(func):
        return None
    try:
        func.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]  # type: ignore[attr-defined]
        func.restype = ctypes.c_uint  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        pass
    bufsize = 260
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(bufsize)
        try:
            length = int(func(buf, bufsize))
        except (OSError, TypeError, ValueError):
            return None
        if length <= 0:
            return None
        if length < bufsize:
            raw = buf.value
            if not raw or "\x00" in raw or raw.startswith(("\\\\", "//")) or not os.path.isabs(raw):
                return None
            return raw
        if length > 32768:
            return None
        bufsize = length + 1
    return None


def _windows_os_system_dirs() -> tuple[str, ...]:
    """Return existing, non-symlink/non-reparse Windows system dirs via Win32 OS APIs."""
    windll = getattr(ctypes, "windll", None)
    kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return ()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    dirs: list[str] = []
    seen: set[str] = set()
    for api_name in ("GetSystemDirectoryW", "GetWindowsDirectoryW"):
        raw = _query_win32_system_dir(getattr(kernel32, api_name, None))
        if not raw:
            continue
        abs_dir = os.path.abspath(raw)
        norm = os.path.normcase(abs_dir)
        if norm in seen:
            continue
        try:
            lst = os.lstat(abs_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            continue
        if int(getattr(lst, "st_file_attributes", 0) or 0) & reparse_flag:
            continue
        try:
            if os.path.normcase(os.path.realpath(abs_dir)) != norm:
                continue
        except OSError:
            continue
        seen.add(norm)
        dirs.append(abs_dir)
    return tuple(dirs)


def _trusted_system_path_dirs() -> tuple[str, ...]:
    if os.name == "nt":
        return _windows_os_system_dirs()
    euid = _euid()
    if euid is None:
        return ()
    allowed = {0, euid}
    dirs: list[str] = []
    seen: set[str] = set()
    for raw_dir in _TRUSTED_SYSTEM_PATH_DIRS_POSIX:
        abs_dir = os.path.abspath(raw_dir)
        norm = os.path.normcase(abs_dir)
        if norm in seen:
            continue
        try:
            lst = os.lstat(abs_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            continue
        try:
            if os.path.normcase(os.path.realpath(abs_dir)) != norm:
                continue
        except OSError:
            continue
        if lst.st_uid in allowed and not _is_mode_writable_untrusted(abs_dir, lst):
            seen.add(norm)
            dirs.append(abs_dir)
    return tuple(dirs)


def _trusted_system_path() -> str:
    return os.pathsep.join(_trusted_system_path_dirs())


def _resolve_trusted_executable(name: str) -> str:
    """Resolve bare *name* strictly from fixed trusted system directories (never ambient PATH)."""
    if (
        not isinstance(name, str)
        or not name.strip()
        or any(c in name for c in ("\x00", "\n", "\r"))
    ):
        raise Rejected("invalid executable name")
    if name.startswith("-") or os.sep in name or (os.altsep and os.altsep in name) or ":" in name:
        raise Rejected("invalid bare executable name")
    search_dirs = _trusted_system_path_dirs()
    if not search_dirs:
        raise Rejected(f"no trusted PATH directories available for {name!r}")
    found = shutil.which(name, path=os.pathsep.join(search_dirs))
    if not found:
        raise Rejected(f"{name!r} not found in trusted system directories")
    euid = _euid()
    if euid is None and os.name != "nt":
        raise Rejected(f"cannot verify executable trust for {name!r}")
    temp_roots = tuple(
        v
        for raw in ("/tmp", "/var/tmp", "/private/tmp", tempfile.gettempdir())  # nosec B108
        if raw and os.path.isabs(raw)
        for v in (os.path.abspath(raw), os.path.realpath(raw))
        if os.path.dirname(v) != v
    )
    abs_found = os.path.abspath(found)
    if euid is not None:
        allowed = {0, euid}
        pending = [abs_found]
        seen: set[str] = set()
        checked_dirs: set[str] = set()
        hops = 0
        while pending:
            cur = os.path.abspath(pending.pop(0))
            norm = os.path.normcase(cur)
            if norm in seen:
                continue
            seen.add(norm)
            for troot in temp_roots:
                try:
                    if os.path.commonpath([norm, os.path.normcase(troot)]) == os.path.normcase(
                        troot
                    ):
                        raise Rejected(f"{name!r} resides in temp directory")
                except ValueError:
                    continue
            try:
                lst = os.lstat(cur)
                fst = os.stat(cur) if stat.S_ISLNK(lst.st_mode) else lst
            except OSError as exc:
                raise Rejected(f"cannot inspect {name!r}") from exc
            if (
                lst.st_uid not in allowed
                or fst.st_uid not in allowed
                or not stat.S_ISREG(fst.st_mode)
                or not os.access(cur, os.X_OK)
                or _is_mode_writable_untrusted(
                    os.path.realpath(cur) if stat.S_ISLNK(lst.st_mode) else cur, fst
                )
            ):
                raise Rejected(f"untrusted executable: {name!r}")
            d = os.path.dirname(cur)
            while d:
                dn = os.path.normcase(d)
                if dn not in checked_dirs:
                    checked_dirs.add(dn)
                    try:
                        dst = os.stat(d)
                    except OSError as exc:
                        raise Rejected(f"cannot inspect ancestor dir for {name!r}") from exc
                    if dst.st_uid not in allowed or _is_mode_writable_untrusted(d, dst):
                        raise Rejected(f"untrusted ancestor dir for {name!r}")
                parent = os.path.dirname(d)
                if parent == d:
                    break
                d = parent
            if stat.S_ISLNK(lst.st_mode):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise Rejected(f"symlink chain too deep for {name!r}")
                link_target = os.readlink(cur)
                pending.append(
                    os.path.abspath(link_target)
                    if os.path.isabs(link_target)
                    else os.path.abspath(os.path.join(os.path.dirname(cur), link_target))
                )
    return abs_found


def _scrubbed_gh_env() -> dict[str, str]:
    """Build an allowlisted environment for ``gh`` free of ambient loader/secret/PATH vars."""
    env = {key: os.environ[key] for key in _ALLOWED_GH_ENV_KEYS if key in os.environ}
    safe_path = _trusted_system_path()
    if safe_path:
        env["PATH"] = safe_path
    return env


class Rejected(RuntimeError):
    """Automation is unsafe or did not complete."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Rejected(message)


def version_tuple(value: str) -> tuple[int, ...]:
    require(isinstance(value, str) and VERSION.fullmatch(value) is not None, "invalid version")
    return tuple(map(int, VERSION.fullmatch(value).groups()[:3]))


def release_order(value: str) -> tuple[int, ...]:
    parts = version_tuple(value)
    rc = VERSION.fullmatch(value)[4]
    return (*parts, 0, int(rc)) if rc else (*parts, 1, 0)


def window(version: str) -> str:
    major, minor, _ = version_tuple(version)
    lower = version.replace("-rc", "rc") if "rc" in version else f"{major}.{minor}.0"
    return f">={lower},<{major}.{minor + 1}.0"


def normalize_project(source: str, name: str, version: str, previous: str | None = None) -> dict:
    data = tomllib.loads(source)
    project = data["project"]
    versions = {version, previous} if previous else {version}
    versions |= {v.replace("-rc", "rc") for v in versions}
    require(project["name"] == name and project["version"] in versions, "project identity/version")
    project["version"] = "<version>"
    groups = [project.get("dependencies", [])]
    groups.extend(project.get("optional-dependencies", {}).values())
    for deps in groups:
        require(isinstance(deps, list), "invalid dependencies")
        for index, dep in enumerate(deps):
            require(isinstance(dep, str), "invalid dependency")
            match = re.fullmatch(r"([A-Za-z0-9_-]+)(.*)", dep)
            if match is None:
                raise Rejected("unsupported dependency syntax")
            dep_name, suffix = match.groups()
            if dep_name in WORKSPACE and suffix.startswith((">", "<", "=", "~", "!")):
                require(suffix in {window(v) for v in versions}, "unexpected sibling constraint")
                deps[index] = dep_name + "<release-window>"
    return data


def normalize_lock(source: str, version: str, previous: str | None = None) -> dict:
    data = tomllib.loads(source)
    versions = {version, previous} if previous else {version}
    versions |= {v.replace("-rc", "rc") for v in versions}
    seen = set()
    for package in data["package"]:
        name = package["name"]
        if name not in WORKSPACE:
            continue
        require(name not in seen, "duplicate workspace package")
        seen.add(name)
        require(package["source"] == {"editable": WORKSPACE[name]}, "workspace source changed")
        require(package["version"] in versions, "workspace lock version mismatch")
        package["version"] = "<version>"
        # Only declared requirements of workspace packages may vary. Dependency
        # edges, markers, extras, editable sources, hashes and third-party metadata stay intact.
        for requirement in package.get("metadata", {}).get("requires-dist", []):
            if requirement.get("name") in WORKSPACE and "specifier" in requirement:
                require(
                    requirement["specifier"] in {window(v) for v in versions},
                    "unexpected lock constraint",
                )
                requirement["specifier"] = "<release-window>"
    require(seen == set(WORKSPACE), "missing workspace lock packages")
    return data


def normalize_init(source: str, version: str, previous: str | None = None) -> str:
    pattern = re.compile(r'(?m)^(\s*return )"([^"\n]+)"(  # x-release-please-version)$')
    matches = list(pattern.finditer(source))
    versions = {version, previous} if previous else {version}
    versions |= {v.replace("-rc", "rc") for v in versions}
    require(len(matches) == 1 and matches[0][2] in versions, "fallback version mismatch")
    return pattern.sub(r'\1"<version>"\3', source)


def validate_contents(
    before: dict[str, str], after: dict[str, str], *, partial: bool = False
) -> None:
    old_manifest, new_manifest = json.loads(before[MANIFEST]), json.loads(after[MANIFEST])
    require(
        isinstance(old_manifest, dict)
        and isinstance(new_manifest, dict)
        and set(old_manifest) == set(new_manifest) == {"."},
        "manifest must contain only root version",
    )
    old, new = old_manifest["."], new_manifest["."]
    require(release_order(new) > release_order(old), "release version must increase")
    previous = old if partial else None
    for name, path in PYPROJECTS.items():
        require(
            normalize_project(before[path], name, old)
            == normalize_project(after[path], name, new, previous),
            f"non-release pyproject edit: {path}",
        )
    for path in INITS:
        require(
            normalize_init(before[path], old) == normalize_init(after[path], new, previous),
            f"non-version Python edit: {path}",
        )
    require(
        normalize_lock(before["uv.lock"], old) == normalize_lock(after["uv.lock"], new, previous),
        "non-release lock edit",
    )


class Automation:
    def __init__(self, repo: str) -> None:
        require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", repo)
            is not None,
            "GH_REPO must be owner/repo",
        )
        self.repo = repo
        self.root = f"repos/{repo}"
        self.deadline = time.monotonic() + TIMEOUT

    def remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "45-minute automation timeout")
        return remaining

    def gh(self, *args: str, input_data: str | None = None) -> str:
        gh_bin = _resolve_trusted_executable("gh")
        try:
            result = subprocess.run(
                [gh_bin, *args],
                env=_scrubbed_gh_env(),
                shell=False,
                check=True,
                capture_output=True,
                text=True,
                input=input_data,
                timeout=min(60, self.remaining()),
            )
        except (subprocess.SubprocessError, OSError) as exc:
            # Do not log API response bodies or credentials.
            raise Rejected("gh command failed or timed out") from exc
        self.remaining()
        return result.stdout

    def api(self, path: str) -> Any:
        try:
            return json.loads(self.gh("api", f"{self.root}/{path}", "--method", "GET"))
        except ValueError as exc:
            raise Rejected("malformed gh JSON") from exc

    def dispatch(self, workflow: str, ref: str) -> None:
        self.gh(
            "api",
            f"{self.root}/actions/workflows/{workflow}/dispatches",
            "--method",
            "POST",
            "--raw-field",
            f"ref={ref}",
        )

    def main_sha(self) -> str:
        sha = self.api("git/ref/heads/main")["object"]["sha"]
        require(isinstance(sha, str) and SHA.fullmatch(sha) is not None, "invalid main SHA")
        return sha

    def validate_pr(self, pr: dict) -> tuple[str, str]:
        require(type(pr["number"]) is int and pr["number"] > 0, "invalid PR number")
        require(pr["state"] == "open" and pr["draft"] is False, "PR is not open/non-draft")
        require(pr["user"]["login"] == "github-actions[bot]", "PR author is not release bot")
        require(
            "autorelease: pending" in [label["name"] for label in pr["labels"]],
            "missing pending label",
        )
        for side, ref in (("head", BRANCH), ("base", "main")):
            branch = pr[side]
            require(
                branch["ref"] == ref
                and branch["repo"]["full_name"] == self.repo
                and branch["repo"]["fork"] is False,
                "unexpected PR repository/branch",
            )
            require(
                isinstance(branch["sha"], str) and SHA.fullmatch(branch["sha"]) is not None,
                "invalid PR SHA",
            )
        return pr["head"]["sha"], pr["base"]["sha"]

    def contents(self, path: str, sha: str) -> str:
        content = self.api(f"contents/{path}?ref={sha}")
        require(
            content["type"] == "file"
            and content["encoding"] == "base64"
            and type(content["size"]) is int
            and 0 <= content["size"] <= 4_000_000,
            "unsupported GitHub content",
        )
        raw = base64.b64decode("".join(content["content"].split()), validate=True)
        require(len(raw) == content["size"], "truncated content")
        return raw.decode("utf-8")

    def validate_diff(
        self,
        pr: dict,
        head: str,
        base: str,
        *,
        partial: bool = False,
    ) -> tuple[dict[str, str], dict[str, str]]:
        count = pr["changed_files"]
        require(type(count) is int and 0 < count < 300, "unsupported changed file count")
        comparison = self.api(f"compare/{base}...{head}?per_page=100")
        require(
            comparison["status"] == "ahead"
            and comparison["base_commit"]["sha"] == base
            and comparison["merge_base_commit"]["sha"] == base,
            "release branch is not based on current main",
        )
        files = comparison["files"]
        require(isinstance(files, list) and len(files) == count, "truncated compare files")
        names = [item["filename"] for item in files]
        require(
            len(set(names)) == count
            and set(names) <= ALLOWLIST
            and {MANIFEST, "pyproject.toml"} <= set(names)
            and all(item["status"] == "modified" for item in files),
            "unexpected changed files",
        )
        commits = comparison["commits"]
        require(
            type(comparison["total_commits"]) is int
            and 0 < comparison["total_commits"] == len(commits) <= 100
            and comparison["ahead_by"] == len(commits)
            and comparison["behind_by"] == 0
            and commits[-1]["sha"] == head,
            "truncated or inconsistent compare commits",
        )

        def _require_bot_commit(commit: dict, label: str) -> None:
            verification = commit["commit"]["verification"]
            require(
                verification["verified"] is True and verification["reason"] == "valid",
                f"unsigned/unverified {label}",
            )
            author_login = (commit.get("author") or {}).get("login")
            committer_login = (commit.get("committer") or {}).get("login")
            require(
                author_login == "github-actions[bot]"
                and committer_login in {"web-flow", "github-actions[bot]"},
                f"non-bot {label} author/committer",
            )

        for commit in commits:
            _require_bot_commit(commit, "release commit")
        latest = self.api(f"commits/{head}")
        require(latest["sha"] == head, "latest commit is not GitHub verified")
        _require_bot_commit(latest, "latest commit")
        paths = sorted(ALLOWLIST - {"CHANGELOG.md"})
        before = {path: self.contents(path, base) for path in paths}
        after = {path: self.contents(path, head) for path in paths}
        validate_contents(before, after, partial=partial)
        return before, after

    def graphql(self, query: str, **variables: Any) -> Any:
        response = json.loads(
            self.gh(
                "api",
                "graphql",
                "--input",
                "-",
                input_data=json.dumps({"query": query, "variables": variables}),
            )
        )
        require(
            isinstance(response, dict) and not response.get("errors"), "GraphQL rejected request"
        )
        return response["data"]

    def sync(self, path: Path, pr: dict, head: str, base: str) -> str:
        before, after = self.validate_diff(pr, head, base, partial=True)
        with path.open("rb") as stream:
            raw = stream.read(MAX_PAYLOAD + 1)
        require(len(raw) <= MAX_PAYLOAD, "sync payload too large")
        payload = json.loads(raw)
        require(
            isinstance(payload, dict)
            and set(payload) == {"expected_head_oid", "additions"}
            and payload["expected_head_oid"] == head,
            "invalid or stale sync payload",
        )
        additions = payload["additions"]
        require(
            isinstance(additions, list) and len(additions) <= len(SYNC_PATHS),
            "invalid sync additions",
        )
        seen = set()
        for item in additions:
            require(
                isinstance(item, dict) and set(item) == {"path", "contents"},
                "invalid sync addition",
            )
            filename = item["path"]
            require(
                isinstance(filename, str) and filename in SYNC_PATHS and filename not in seen,
                "unexpected/duplicate sync path",
            )
            seen.add(filename)
            content = base64.b64decode(item["contents"], validate=True)
            require(len(content) <= 4_000_000, "sync file too large")
            after[filename] = content.decode("utf-8")
        validate_contents(before, after)
        current = self.api(f"pulls/{pr['number']}")
        require(
            current["number"] == pr["number"] and self.validate_pr(current) == (head, base),
            "PR changed before sync",
        )
        require(self.main_sha() == base, "main changed before sync")
        if not additions:
            return head
        viewer = self.graphql("query { viewer { login } }")
        require(viewer["viewer"]["login"] == "github-actions[bot]", "sync token is not bot")
        result = self.graphql(
            "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) "
            "{ commit { oid } } }",
            input={
                "branch": {"repositoryNameWithOwner": self.repo, "branchName": BRANCH},
                "expectedHeadOid": head,
                "message": {
                    "headline": "chore(release): synchronize workspace versions",
                    "body": "Signed-off-by: github-actions[bot] "
                    "<41898282+github-actions[bot]@users.noreply.github.com>",
                },
                "fileChanges": {"additions": additions},
            },
        )
        sha = result["createCommitOnBranch"]["commit"]["oid"]
        require(
            isinstance(sha, str) and SHA.fullmatch(sha) is not None and sha != head,
            "invalid sync commit SHA",
        )
        return sha

    def runs(self, workflow: str) -> list[dict]:
        runs = []
        total = None
        for page in range(1, 11):
            query = urlencode(
                {
                    "branch": BRANCH,
                    "event": "workflow_dispatch",
                    "per_page": 100,
                    "page": page,
                }
            )
            response = self.api(f"actions/workflows/{workflow}/runs?{query}")
            rows, count = response["workflow_runs"], response["total_count"]
            require(
                isinstance(rows, list)
                and len(rows) <= 100
                and type(count) is int
                and 0 <= count <= 1000
                and (total is None or total == count),
                "truncated or changing workflow run list",
            )
            total = count
            runs.extend(rows)
            if len(runs) == total:
                break
            require(len(rows) == 100 and len(runs) < total, "truncated workflow run page")
        require(len(runs) == total, "workflow run pagination limit exceeded")
        ids = []
        for run in runs:
            require(type(run["id"]) is int and run["id"] > 0, "invalid workflow run ID")
            require(
                run["event"] == "workflow_dispatch" and run["head_branch"] == BRANCH,
                "unexpected workflow run",
            )
            ids.append(run["id"])
        require(len(set(ids)) == len(ids), "duplicate workflow run IDs")
        return runs

    def wait_ci(self, workflow: str, head: str, previous: set[int]) -> None:
        minimum = max(previous, default=0)
        selected = None
        while True:
            self.remaining()
            candidates = [
                run
                for run in self.runs(workflow)
                if run["id"] not in previous and run["id"] > minimum and run["head_sha"] == head
            ]
            require(len(candidates) <= 1, "ambiguous new CI runs")
            if candidates:
                run = candidates[0]
                require(selected in (None, run["id"]), "CI run identity changed")
                selected = run["id"]
                if run["status"] == "completed":
                    require(run["conclusion"] == "success", "dispatched CI failed")
                    return
                require(
                    run["status"] in {"queued", "in_progress", "waiting", "pending", "requested"},
                    "unexpected CI status",
                )
            time.sleep(min(15, self.remaining()))

    def run(self, sync_payload: Path | None = None) -> None:
        query = urlencode(
            {
                "head": f"{self.repo.split('/')[0]}:{BRANCH}",
                "state": "open",
                "base": "main",
                "per_page": 100,
            }
        )
        prs = self.api(f"pulls?{query}")
        require(isinstance(prs, list) and len(prs) == 1, "expected exactly one release PR")
        number = prs[0]["number"]
        require(type(number) is int and number > 0, "invalid PR number")
        pr = self.api(f"pulls/{number}")
        require(pr["number"] == number, "PR identity changed")
        head, base = self.validate_pr(pr)
        require(base == self.main_sha(), "PR base is not current main")
        if sync_payload is not None:
            head = self.sync(sync_payload, pr, head, base)
            pr = self.api(f"pulls/{number}")
            require(
                pr["number"] == number and self.validate_pr(pr) == (head, base),
                "PR changed after sync",
            )
            require(self.main_sha() == base, "main changed after sync")
        self.validate_diff(pr, head, base)
        previous = {workflow: {run["id"] for run in self.runs(workflow)} for workflow in WORKFLOWS}
        for workflow in WORKFLOWS:
            self.dispatch(workflow, BRANCH)
        for workflow in WORKFLOWS:
            self.wait_ci(workflow, head, previous[workflow])
        current = self.api(f"pulls/{number}")
        require(current["number"] == number, "PR identity changed")
        require(self.validate_pr(current) == (head, base), "PR head/base changed during CI")
        require(self.main_sha() == base, "main changed during CI")
        # GitHub has no atomic base-SHA match on gh pr merge. Strict required
        # checks in the repository ruleset must reject a subsequent target race.
        self.gh(
            "pr", "merge", str(number), "--repo", self.repo, "--squash", "--match-head-commit", head
        )
        merged = self.api(f"pulls/{number}")
        require(
            merged["number"] == number
            and merged["merged"] is True
            and merged["state"] == "closed"
            and merged["head"]["sha"] == head
            and isinstance(merged["merge_commit_sha"], str)
            and SHA.fullmatch(merged["merge_commit_sha"]) is not None,
            "PR was not confirmed merged (merge queues are not automated)",
        )
        self.dispatch("release-please.yml", "main")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sync-payload", type=Path)
    args = parser.parse_args(argv)
    try:
        require(bool(os.environ.get("GH_TOKEN")), "GH_TOKEN is required")
        Automation(os.environ.get("GH_REPO", "")).run(args.sync_payload)
    except (Rejected, KeyError, TypeError, ValueError, AttributeError, IndexError, OSError) as exc:
        print(f"Release automation stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
