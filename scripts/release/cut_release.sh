#!/usr/bin/env bash
# ReleaseFlow (http://releaseflow.org/) helper for keeper-manifest.
#
# main is trunk. To ship a release:
#   1. scripts/release/cut_release.sh <X.Y.Z>   # from main: branch + rc1 tag
#   2. stabilize on release/vX.Y.Z (cherry-pick fixes)
#   3. scripts/release/cut_release.sh --bump-rc  # as needed, rc2, rc3, ...
#   4. scripts/release/cut_release.sh --finalize # strip the rc suffix
#   5. open ONE PR: release/vX.Y.Z -> main, merge it
#
# rc tags are plain `git tag` pushes - no GitHub Release is created for them,
# so they never reach .github/workflows/publish.yml (which only triggers on
# `release: published`) and never touch PyPI. See docs/operations/RELEASING.md.
#
# release-please (.github/workflows/release-please.yml) picks up the merged
# conventional commits on main, opens its own release PR, and on merge creates
# the GA tag + GitHub Release that triggers the real PyPI publish.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

MANIFEST_VERSION_FILES=(
  "pyproject.toml"
  "src/keeper-manifest-mcp-server/pyproject.toml"
  "src/keeper-manifest-drift-watch/pyproject.toml"
)

VERSION_FILES=(
  "uv.lock"
  "${MANIFEST_VERSION_FILES[@]}"
  "src/keeper_manifest/__init__.py"
  "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py"
)

die() {
  echo "error: $*" >&2
  exit 1
}

# Only ever touches the top-level `version = "..."` line under [project];
# never the `keepercommander==X.Y.Z` runtime pin.
set_version() {
  local new_version="$1" f
  for f in "${MANIFEST_VERSION_FILES[@]}"; do
    [[ -f "$f" ]] || die "missing $f"
    python3 - "$f" "$new_version" <<'PY'
import re
import sys

path, new_version = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8").read()
new_text, n = re.subn(
    r'(?m)^version = "[^"]*"',
    f'version = "{new_version}"',
    text,
    count=1,
)
if n != 1:
    raise SystemExit(f"could not find a top-level version = \"...\" line in {path}")
# All three distributions are released together. Keep internal compatibility
# windows on that release line, including release-candidate lower bounds.
match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:rc\d+)?", new_version)
if match is None:
    raise SystemExit("unsupported release version")
upper = f"{match[1]}.{int(match[2]) + 1}.0"
new_text = re.sub(
    r'"(keeper-manifest(?:-mcp-server|-drift-watch)?)[><=!~][^"\n]*"',
    lambda item: f'"{item[1]}>={new_version},<{upper}"',
    new_text,
)
open(path, "w", encoding="utf-8").write(new_text)
PY
  done
  python3 - "$new_version" <<'PYVERSION'
from pathlib import Path
import re
import sys
for filename in ("src/keeper_manifest/__init__.py", "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py"):
    path = Path(filename)
    source, count = re.subn(r'return "[^"]+"  # x-release-please-version', f'return "{sys.argv[1]}"  # x-release-please-version', path.read_text())
    if count != 1:
        raise SystemExit(f"expected one fallback version in {filename}")
    path.write_text(source)
PYVERSION
  uv lock

}

current_release_branch() {
  git branch --show-current
}

usage() {
  cat <<'EOF'
Usage:
  cut_release.sh <X.Y.Z>      Create release/vX.Y.Z from main, tag vX.Y.Z-rc1
  cut_release.sh --bump-rc    On a release/vX.Y.Z branch, bump to the next rcN
  cut_release.sh --finalize   On a release/vX.Y.Z branch, strip the rc suffix
EOF
}

cmd_cut() {
  local version="$1" branch
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "expected X.Y.Z, got: $version"
  branch="release/v${version}"

  git diff --quiet && git diff --cached --quiet || die "working tree not clean"
  [[ "$(current_release_branch)" == "main" ]] || die "run this from main"

  git fetch origin main
  git checkout -B "$branch" origin/main

  set_version "${version}rc1"
  git add "${VERSION_FILES[@]}"
  git commit -m "chore(release): cut v${version}-rc1"
  git tag -a "v${version}-rc1" -m "v${version}-rc1"

  git push -u origin "$branch"
  git push origin "v${version}-rc1"

  echo "Cut ${branch} at v${version}-rc1. Open the release PR when ready: ${branch} -> main."
}

cmd_bump_rc() {
  local branch version rc next_rc
  branch="$(current_release_branch)"
  [[ "$branch" == release/v* ]] || die "not on a release/vX.Y.Z branch"
  version="${branch#release/v}"

  local current
  current="$(git tag --list "v${version}-rc*" | sed "s/^v${version}-rc//" | sort -n | tail -1)"
  [[ -n "$current" ]] || die "no existing v${version}-rcN tag found; run cut_release.sh <version> first"
  next_rc=$((current + 1))
  rc="rc${next_rc}"

  set_version "${version}${rc}"
  git add "${VERSION_FILES[@]}"
  git commit -m "chore(release): bump v${version}-${rc}"
  git tag -a "v${version}-${rc}" -m "v${version}-${rc}"

  git push origin "$branch"
  git push origin "v${version}-${rc}"

  echo "Bumped to v${version}-${rc} on ${branch}."
}

cmd_finalize() {
  local branch version
  branch="$(current_release_branch)"
  [[ "$branch" == release/v* ]] || die "not on a release/vX.Y.Z branch"
  version="${branch#release/v}"

  set_version "$version"
  git add "${VERSION_FILES[@]}"
  git commit -m "chore(release): finalize v${version}"
  git push origin "$branch"

  echo "Finalized ${branch} at v${version}. Open one PR: ${branch} -> main, then merge."
}

main() {
  case "${1:-}" in
    --bump-rc) cmd_bump_rc ;;
    --finalize) cmd_finalize ;;
    -h|--help|"") usage; exit 0 ;;
    *) cmd_cut "$1" ;;
  esac
}

main "$@"
