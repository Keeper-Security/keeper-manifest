# Release automation

| File | Role |
|---|---|
| `cut_release.sh` | Creates, stabilizes, and finalizes ReleaseFlow branches. |
| `automate_release_pr.py` | Validates bot-owned release-only PRs, dispatches exact-head CI and secret scanning, and squash merges only after successful validation and unchanged head/base. |

The merge helper must run from a trusted workflow revision with `GITHUB_TOKEN`,
never from PR-controlled code. It does not bypass review or signature rules.
Organization review policy must permit unattended merging before it can succeed.
