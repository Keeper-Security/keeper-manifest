---
root: false
targets: ["*"]
description: "What keeper-manifest needs to stay ready for public/open-source consumption"
globs: ["**/*"]
---

# Open-source readiness

keeper-manifest already carries the standard OSS baseline - keep it intact
and don't regress it:

## Baseline files (must stay accurate, not just present)

- `LICENSE` - MIT. Don't introduce a dependency whose license is
  incompatible without updating `NOTICE` and checking with a maintainer.
- `NOTICE` - third-party attributions for every dependency with its
  license and copyright holder. Add an entry here whenever a new runtime
  dependency is added to any of the four `pyproject.toml` files - this is
  as much a landing requirement as tests are for behavior changes.
- `CODE_OF_CONDUCT.md` - Contributor Covenant. Referenced from
  `CONTRIBUTING.md`.
- `SECURITY.md` - disclosure goes to `security@keepersecurity.com`, never a
  public issue. Keep the "Security Posture" bullet list in sync with
  reality - it's a public claim about fail-closed defaults, not aspirational
  copy. See the `security-audit` skill for how to verify each claim still
  has a passing test.
- `CONTRIBUTING.md` - setup, gates, commit conventions, PR process, family
  support tiers, branching/release model. This is the canonical dev-process
  doc; `.rulesync/rules/dev-process.md` mirrors it for agents but
  `CONTRIBUTING.md` is what a human contributor reads first.
- `.github/ISSUE_TEMPLATE/` - bug report, family request, security
  (security issues should redirect to `SECURITY.md`, not collect details in
  a public issue).

## Nothing internal-only leaks into the published tree

- No credentials, API keys, tenant hostnames, or internal ticket references
  in committed files - `detect-secrets` (`.secrets.baseline`) and the
  `secret-scan` workflow are the mechanical check, but review by eye too;
  the scanner only catches shapes it recognizes.
- `docs/RELEASE_PREP.md`-style internal review notes and per-wave audit
  documents are fine to keep for history but should not read as
  Keeper-internal-only in tone (see the "Internal-ish markers" review
  pattern in that file) - operator-facing guidance like "do not treat X as
  Y" is fine; anything naming internal systems, non-public URLs, or
  employee-only processes is not.
- `SCAFFOLD.md` files are author-only and excluded from the published docs
  site - don't let internal-only shorthand leak from a `SCAFFOLD.md` into a
  real `docs/**/*.md` page.
- Sealed-seed manifests (`*-seed.yaml`), commander config dumps, and local
  gate scripts are gitignored (`.gitignore`) precisely because they can
  carry plaintext credentials - never remove those patterns to "clean up"
  `.gitignore`.

## Community contribution surface

- Family support tiers (Live / Partial / Schema-only) exist specifically so
  an external contributor knows what a PR can and can't claim without
  Commander API confirmation - keep `docs/capabilities/CAPABILITY_STATUS.md`
  and the audit script (`scripts/coverage/capability_audit.py`) in sync;
  drift here directly misleads outside contributors.
- Conventional Commits + `prek` hook + release-please is the whole
  contributor-facing release automation story - it only works if every
  contributor actually runs `task install` and doesn't bypass hooks.
- Keep `README.md`'s quickstart runnable by someone who has never seen this
  repo: install command, one example command, link to `CONTRIBUTING.md`.

## Before treating the repo as "ready to open"

1. `task gates` green.
2. `detect-secrets scan` clean (see `security-audit` skill).
3. `NOTICE` matches actual dependencies in all four `pyproject.toml` files.
4. `SECURITY.md`'s posture bullets each map to a real, tested guarantee.
5. No stray internal docs/branches/artifacts referencing non-public
   Keeper-internal systems, hosts, or people by name where it isn't already
   intentional (e.g. `security@keepersecurity.com` is intentional; an
   internal Slack channel name is not).
