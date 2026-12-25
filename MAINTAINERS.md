# Maintainers and Governance

This governance covers `Keeper-Security/keeper-manifest` and its three distributions:
`keeper-manifest`, `keeper-manifest-mcp-server`, and `keeper-manifest-drift-watch`.

## Ownership

| Role | Owner |
|---|---|
| Project Owner | Martin Sawczyn (`@msawczynk`) |
| Co-Maintainer | Jeremy London (`@jeremy-london`) |
| Executive Sponsor | Craig Lurey (`@craiglurey`) |
| Owning GitHub Team | `@Keeper-Security/keeper-manifest-maintainers` (Keeper Security Engineering) |

## Maintainer Responsibilities

- Review and triage pull requests and issues, targeting an initial review within **5 business days**.
- Manage releases through `release-please` / `scripts/release/cut_release.sh`, including approval of the `pypi` OIDC environment before publication.
- Triage security advisories using the response and disclosure process in [SECURITY.md](SECURITY.md).
- Keep the capability matrix accurate against the pinned Commander source and documented family support tiers.

## Keeper Commander Upstream Pin Ownership & SLA

**Named Owner:** Martin Sawczyn (`@msawczynk`). **Backup:** Jeremy London (`@jeremy-london`).

Within **5 business days** of an upstream `Keeper-Security/Commander` release or an
automated bump PR from [commander-bump.yml](.github/workflows/commander-bump.yml),
the owner reviews the change, runs `scripts/sync_upstream.py` and the canonical
gates, and merges the bump or documents blockers on the PR. Pin contract tests
and the release delta must reflect the reviewed source before merge.
