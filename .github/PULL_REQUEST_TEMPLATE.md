## Description

<!-- What does this PR do, and why? Link to an issue if one exists. -->

## Type of change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New family or family field (non-breaking, additive schema change)
- [ ] Breaking change (schema-incompatible, CLI flag removal, or behaviour change that shifts exit codes)
- [ ] Documentation only
- [ ] Refactor (no functional change, no schema change)
- [ ] CI / tooling

## Checklist

- [ ] `ruff check` and `ruff format` pass locally
- [ ] `mypy keeper_manifest/ --strict` passes (or suppressions are justified)
- [ ] Tests added / updated covering the change
- [ ] `pytest tests/unit/ -q` passes locally
- [ ] No secrets, credential strings, or internal UIDs added to tracked files
- [ ] Schema JSON updated and `docs/_includes/family_counts.{md,json}` regenerated if family count changes
- [ ] `CHANGELOG.md` entry added under `## Unreleased`
- [ ] `LIBRARY_API.md` updated if Tier-1 public surface changed
- [ ] `docs/capabilities/CAPABILITY_STATUS.md` updated if a family's support status changes

## Breaking changes

<!-- If this is a breaking change, describe the migration path for existing manifests. -->

## Testing

<!-- How was this tested? Include live-lab results if this touches a Commander-backed apply path. -->
