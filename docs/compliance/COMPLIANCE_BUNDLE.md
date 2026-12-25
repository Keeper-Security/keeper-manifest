# Keeper Manifest - Compliance Evidence Bundle (`compliance-bundle.v1` + `keeper-manifest bundle`)

Automate FedRAMP High, SOC2, and ISO27001 evidence collection from Keeper.

## Why

Keeper compliance status changes over time. Verify the current Keeper-published
authorization details in Keeper's trust materials before naming a FedRAMP level
or date in customer evidence. `keeper-manifest bundle` turns approved control
families into evidence files you can review and hand to an auditor.

## Quick start

```bash
keeper-manifest bundle fedramp-high-bundle.yaml --dry-run   # preview
keeper-manifest bundle fedramp-high-bundle.yaml             # collect evidence
# → compliance-evidence/fedramp-high/ac-2-account-management.json
# → compliance-evidence/fedramp-high/bundle-index.json
```

## Supported frameworks

`fedramp-high`, `fedramp-moderate`, `soc2-type2`, `iso27001`, `nist-csf`

## CI integration

```yaml
- run: keeper-manifest bundle compliance/fedramp-high-bundle.yaml
- uses: actions/upload-artifact@v4
  with:
    name: compliance-evidence
    path: compliance-evidence/
```

## Status

Preview. The bundle manifest validates offline; `keeper-manifest report` commands
require a live Commander session. Evidence collection: requires Keeper credentials.
