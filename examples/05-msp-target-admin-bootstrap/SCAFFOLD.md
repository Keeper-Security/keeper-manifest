# SCAFFOLD — `examples/05-msp-target-admin-bootstrap/`

## Purpose

Walkthrough #5 (sibling): provision a child Managed Company admin via the bind+promote+subprocess pattern, then run `keeper-manifest plan` as that new admin. This is a worked external example, not a Keeper Manifest CLI verb.

## Files

| File | Role |
|---|---|
| `README.md` | Step-by-step walkthrough. Covers prerequisites, provisioning, plan, and caveats. |
| `bootstrap.py` | Provisions the target-admin user (bind + promote + subprocess `whoami`). |
| `manifest.yaml` | Minimal target-MC manifest used to prove credentials. |

## Run it

```bash
python3 bootstrap.py \
  --msp-config ~/.keeper/msp-admin.config.json \
  --target-mc-uid <child-mc-uid> \
  --new-email new-admin@your-reserved-domain.com \
  --out-config ~/.keeper/target-admin.config.json

KEEPER_CONFIG=~/.keeper/target-admin.config.json \
  keeper-manifest plan --provider commander manifest.yaml
```

## Where to land new work

| Change | Land here |
|---|---|
| New provisioning step | `bootstrap.py`; mirror in README. |
| New caveat | "Caveats" section of `README.md`. |
| Production replacement | when a Keeper helper exists, substitute it in the README "workflow integration" section. **Do not add a Keeper Manifest CLI verb for this.** |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Sibling at #5: [`../05-mcp-server-local-dev/SCAFFOLD.md`](../05-mcp-server-local-dev/SCAFFOLD.md)
- MSP guide: [`../../docs/msp/`](../../docs/msp/)
- MSP examples: [`../../examples/msp/SCAFFOLD.md`](../../examples/msp/SCAFFOLD.md)

## Reasoning notes

The bootstrap is intentionally external because Commander does not yet expose a single helper for the bind+promote sequence. Keeping it as a documented subprocess boundary lets us swap it for a first-party helper without changing the rest of the workflow.
