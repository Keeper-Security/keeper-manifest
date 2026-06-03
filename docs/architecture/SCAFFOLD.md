# SCAFFOLD — `docs/architecture/`

## Purpose

Architecture references for Keeper Manifest. Explains the data model, plan/diff/apply flow, integration boundary with Commander, and the gap between intended design and what currently ships.

## Files

| File | Role |
|---|---|
| `overview.md` | High-level architecture: layers, providers, plan/apply lifecycle, blast-radius scoring. |
| `data-flow.md` | Manifest → normalize → diff → plan → apply data flow with file-level pointers. |
| `audit-chain.md` | Append-only hash chain produced by `audit_chain.py` and verified by `keeper-manifest verify`. |
| `intent-vs-reality.md` | Where the shipped behaviour diverges from the original spec; updated each release. |
| `keeper-migrate-shim-design.md` | Design notes for the `keeper-migrate` shim (descriptor, dispatch, error mapping). |
| `extension-api-proposal.md` | Forward-looking proposal for extension surfaces (status: proposal; implementation tracks the extension roadmap). |

## Where new work lands

| Change | Land here |
|---|---|
| New cross-component flow | `data-flow.md` (or new file linked from `overview.md`). |
| New ADR (decision-only) | `../adr/` and link from `overview.md`. |
| New gap (design vs reality) | append a row to `intent-vs-reality.md`; cross-link the offending module. |
| Shim contract change | `keeper-migrate-shim-design.md`; mirror to `keeper_manifest/shim/SCAFFOLD.md`. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../reference/SCAFFOLD.md)
- Decisions: [`../adr/SCAFFOLD.md`](../adr/SCAFFOLD.md)
- Operations: [`../operations/`](../operations/)
- Security: [`../security/`](../security/)

## Reasoning notes

These docs are read by reviewers who will not run the code. Keep diagrams optional; prefer file-level pointers (`keeper_manifest/core/...`) so links stay valid as code evolves. Decisions belong in `../adr/`; this folder is for shape-of-the-system explanation.
