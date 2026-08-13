# Keeper Manifest documentation style guide

This guide is the contract for writing documentation in this repository. It exists so the doc corpus reads with one voice, links resolve consistently, and the published mkdocs site renders without warnings.

If you're adding or editing a doc, skim this first. Pull requests that deviate without reason will be flagged.

---

## Voice and tone

- **Write in the second person** for instruction (*"you run `keeper-manifest plan`"*). Use first-person plural (*"we"*) only for project-wide statements about Keeper Manifest's design.
- **Be decisive.** Prefer *"the CLI exits 2 when changes are present"* over *"it may be possible that the CLI could exit 2 in some cases."* Hedge only when the underlying behavior is genuinely conditional.
- **Lead with the result.** What does this feature give the reader? Then the mechanism. Then the boundary.
- **Cut marketing words.** *"Powerful," "robust," "seamless,"* and *"comprehensive"* don't carry information. Replace with a concrete claim or remove.
- **Name the limit.** Every supported capability has an edge. Either name it inline or link to `docs/capabilities/CAPABILITY_STATUS.md`.

---

## File and directory conventions

### File naming

| Pattern | When to use | Examples |
|---|---|---|
| `lowercase-with-hyphens.md` | Narrative docs, runbooks, walkthroughs, references | `credential-handling.md`, `threat-model.md`, `snapshot-existing-tenant.md` |
| `ALL_CAPS_WITH_UNDERSCORES.md` | Per-family design docs and per-integration briefs | `MSP_FAMILY_DESIGN.md`, `TERRAFORM_INTEGRATION.md`, `CMMC_PROFILE.md` |
| `kebab-case.v1.md` | Schema family briefs that mirror the schema family name | `keeper-manifest-spec.v1.md` |

The split between lowercase and ALL_CAPS isn't aesthetic - it telegraphs intent: lowercase is reader-first, ALL_CAPS is design-record-first. Don't mix within a directory.

### Directory placement

| Directory | What lives there |
|---|---|
| `docs/start/` | Onboarding paths and quickstarts. Each file is a complete journey for a specific reader (new contributor, new operator, new agent). |
| `docs/capabilities/` | Authoritative "what is supported" surfaces. Includes the per-family matrix, capability status, Commander coverage, roadmap. |
| `docs/families/` | One design doc per manifest family. Use the standard template (see below). |
| `docs/integrations/` | One brief per integration (Terraform, K8s, GitHub Actions, etc.). Use the standard template. |
| `docs/use-cases/` | Persona-driven narratives. PAM admin, MSP admin, compliance engineer, etc. |
| `docs/security/` | Threat model, credential handling, audit chain, signing, post-quantum. |
| `docs/compliance/` | Regulatory framework profiles and control mappings. Drafts get a clear banner. |
| `docs/operations/` | Releasing, publishing, observability, live-test runbooks. |
| `docs/quality/` | Coverage, typing, fuzz, dependency-hygiene posture documents. |
| `docs/architecture/` | Cross-cutting design overviews. Decisions go in `docs/adr/`, not here. |
| `docs/adr/` | Architecture Decision Records. One per decision. Numbered `ADR-NNNN-slug.md`. |
| `docs/reference/` | Reference material the reader will cross-link to: CLI commands, library API, validation stages, examples index. |
| `docs/mcp/` | MCP server and agent kit docs. |
| `docs/msp/` | MSP-specific operator content. |
| `docs/about/` | Positioning, pitch, market research. Not user-facing instruction. |
| `docs/api/` | JSON envelope and other stable-output contracts. |

`SCAFFOLD.md` files (one per directory) are author-only design notes. They are excluded from the published site via `mkdocs.yml` `exclude_docs:`. Keep them if useful; don't link to them from public docs.

---

## Page structure

### Heading hierarchy

- **One h1 per page** - it's the page title and renders as the browser tab.
- Subsections use h2 (`##`). Sub-subsections use h3 (`###`). Never skip levels (no h1 → h3).
- Don't repeat the page title as the first h2.
- Keep heading text short - under 80 characters where possible. Use em-dashes for tagline-style titles: `# MSP family - managed companies under a parent tenant`.

### Standard template for family briefs

Every `docs/families/*.md` should follow this shape so cross-family browsing is predictable:

```markdown
# <family-name>.v1 - <one-line value statement>

> Optional pull-quote: who this is for, in one sentence.

## What this gives you
1-2 paragraphs. The reader's outcome.

## When to use it
Concrete personas and use cases.

## Decline checklist
When this family is the wrong tool. Be specific.

## Shape
A worked YAML example. Use real field names. Keep under 30 lines.

## What's supported today
Bullet list. Mirror `CAPABILITY_STATUS.md`.

## What's still upstream
Bullet list of known gaps. Link to roadmap or Commander tickets where applicable.

## How it combines
Cross-references to other families.

## Try it
A copy-paste-able mock-provider command.

## Where to go next
- Persona walkthrough: link
- Capability status: link
- Source: link to the schema file on GitHub
```

### Standard template for integration briefs

`docs/integrations/*.md` should follow:

```markdown
# <integration name> - <one-line value statement>

**Integration target:** <what is being integrated with>
**Support classification:** <supported | preview-gated | not-planned> - link to CAPABILITY_STATUS.md.

## What this gives you
## When you'd reach for it
## Shape
## What's supported today
## What's still upstream
## How it combines
## Try it
## Where to go next
## Design notes
```

---

## Code, identifiers, and emphasis

### Use code formatting (backticks) for

- Commands the reader runs (`keeper-manifest plan`).
- File and directory paths (`keeper_manifest/core/redact.py`).
- Manifest field names and schema families (`uid_ref`, `keeper-vault.v1`).
- CLI flags (`--provider mock`).
- Code symbols (`Plan`, `CapabilityError`, `_redact_argv`).
- Status-literal strings the system uses (`supported`, `preview-gated`, `partial`).

### Do not use code formatting for

- Proper nouns that aren't code (*Commander*, *Keeper Vault*, *Terraform*, *GitHub Actions*).
- Generic technical terms (*authentication*, *audit log*, *deployment*).
- Emphasis on regular English (use **bold** or *italic* if you must, but prefer rewording).

### Do not combine bold and code

The pattern **`identifier`** is double-emphasis. Pick one:

| Bad | Good |
|---|---|
| `**\`keeper-vault.v1\`** is supported.` | `\`keeper-vault.v1\` is supported.` |
| `**\`apply\`:** the mutating verb.` | `\`apply\`: the mutating verb.` |
| `**\`partial\`** rows in the matrix.` | `\`partial\` rows in the matrix.` |

Exception: a **bold phrase that happens to contain code** is fine when the phrase is a category label.
*Example:* `**\`workflow-gate.v1\` offline validation**` - the whole label is bold; the embedded code stays code.

### Italics

Use sparingly. Italics for: book / paper titles, technical terms on first introduction, emphasis where bold would be too strong. Don't italicize entire sentences.

### Admonitions

Material for MkDocs supports admonition blocks. Use them for warnings, callouts, and tips:

```markdown
!!! warning "Title"
    Body text.

!!! note
    Body text.

!!! tip
    Body text.
```

Use `warning` for: draft / experimental status, security caveats, things that will break if ignored. Use `note` for: useful context that isn't blocking. Use `tip` for: optional optimizations.

---

## Links

### Internal links (within docs/)

Use **relative paths from the current file**:

```markdown
See [the threat model](../security/threat-model.md) for the full attack surface.
```

Keep the path resolvable. If you move a file, grep for its old path before merging.

### Cross-tree links (out of docs/)

Use **absolute GitHub URLs** so the link works on the published mkdocs site:

```markdown
See [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md).
```

Relative paths like `../../AGENTS.md` work on GitHub source view but break in the rendered site. The convention here is: stay inside `docs/` with relative paths; leave `docs/` with absolute URLs.

### Linking to source code

Always use absolute GitHub URLs. Don't link to specific line numbers in user-facing docs unless the file is stable - line numbers drift.

### External links

Use standard markdown. No tracking parameters. Prefer canonical URLs (e.g., link to the spec page, not a search result).

### Don't link to gitignored content

Never link to `.internal/`, `evidence/raw/`, or other gitignored paths from a public doc. Those targets won't exist on the published site.

---

## Tables

Use tables for: status matrices, comparison summaries, command-flag references, before/after examples.

Don't use tables for: long-form prose with category labels (use h2 sections instead), tables with one row (use a definition or admonition).

### Capability-status tables

Status tables use these literal values:

| Status | Meaning |
|---|---|
| `supported` | Live apply path exists, smoke-tested, in CAPABILITY_STATUS.md. |
| `partial` | Some fields applied; explicit `CapabilityError` for the rest. |
| `preview-gated` | Schema + validate + plan; live apply behind env opt-in. |
| `upstream-gap` | Waiting on a named Commander or product API. |
| `not-planned` | Out of scope for this product. |

---

## Code samples

### Fences

Always specify the language:

```markdown
```yaml
schema: pam-environment.v1
version: "1"
```

```bash
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```
```

Languages we use: `yaml`, `json`, `bash`, `python`, `text` (for output that isn't a recognized language).

### Output snippets

When showing CLI output, use `text` and trim irrelevant lines:

```markdown
```text
$ keeper-manifest --provider mock validate example.yaml
✓ schema valid (pam-environment.v1)
✓ references resolved (3 uid_refs)
```
```

### Real vs. illustrative

If a sample is runnable as-is, make it clear it's runnable. If it's a sketch with omitted fields, say so: *"(consult the packaged schema for the complete field set)"*.

---

## Cross-document conventions

### When to link to CAPABILITY_STATUS.md

Every claim about what works should either link to `docs/capabilities/CAPABILITY_STATUS.md` or carry a one-line in-place classification. Don't make readers infer support level from prose.

### When to link to the threat model

Every security claim (loopback boundary, redaction guarantee, ack gating) should link to `docs/security/threat-model.md` or `docs/security/credential-handling.md`.

### When to link to ADRs

Cross-reference an ADR when the *decision* matters for the reader's understanding. Don't link an ADR for incidental design choices.

### Family counts and other live numbers

If you cite a number that drifts (family count, supported integration count, test count), pull it from a generated source. The current generated sources:

- Family counts: `docs/_includes/family_counts.json` (regenerated by `scripts/coverage/capability_audit.py --emit-doc-fragment`).
- Test counts: not yet generated; cite them sparingly or stop citing them.

If you hand-write a number, expect it to drift. The current doc has CI gates against drift in family counts; extend that gate before adding new live numbers.

---

## Images

- Place image assets under `docs/assets/<topic>/`.
- Use lowercase-with-hyphens filenames: `dashboard-fresh-light.png`.
- Always include alt text: `![alt description](path/to/image.png)`.
- For light/dark variants, show light by default; wrap dark in a `<details>` block.

```markdown
![Dashboard on first paint.](docs/assets/webui/01-dashboard-fresh-light.png)

<details><summary>Dark mode</summary>

![Dashboard dark mode variant.](docs/assets/webui/01-dashboard-fresh-dark.png)

</details>
```

---

## What not to write

- **SCAFFOLD-template filler.** Any line starting with *"This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers."* should be deleted. It was author-template carryover; it doesn't belong in user-facing docs.
- **Internal sprint vocabulary.** Wave numbers, T-codes (T28, W17, etc.), agent-session labels - never in published docs. Move to `.internal/` or delete.
- **References to internal-only tooling or paths.** Don't link to `.internal/`, `craig-review/`, or named-developer-laptop paths.
- **Per-folder LLM scaffold marketing.** The 153 SCAFFOLD.md files are an internal development pattern, not a feature to advertise to readers.
- **Hyperbole.** *"Best-in-class," "industry-leading," "revolutionary"* - cut.

---

## Mechanical checks

Before merging a doc change, the mkdocs build should run cleanly:

```bash
pip install mkdocs-material
mkdocs build --strict --site-dir /tmp/mkdocs-build
```

Specifically watch for:

- **Omitted-from-nav warnings.** A doc you added isn't reachable from the nav. Either add it to `mkdocs.yml` `nav:` or exclude it via `exclude_docs:` if it's author-only.
- **Broken link warnings.** A relative path target doesn't exist. Fix the path or rewrite to an absolute GitHub URL.
- **Multiple h1 warnings.** Only one `#` heading per page.

Cross-tree warnings (links escaping `docs/` to repo-root files) should not appear if you used absolute GitHub URLs per the convention above.

---

## When this style guide is wrong

Documentation conventions exist to make readers' lives easier, not to impose uniformity for its own sake. If you have a concrete reader experience that the guide blocks, propose a change. Open a PR against this file with the new rule, the use case that motivated it, and the existing rule it supersedes.

The current guide reflects what the corpus already does well, what was inconsistent before the 2026-05-22 docs cleanup, and what the mkdocs build expects. It will evolve.
