# Compliance Engineer - evidence bundles, profiles, and streaming contracts

**Who this is for:** Practitioners packaging FedRAMP, SOC 2, DORA, CMMC, EU AI Act, or PQC alignment evidence. They pair Keeper reporting with manifest declarations so controls map to automated collectors.

## Current operating surface

Families such as `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, and `dora-profile.v1` **validate and plan with mock / offline apply surfaces**. `compliance-bundle.v1` generates evidence files from Commander reports; continuous evidence, CMMC, and DORA remain dry-run mapping/schedule lanes until Keeper compliance APIs reach GA. AI Act and PQC profiles remain mock-only governance contracts.

Practical takeaway: auditors still receive trustworthy **schema validation + deterministic plan summaries** plus **automated Collector JSON** from bundled `keeper-manifest report` invocations referenced under each manifest's `controls[]` block (`report`, `report_args`, `evidence_file` triples documented in [`../../examples/compliance/compliance-bundle.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/compliance/compliance-bundle.yaml)).

## Snapshot your existing tenant

Start from [`examples/compliance/compliance-bundle.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/compliance/compliance-bundle.yaml) for bundled report evidence, then pair it with [`examples/use-cases/compliance-engineer/acme-compliance-policy.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/compliance-engineer/acme-compliance-policy.yaml) `keeper-policy.v1` and the [`acme-drive-evidence-stub.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/compliance-engineer/acme-drive-evidence-stub.yaml) `keeper-drive.v1` evidence fixture when an audit packet needs both policy intent and vault-backed artifacts.

Compliance engineers rarely mutate PAM directly; they **bind manifests to live reports**:

```
python3 -P -m keeper_manifest.cli bundle examples/compliance/compliance-bundle.yaml --dry-run
python3 -P -m keeper_manifest.cli bundle examples/compliance/compliance-bundle.yaml --output-dir /tmp/acme-soc2-evidence
```

Manifests declare `output_dir:` plus `controls[]` rows mapping SOC2/CC controls to **`keeper-manifest report` subcommands** (see [`../../examples/compliance/compliance-bundle.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/compliance/compliance-bundle.yaml) `controls` section). Override directories with `--output-dir` when auditors demand immutable storage targets.

Pair bundle definitions with operational reports:

```
python3 -P -m keeper_manifest.cli report compliance-report --sanitize-uids --quiet
```

## A first apply (controls-first)

```
python3 -P -m keeper_manifest.cli validate compliance/acme-fedramp.yaml
python3 -P -m keeper_manifest.cli plan compliance/acme-fedramp.yaml --json
```

Expect Commander apply to generate evidence for `compliance-bundle.v1` and to raise capability errors for policy/attestation ownership until upstream surfaces land. Use outputs for architecture review and internal risk registers.

`continuous-evidence-stream.v1` is your contract for future streaming APIs - validate today, run collectors in CI tomorrow, flip to live ingestion only after Capability Status declares GA wording.

## Combining families

**Profiles + bundle.** Reference `cmmc-profile.v1` / `dora-profile.v1` / `ai-act-profile.v1` blocks inside the same Git directory as `compliance-bundle.v1` so bundle generation fans out to the correct report list. Tag Git directories by audit window (`audit/soc2/2026-05`) - bundle outputs intentionally embed UTC envelopes from each `keeper-manifest report` pass.

**Posture explainers.** After automated collection, run `python3 -P -m keeper_manifest.cli audit explain examples/01-verify-existing-rundir/fixtures/demo-run-dir/audit.log --summary` whenever migration rehearsal artefacts exist, then fold summaries into your SOC2 workbook. That path parallels integrity guidance in [`../integrations/migration-from-raw-migrate.md`](../integrations/migration-from-raw-migrate.md).

**PQC policy rehearsal.** `pqc-policy.v1` documents quantum-safe expectations even when enforcement is mock-only - pair with [`../security/PQC_POLICY.md`](../security/PQC_POLICY.md).

## Where to go next

- [`../compliance/COMPLIANCE_BUNDLE.md`](../compliance/COMPLIANCE_BUNDLE.md)
- [`../compliance/CONTINUOUS_EVIDENCE.md`](../compliance/CONTINUOUS_EVIDENCE.md)
- [`../compliance/CMMC_PROFILE.md`](../compliance/CMMC_PROFILE.md)
- [`../compliance/DORA_PROFILE.md`](../compliance/DORA_PROFILE.md)
- [`../compliance/AI_ACT_PROFILE.md`](../compliance/AI_ACT_PROFILE.md)
- [`../../examples/compliance/compliance-bundle.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/compliance/compliance-bundle.yaml)

## Verification status

[`examples/use-cases/compliance-engineer/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/compliance-engineer/evidence/)
