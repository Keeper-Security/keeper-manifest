### Multi-cloud JIT federation — `cloud-jit.v1` intent

**Integration target:** AWS IAM Identity Center, Azure Privileged Identity Management, GCP Privileged Access Manager policies alongside Keeper sessions  
**Support classification:** **preview / upstream-gap on live apply** — family validates and plans offline; **`apply(commander)`** remains **`warning`** in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) pending cloud control-plane writers + evidence (not enumerated in **`CAPABILITY_STATUS.md` Supported narrative).

### What this gives you

Express cross-cloud JIT policy intent in YAML where each policy references Keeper PAM session prerequisites (`keeper_pam_uid_ref`) so auditors can tie cloud privilege grants to Keeper-governed checkpoints.

Keeper Manifest validates + diffs payloads today; authoritative enforcement still depends on future cloud provider automation you wire around manifest outputs.

### When you'd reach for it

Reach for scaffolding when enterprises already synchronize access reviews across IAM Identity Center/PIM/GCP but need a declarative backbone tying uplift requests to Keeper PAM session evidence.

Defer production automation until **`CAPABILITY_STATUS.md`** acknowledges live apply for this family alongside proof transcripts.

### Shape

```yaml
schema: cloud-jit.v1
version: "1"
name: acme-cloud-jit-bundle
manager: keeper-manifest

policies:
  - name: acme-aws-prod-admin
    provider: aws
    keeper_pam_uid_ref: cfg.acme.aws.prod
    aws:
      account_id: "123456789012"
      permission_set_arn: arn:aws:sso:::permissionSet/ssoins-aaaaaaaa/ssopss-awsprod
      duration_hours: 2
```

Analogous **`azure`** / **`gcp`** blocks mirror provider-specific payloads defined in packaged schema revisions.

### What's supported today

- Schema validation (`keeper-manifest validate`) and offline planning mocks per matrix row (**`warning`** **`apply(commander)`**).
- Git-reviewable artefacts enabling security architecture teams to socialize policies before integrations land.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) contains **no Supported paragraph** affirming JIT federation writes—explicitly classify as exploratory until uplift.

### What's still upstream

Dedicated Commander + cloud JIT APIs bridging manifest rows into entitlement APIs without bespoke glue code.

Operational metrics (automatic revocation proofs, SSO session correlation identifiers) awaiting productized connectors.

### How it combines

- Pair with **`jit-access.v1`** / **`pam-environment.v1`** baselines anchored in [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md).
- Mirror approval gates (**`slack-approval-gate.v1`**, **`itsm-approval-gate.v1`**) when manual CAB processes guard cloud elevations.
- Cross-check [`JIT_ACCESS.md`](../families/JIT_ACCESS.md) for Keeper-side JIT parity statements.

### Try it

Save the **Shape** stanza locally as **`acme-cloud-jit.yaml`**, then:

```bash
keeper-manifest --provider mock validate acme-cloud-jit.yaml
keeper-manifest --provider mock plan acme-cloud-jit.yaml --json | jq '.summary'
```

Treat non-zero **`plan`** exit semantics per [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) when preview drift envelopes appear.

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md), [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- **Matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

### Design notes

Intent is declarative federation (one YAML bundle referencing multiple CSP JIT systems) anchored on **`keeper_pam_uid_ref`** to force session correlation. Providers must reconcile duration caps and emergency break-glass procedures—automatic enforcement without human acknowledgment is discouraged. Maintain separate change windows per cloud when API rate limits threaten gate SLAs.

