# Pulumi dynamic provider - plan/apply through Infrastructure-as-Programs

**Integration target:** [Pulumi](https://www.pulumi.com/) Python programs loading [`integrations/pulumi/keeper_pam`](https://github.com/Keeper-Security/keeper-manifest/blob/main/integrations/pulumi/) wrappers
**Support classification:** **preview / scaffolding** - matrix places provider under exploratory lane; **`CAPABILITY_STATUS.md` Supported** does not reference Pulumi. CLI-backed subprocess calls mirror workstation flows.

## What this gives you

Embed `keeper-manifest plan/apply` invocations directly into Pulumi stacks so ephemeral stacks orchestrate infra + Keeper intents with shared IaC ergonomics (`pulumi preview/up` proxies diff semantics).

Treat this as bridging code for Python-first teams - not a GA managed provider artifact.

## When you'd reach for it

Organizations already centralized on Pulumi Python when adopting Keeper manifests and want ephemeral automation tests referencing stack outputs feeding manifest hydration.

Maintain strict separation: `pulumi destroy` must not silently delete Keeper PAM entities unless you modeled explicit destructive flows with Keeper Manifest safeguards (legacy bridging samples warned instead of deleting by default).

## Shape

```python
from keeper_pam import PamEnvironment
import os, pulumi

env = PamEnvironment(
    "acme-lab-declared",
    manifest_path="manifests/acme-pam-environment.yaml",
    dry_run=False,
    env_vars={
        "KEEPER_EMAIL": os.environ["KEEPER_EMAIL"],
        "KEEPER_PASSWORD": os.environ["KEEPER_PASSWORD"],
        "KEEPER_TOTP_SECRET": os.environ["KEEPER_TOTP_SECRET"],
    },
)

pulumi.export("plan_summary", env.plan_summary)
```

Install editable package roots from `integrations/pulumi/`; contributor scaffold notes are intentionally excluded from public docs.

## What's supported today

- Dynamic-provider skeleton demonstrating `pulumi preview` → `keeper-manifest plan --json` and `pulumi up` → `keeper-manifest apply --auto-approve` bridging (subject to whichever families your manifest references actually support live).

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) unaffected - treat bridging honesty same as workstation CLI constraints.

## What's still upstream

Packaged SDK on PyPI, CI harness proving idempotent **`pulumi refresh`/`destroy` interplay**, documentation tying Pulumi-backed secrets injection to Keeper best practices safely.

Formal Support declaration once live transcripts exist.

## How it combines

- `TERRAFORM_INTEGRATION.md` analogue for ownership boundaries albeit using Pulumi state instead of `tfstate`.
- `GITOPS_INTEGRATION.md` if Git-stored manifests remain canonical while Pulumi wrappers simply orchestrate apply cadence.

## Try it

```bash
uv pip install pulumi
uv pip install -e integrations/pulumi/

cd integrations/pulumi/examples/acme_lab  # illustrative - consult repo fixtures
pulumi preview --stack acme-nonprod
```

Adjust example directory to whichever sample ships beside provider module.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/msp-administrator.md`](../use-cases/msp-administrator.md)
- **Adjacent bridges:** [`TERRAFORM_INTEGRATION.md`](./TERRAFORM_INTEGRATION.md), [`CROSSPLANE_INTEGRATION.md`](./CROSSPLANE_INTEGRATION.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

Provider must pin CLI versions reproducibly (`.commander-pin` lineage). Warn operators that `pulumi destroy` mapping to Keeper deletes requires explicit manifests + `--allow-delete` guardrails, not implicit behaviour. Isolate state secrets (Pulumi access tokens vs Keeper credentials).
