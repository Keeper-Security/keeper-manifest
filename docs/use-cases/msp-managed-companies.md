---
description: Manage MSP company fleets and customer PAM environments as code.
---

# MSP - Managed Companies

## MSP - managing companies and their PAM as code

**Who this is for:** Managed Service Providers who run one Keeper parent tenant and provision, license, and secure many child companies.

**What you get:** your whole fleet - companies, delegated admins, and per-customer PAM - in Git. One review and one apply per customer.

### 30-second example

Describe two managed companies in one file:

```yaml
schema: msp-environment.v1
name: acme-msp-fleet
managed_companies:
  - name: "Acme Corp"
    seats: 25
    plan: business
  - name: "Beta Ltd"
    seats: 10
    plan: businessPlus
```

Preview it safely, then apply for real:

```bash
keeper-manifest plan  msp-fleet.yaml --provider mock
keeper-manifest plan  msp-fleet.yaml --provider commander --json --out plan.json
keeper-manifest apply msp-fleet.yaml --provider commander --plan plan.json --expected-plan-sha256 <plan_sha256>
```

`plan` shows exactly which companies would be created, resized, or left alone.

### Recommended layout

Split your Git repo so MSP-level changes and per-customer changes have separate blast radius and separate reviewers:

```
manifests/
  msp/
    fleet.yaml
    target-admins/
      acme.yaml
      beta.yaml
  customers/
    acme/
      pam.yaml
      policy.yaml
    beta/
      pam.yaml
```

MSP admins review `msp/` merges. Each customer squad iterates its own `customers/<name>/` folder.

### The full workflow

#### 1. Provision or adjust the company fleet

```bash
keeper-manifest validate manifests/msp/fleet.yaml
keeper-manifest --provider commander plan  manifests/msp/fleet.yaml --json
keeper-manifest --provider commander apply manifests/msp/fleet.yaml --dry-run
keeper-manifest --provider commander plan --json --out fleet.plan.json manifests/msp/fleet.yaml
keeper-manifest --provider commander apply --plan fleet.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve manifests/msp/fleet.yaml
```

**Delete safety:** a company can be deleted only after you `import` it (which stores a private ownership note in the signed-in account's vault; Python-only in this release). From then on, removing it from the manifest and running `apply --allow-delete` **removes the real company**. Without `--allow-delete`, nothing is deleted. Companies that were never imported are left alone, even with the flag. Manifest-driven deletion of an imported company has not been tested against a live tenant.

#### 2. Give each customer a delegated admin

`msp-target-admin-bootstrap.v1` provisions an active enterprise admin inside a managed company.

```yaml
schema: msp-target-admin-bootstrap.v1
target_mc: "Acme Corp"

admin_bootstraps:
  - uid_ref: acme-admin
    email: "acme-admin@acme.example"
    name: "Acme Onboarding Admin"
```

```bash
keeper-manifest --provider commander plan --json --out acme-admin.plan.json manifests/msp/target-admins/acme.yaml
keeper-manifest --provider commander apply --plan acme-admin.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve manifests/msp/target-admins/acme.yaml
```

#### 3. Stand up per-customer PAM

Each customer gets its own `pam-environment.v1` manifest for gateways, configs, machines, databases, and rotation.

```bash
keeper-manifest --provider commander plan --json --out acme-pam.plan.json manifests/customers/acme/pam.yaml
keeper-manifest --provider commander apply --plan acme-pam.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve manifests/customers/acme/pam.yaml
```

#### 4. Overlay policy per company

Layer `keeper-policy.v1` on top of each managed company so enforcement converges the same way every time.

#### 5. Watch for drift per customer

Point the drift daemon at each customer's manifests.

```bash
export KEEPER_MANIFEST_PREVIEW=drift-watch
keeper-manifest drift-watch \
  manifests/customers/acme/pam.yaml \
  --provider commander \
  --interval 300 \
  --github-repo "your-org/acme-tenant" \
  --slack-webhook "$ACME_SLACK_WEBHOOK"
```

### Adopting a customer you already set up by hand

You do not have to rebuild anything. Export the customer's existing PAM into a manifest, review it, then adopt it:

```bash
keeper-manifest export acme-pam/project.json -o manifests/customers/acme/pam.yaml
keeper-manifest --provider commander validate manifests/customers/acme/pam.yaml --online
keeper-manifest --provider commander import manifests/customers/acme/pam.yaml --dry-run
keeper-manifest --provider commander import manifests/customers/acme/pam.yaml
```

### Combining a whole customer in one apply

For a mixed customer setup, sequence contexts with an apply envelope:

```yaml
schema: keeper-manifest-apply-envelope.v1
name: acme-onboarding

contexts:
  - name: msp
    manifest:
      schema: msp-target-admin-bootstrap.v1
      target_mc: "Acme Corp"
      admin_bootstraps:
        - uid_ref: acme-admin
          email: "acme-admin@acme.example"
          name: "Acme Onboarding Admin"
  - name: vault
    manifest:
      schema: keeper-vault.v1
      records:
        - uid_ref: welcome-note
          type: generalNote
          title: "Welcome note"
```

> Envelopes sequence MSP and vault contexts. Mixing MSP-admin PAM operations with non-admin vault writes in a single Commander session is not supported.

### Gotchas

* One auth context per apply.
* Company deletion is deliberately hard.
* Sanitize reports before they leave your security team.
* Check capability status before depending on newer MSP families.
