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
keeper-manifest apply msp-fleet.yaml --provider commander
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
keeper-manifest --provider commander apply manifests/msp/fleet.yaml --auto-approve
```

**Delete safety:** treat live company deletion as unavailable. Commander does not store the marker that deletion needs, so remove companies with Commander or the Admin Console.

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
keeper-manifest --provider commander apply manifests/msp/target-admins/acme.yaml --auto-approve
```

#### 3. Stand up per-customer PAM

Each customer gets its own `pam-environment.v1` manifest for gateways, configs, machines, databases, and rotation.

```bash
keeper-manifest --provider commander apply manifests/customers/acme/pam.yaml --auto-approve
```

#### 4. Overlay policy per company

Layer `keeper-policy.v1` on top of each managed company so enforcement converges the same way every time.

#### 5. Watch for drift per customer

Point the drift daemon at each customer's manifests.

```bash
export KEEPER_MANIFEST_PREVIEW=drift-watch
keeper-manifest --provider commander drift-watch \
  manifests/customers/acme/pam.yaml \
  --interval 300 \
  --github-repo "your-org/acme-tenant" \
  --slack-webhook "$ACME_SLACK_WEBHOOK"
```

### Adopting a customer you already set up by hand

You do not have to rebuild anything. From the MSP tenant, export and adopt the managed companies themselves:

```bash
keeper-manifest --provider commander export --tenant --family msp-environment.v1 -o companies/
keeper-manifest --provider commander import companies/msp.yaml --dry-run
keeper-manifest --provider commander import companies/msp.yaml
```

Importing does not change a company's plan, seats, or add-ons. A company belongs to one manifest: a second manifest that names it is refused.

To adopt what is inside a company, such as records, PAM, and KSM applications, sign in to that company and run `export --tenant` without `--family`. See [Adopt an existing tenant](../operations/adopt-existing-tenant.md).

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
