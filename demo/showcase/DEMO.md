# Keeper Manifest — Internal Demo

Tenant: `admin@acme.com`
Commander: v18.0.0
Keeper Manifest: v0.2.2

---

## What this demo shows

| Manifest | Schema | Resources declared |
|---|---|---|
| `01-pam-environment.yaml` | `pam-environment.v1` | Gateway ref · PAM config · Linux SSH · PostgreSQL DB · RBI (Admin Console) |
| `02-vault-and-ksm.yaml` | `keeper-vault.v1` | 4 login records (CI token, AWS IAM key, DB password, GitHub PAT) |
| `03-vault-sharing.yaml` | `keeper-vault-sharing.v1` | 2 shared folders · 2 user grants |
| `04-ksm.yaml` | `keeper-ksm.v1` | KSM app `keeper-manifest-demo-ksm` · 3 record shares |
| `05-jit-and-rotation.yaml` | `jit-access.v1` | 2 JIT policies (SSH emergency · DB break-glass) |
| `06-saas-rotation.yaml` | `keeper-saas-rotation.v1` | AWS IAM key weekly rotation binding |
| `07-policy.yaml` | `keeper-policy.v1` | Password policy · session timeout |

---

## Quick start

```bash
# 1. Validate all (offline, no credentials needed)
keeper-manifest validate demo/showcase/01-pam-environment.yaml
# ... or all at once:
bash demo/showcase/apply-all.sh --dry-run

# 2. Launch WebUI
KEEPER_MANIFEST_WEBUI_WORKSPACE="$(pwd)/demo/showcase" \
  keeper-manifest webui --port 8080
# → open http://localhost:8080
# In the browser: set root="" in the manifests panel to see showcase files

# 3. Apply to live tenant (needs credentials — see below)
export KEEPER_EMAIL="admin@acme.com"
export KEEPER_PASSWORD="<your password>"
export KEEPER_TOTP_SECRET="<base32 TOTP seed if 2FA>"
bash demo/showcase/apply-all.sh
```

---

## Credential requirements

Commander auth needs a password + optional TOTP at login time. The device
token in `~/.keeper/commander-config.json` covers the device approval step
— the password/TOTP is still required per-session.

Options:

1. **Environment vars** — `KEEPER_EMAIL`, `KEEPER_PASSWORD`, optional
   `KEEPER_TOTP_SECRET`.
2. **Interactive login** — run `keeper login` in a terminal first, then use
   `keeper-manifest --provider commander plan ...` in the same shell session.

---

## RBI access

RBI (Remote Browser Isolation) is declared in `01-pam-environment.yaml` as
`pamRemoteBrowser` pointing at `https://keepersecurity.com/console/`. To
activate a live RBI session:

1. Gateway `gw.demo.lab` must be enrolled via Keeper Admin Console →
   PAM → Gateways.
2. PAM configuration `cfg.demo.local` will be created on first apply and
   linked to the gateway.
3. Once gateway is online, the RBI resource appears in the Keeper Web Vault
   under the PAM connections panel.

---

## Devil's advocate: what this demo cannot show live today

| Capability | Status | Why |
|---|---|---|
| Live SSH tunnel to `10.100.0.10` | ⚠ needs gateway online | Gateway not running in this environment |
| Live DB connection to PostgreSQL | ⚠ needs gateway + reachable DB | Same |
| RBI active session recording | ⚠ needs gateway + KeeperPAM agent | Gateway must be enrolled |
| TOTP-backed JIT approval flow | ⚠ preview-gated | `jit-access.v1` apply is preview; validate/plan work |
| SaaS rotation execution | ⚠ preview-gated | `keeper-saas-rotation.v1` apply is preview; schedule declared |
| Policy apply to enterprise roles | ⚠ preview-gated | `keeper-policy.v1` apply needs enterprise role IDs |

**What is live today:**
- `validate` — all schemas, all 7 manifests ✓
- `plan --provider mock` — full create diff, resource count ✓
- `plan --provider commander` — requires live session (see credentials)
- `apply --provider commander` — vault records, shared folders apply (live)
- WebUI — all manifests browsable, validate/plan/diff via browser ✓

---

## Lurey review notes

No marketing language. No aspirational claims. What the YAML does:

- `pam-environment.v1`: models a PAM project (gateway + config + resources)
  as code. `apply` creates the records; the gateway must exist separately.
- `keeper-vault.v1`: idempotent vault record creation. Re-apply is a no-op
  if records exist.
- `keeper-vault-sharing.v1`: shared folder + grantee rows. Online stage
  required for apply (Keeper API call to share).
- `keeper-ksm.v1`: creates a KSM application and binds records to its ACL.
  Preview-gated apply.
- `jit-access.v1`: declares approval policies. Preview-gated apply.
- `keeper-saas-rotation.v1`: declares rotation schedule. Preview-gated apply.
- `keeper-policy.v1`: declares password + session rules per enterprise role.
  Preview-gated apply.
