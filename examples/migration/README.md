# Migration Bridge Examples

keeper-manifest can import secrets from external providers into Keeper Vault.

## From AWS SSM / Secrets Manager

```bash
keeper-manifest migrate from-aws \
  --path-prefix /myapp/prod \
  --output ./ksm-migration-aws
```

## From HashiCorp Vault

```bash
VAULT_TOKEN=hvs.example \
VAULT_ADDR=https://vault.example.com \
keeper-manifest migrate from-vault \
  --path myapp/prod \
  --output ./ksm-migration-vault
```

## From 1Password

```bash
keeper-manifest migrate from-1password \
  --input export.1pux \
  --output vault-from-1password.yaml
```

## Scan for hardcoded credentials

```bash
keeper-manifest migrate scan ./src --min-confidence 0.6
keeper-manifest migrate scan ./src --format sarif > findings.sarif
```

The scanner detects AWS keys, GitHub tokens, Slack tokens, HashiCorp Vault tokens,
Doppler service tokens, Databricks tokens, generic API key patterns, and more.

## Generate container integration

```bash
# Docker Compose override with secret injection
keeper-manifest generate-compose --manifest vault.yaml --output docker-compose.override.yml

# Kubernetes ExternalSecret CRD
keeper-manifest generate-k8s-externalsecret --manifest vault.yaml --output externalsecret.yaml
```
