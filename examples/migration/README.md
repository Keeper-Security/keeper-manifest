# Migration Bridge Examples

keeper-manifest can turn secrets from other providers into manifests for Keeper Vault.

These commands write **real secret values** to the output folder. That is why they need
`--allow-plaintext-output`. Keep the folder out of Git and delete it after the import.

## From AWS SSM / Secrets Manager

```bash
keeper-manifest migrate from-aws \
  --path-prefix /myapp/prod \
  --output ./ksm-migration-aws \
  --allow-plaintext-output
```

## From HashiCorp Vault

```bash
VAULT_TOKEN=hvs.example \
VAULT_ADDR=https://vault.example.com \
keeper-manifest migrate from-vault \
  --path myapp/prod \
  --output ./ksm-migration-vault \
  --allow-plaintext-output
```

## From 1Password

```bash
keeper-manifest migrate from-1password \
  --input export.1pux \
  --output ./ksm-migration-1password \
  --allow-plaintext-output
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
