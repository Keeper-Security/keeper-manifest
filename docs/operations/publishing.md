# Publish Keeper Manifest to PyPI — 3 steps, no GitHub Actions needed

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
## Prerequisites

You need a PyPI API token stored in KSM / Keeper Vault.

Create the token on PyPI:
1. Go to https://pypi.org/manage/account/token/
2. Create a token: name = "keeper-manifest-publish", scope = "Entire account" (for first upload)
   or scope = "keeper-manifest" (if project already exists on PyPI)
3. Copy the token — it starts with `pypi-`

Immediately store it in KSM as a new record named **"Keeper Manifest PyPI Token"** using
the `ksm` CLI or the Keeper Vault browser UI:

- Record type: Login
- Title: Keeper Manifest PyPI Token
- Login: `__token__`
- Password: `pypi-<the token value>`
- Notes: "Used for `twine upload` of keeper-manifest"

## Step 1: Build

```bash
cd ~/dev/keeper-manifest
rm -rf dist/
python3 -m build
python3 -m twine check dist/*   # must say PASSED
```

## Step 2: Upload

```bash
# Pull token from KSM
PYPI_TOKEN=$(ksm secret get "Keeper Manifest PyPI Token" --field password 2>/dev/null \
  || keeper get "Keeper Manifest PyPI Token" --field password)

python3 -m twine upload dist/* \
  --username __token__ \
  --password "$PYPI_TOKEN"
```

## Step 3: Verify

```bash
python3 -m pip install dist/*.whl
python -c "import keeper_manifest; print(keeper_manifest.__version__)"
```

## After publishing

Tag the release so the repo version is pinned:
```bash
git tag v0.1.0
git push origin v0.1.0
```

Then create a GitHub release (optional, no Actions needed):
```bash
gh release create v0.1.0 --title "v0.1.0" --generate-notes
```

## Note on the GH Actions workflow

`/.github/workflows/publish.yml` is still in the repo — it will auto-publish
on future releases IF you ever enable GH Actions. For now just ignore it or
delete it if you prefer a clean repo.
