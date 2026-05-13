# Releasing

Keeper Manifest is published to PyPI as `keeper-manifest` via GitHub Actions
Trusted Publishers (OIDC). No long-lived API tokens are used.

## Cutting a release

1. Update `CHANGELOG.md` with the changes for the new version.
2. Bump `version` in `pyproject.toml` (semver).
3. Commit and push to `main`.
4. Tag and push:

   ```bash
   git tag v$(grep -E '^version' pyproject.toml | head -1 | cut -d'"' -f2)
   git push origin --tags
   ```

5. Create the GitHub Release from the tag:

   ```bash
   gh release create v<version> --generate-notes
   ```

6. The `Release assets` workflow runs automatically on `release: published`:
   - Builds sdist + wheel
   - Runs `twine check --strict`
   - Attaches dist files to the GitHub Release
   - Publishes to PyPI via OIDC (Trusted Publisher: Keeper-Security/keeper-manifest → publish.yml → environment `pypi`)

## Trust setup (one-time)

The PyPI Trusted Publisher must be configured at
<https://pypi.org/manage/account/publishing/> with these exact values:

| Field | Value |
| --- | --- |
| PyPI Project Name | `keeper-manifest` |
| Owner | `keeper-manifest` |
| Repository name | `keeper-manifest` |
| Workflow filename | `publish.yml` |
| Environment name | `pypi` |

A matching environment named `pypi` must exist at
<https://github.com/Keeper-Security/keeper-manifest/settings/environments>.

## First-time publish (pre-1.x of the publish pipeline)

For the very first publish where the project does not yet exist on PyPI,
the Trusted Publisher must be added as a **pending publisher** via the
PyPI publishing page above. After the first successful publish, the
project is created automatically and the publisher transitions from
pending to active.

## Verifying

After the workflow finishes:

```bash
pip install --upgrade keeper-manifest
keeper-manifest --version
```
