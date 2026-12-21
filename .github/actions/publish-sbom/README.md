# publish-sbom

Composite action that uploads one SBOM file to Manifest and records the asset this run created. It runs in a **privileged** job: it holds the Manifest API key and never checks out the repository. It reads the SBOM file as data only.

What it does:

1. Checks that `bom-dir` holds exactly one `*.cdx.json` file and that the file is a CycloneDX JSON document.
2. Creates a random nonce in this job and writes it into the SBOM's `metadata.component.version`.
3. Uploads the file with the upstream Manifest action, which skips generation because the file exists.
4. Polls Manifest until exactly one completed record with this name, created in this run, contains the nonce. It fails on zero after about 10 minutes, or on more than one match.
5. Sets the asset supplier to Keeper Security.

Output `asset` is a JSON object `{ id, name, nonce }`. The caller joins the outputs into an array for `link-sbom`, which checks each entry again before it changes anything.

## Usage

```yaml
publish:
  needs: [ build, generate-backend ]
  runs-on: ubuntu-latest
  steps:
    - uses: actions/download-artifact@<sha>
      with:
        name: sbom-AppSec-backend
        path: sbom-in/backend
    - id: backend
      uses: Keeper-Security/github-workflows/publish-sbom@<ref>
      with:
        manifest-api-key: ${{ secrets.MANIFEST_API_KEY }}
        bom-dir: sbom-in/backend
        component: backend
        type: api
        exposure: internal-only
        version: ${{ needs.build.outputs.version }}
```

## Caveats

- The nonce is written to `metadata.component.version`. That the Manifest record carries it is not yet verified against the live API. The first real run shows whether the lookup matches.
- The upstream action pins the Manifest CLI and is pinned here by commit SHA, because this job holds the key.
