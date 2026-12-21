# generate-sbom

Composite action that generates a CycloneDX SBOM for one component and uploads the **file** as a GitHub artifact. It holds **no secret**, because the generator reads repository content, which may be untrusted. Run it in an unprivileged job, then pass the artifact to [`publish-sbom`](../publish-sbom/README.md) in a privileged job.

## Usage

```yaml
generate-backend:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@<sha>
      with:
        persist-credentials: false
    - uses: Keeper-Security/github-workflows/generate-sbom@<ref>
      with:
        component: backend
        path: KeeperTravel/backend
        version: v1.2.3-abc1234
```

## Inputs

| Name | Required | Description |
| --- | --- | --- |
| `component` | yes | Component key, e.g. `backend`. Used in the file and artifact names. |
| `path` | yes | Path to the component source in the repository. |
| `version` | yes | Release version written into the SBOM metadata. |

## Outputs

| Name | Description |
| --- | --- |
| `artifact-name` | Name of the uploaded artifact, `sbom-<repo>-<component>`. |

## Notes

- The artifact holds one file, `<repo>-<component>.cdx.json`. The publish job checks it is CycloneDX JSON before it uploads.
- The calling job must check out the repository with `persist-credentials: false`.
- Pinned to the `main` commit `f327cc4` of `manifest-cyber/manifest-github-action`, by full SHA.
