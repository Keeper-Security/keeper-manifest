# link-sbom

Composite action that attaches SBOM assets created by [`publish-sbom`](../publish-sbom/README.md) to one Manifest product. It downloads nothing and does not re-upload.

The asset list comes in as a job output, so it is not trusted by itself. Before any change, every entry must match a completed Manifest record with the same ID, the expected name, and this run's nonce. If any entry fails, the step stops and nothing is attached.

For each product it then:

1. Removes older assets with the same names, that are no longer in this release, from this product's inventory. It does not deactivate them: `/assets/update` is global, and one asset can belong to other products.
2. Activates this release's assets.
3. Adds them to the product inventory.

Every API call must succeed. If one fails, the step stops before the next change.

## Usage

```yaml
deploy:
  needs: [ publish ]
  steps:
    - uses: Keeper-Security/github-workflows/link-sbom@<ref>
      with:
        manifest-api-key: ${{ secrets.MANIFEST_API_KEY }}
        product-id: ${{ matrix.product.id }}
        assets: ${{ needs.publish.outputs.assets }}
```

## Inputs

| Name | Required | Description |
| --- | --- | --- |
| `manifest-api-key` | yes | Manifest API key (pass `secrets.MANIFEST_API_KEY`). |
| `product-id` | yes | Manifest product ID to attach the assets to. |
| `assets` | yes | JSON array of `{ id, name, nonce }`, from publish-sbom's `asset` outputs. |

## Requirements

- `jq` and `curl` on the runner (both are on `ubuntu-latest`).
- Asset IDs and names must be plain tokens. The nonce must be 32 lowercase hex characters.

## Related

- [`publish-sbom`](../publish-sbom/README.md): creates the assets this action verifies.
- `attach-sboms.sh` (in this directory): does the API work after verification.
