# resolve-products

Composite action that turns a list of Manifest leaf product names into the deploy plan. It looks up each product's current ID by name and version, and returns the plan as JSON for a matrix job.

The action stores no IDs. A product re-created by OpenTofu with a new ID needs no change here.

## Usage

```yaml
resolve-products:
  runs-on: ubuntu-latest
  outputs:
    products: ${{ steps.plan.outputs.products }}
    count: ${{ steps.plan.outputs.count }}
  steps:
    - id: plan
      uses: Keeper-Security/github-workflows/resolve-products@<ref>
      with:
        manifest-api-key: ${{ secrets.MANIFEST_API_KEY }}
        products: KeeperTravel/PROD-US,KeeperTravel/PROD-GOV
```

A later job then uses `fromJSON(needs.resolve-products.outputs.products)` as its matrix.

## Inputs

| Name | Required | Description |
| --- | --- | --- |
| `manifest-api-key` | yes | Manifest API key, used for the ID lookups. |
| `products` | yes | Comma-separated Manifest product names, `<NAME>/<ENV>-<REGION>`. Every name is deployed to. |

## Outputs

| Name | Description |
| --- | --- |
| `products` | JSON array of `{ environment, region, name, id }`. |
| `count` | Number of deploys in the plan. |

## Updating the list

Add or remove names in the `products` input where the action is called (the `resolve-products` job of `keepertravel-sbom-pipeline.yml`). The action deploys to every name it is given.

## Failure cases

- An entry is not in `<NAME>/<ENV>-<REGION>` form: fails.
- No Manifest product matches a name and version: fails and names it.
- The Manifest search fails or `manifest-api-key` is empty: fails.
- The list is empty: fails.

## Related

- [`link-sbom`](../link-sbom/README.md): attaches SBOMs to each planned product.
