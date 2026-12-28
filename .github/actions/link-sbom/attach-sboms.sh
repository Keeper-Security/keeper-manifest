#!/usr/bin/env bash
# Attach this release's SBOM assets to one product, using the Manifest API directly.
# The SBOMs were uploaded once by the sbom jobs; this only changes product inventory and
# asset state, so it is fast and safe to run for many products in parallel.
#
# Steps for the product:
#   1. find assets of the same components (names in ASSET_NAMES) that are in the product
#      but are not this release's assets; remove them from this product
#   2. activate this release's assets
#   3. add this release's assets to the product inventory
#
# Every API call must succeed. A failure stops the script with a non-zero exit, so the
# workflow never reports a linked product whose inventory is only partly updated.
#
# Environment:
#   MANIFEST_API_KEY (required)
#   PRODUCT_ID       (required) Manifest product ID
#   ASSET_IDS        (required) space-separated asset IDs of this release
#   ASSET_NAMES      (required) space-separated asset names to keep current
set -euo pipefail

# Fixed endpoint. The API key is sent to this host, so it is never read from the environment.
readonly API="https://api.manifestcyber.com/v1"
readonly ID_RE='^[A-Za-z0-9._-]+$'

die() { echo "::error::attach-sboms: $*" >&2; exit 1; }

: "${MANIFEST_API_KEY:?MANIFEST_API_KEY is required}"
: "${PRODUCT_ID:?PRODUCT_ID is required}"
: "${ASSET_IDS:?ASSET_IDS is required}"
: "${ASSET_NAMES:?ASSET_NAMES is required}"

# Values from the artifacts reach jq and URLs. Accept only plain tokens.
read -r -a IDS <<< "$ASSET_IDS"
read -r -a NAMES <<< "$ASSET_NAMES"
[ "${#IDS[@]}" -gt 0 ] || die "no asset IDs to attach"
[ "${#NAMES[@]}" -gt 0 ] || die "no asset names to keep current"
[[ $PRODUCT_ID =~ $ID_RE && $PRODUCT_ID != "." && $PRODUCT_ID != ".." && $PRODUCT_ID != *..* ]] || die "invalid product ID: $PRODUCT_ID"
for id in "${IDS[@]}"; do [[ $id =~ $ID_RE && $id != "." && $id != ".." && $id != *..* ]] || die "invalid asset ID: $id"; done
for name in "${NAMES[@]}"; do [[ $name =~ $ID_RE && $name != "." && $name != ".." && $name != *..* ]] || die "invalid asset name: $name"; done

# Keep the key out of the process list: curl reads the headers from a private file.
HEADERS=$(mktemp)
trap 'rm -f "$HEADERS"' EXIT
chmod 600 "$HEADERS"
printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$MANIFEST_API_KEY" > "$HEADERS"

# api METHOD PATH [BODY]: fails on any HTTP error, prints the response body.
api() {
  local method=$1 path=$2 body=${3-}
  if [ -n "$body" ]; then
    curl -sS --fail --max-time 60 -H "@$HEADERS" -X "$method" --data "$body" "$API$path"
  else
    curl -sS --fail --max-time 60 -H "@$HEADERS" -X "$method" "$API$path"
  fi
}

# ok RESPONSE: dies unless the body does not report failure. Used where the API
# returns a body that may or may not carry a success flag.
ok() {
  jq -e '.success != false' <<< "$1" >/dev/null || die "$2: $1"
}

to_json_array() { printf '%s\n' "$@" | jq -R . | jq -sc '.'; }

NEW_JSON=$(to_json_array "${IDS[@]}")
NAMES_JSON=$(to_json_array "${NAMES[@]}")

# 1. Older versions of the same components that are still in this product: remove them from
#    this product only. They are not deactivated here, because one asset can belong to other
#    products, and /assets/update is global. Deactivation is left to the owner of the asset.
INV=$(api GET "/product/$PRODUCT_ID/inventory?limit=1000") || die "could not read inventory for $PRODUCT_ID"
OLD_JSON=$(jq -c --argjson new "$NEW_JSON" --argjson names "$NAMES_JSON" \
  '[.data[]? | select(.name as $n | $names | index($n)) | ._id | select(. as $i | $new | index($i) | not)] | unique' <<< "$INV")
if [ "$OLD_JSON" != "[]" ]; then
  REMOVE=$(jq -nc --argjson ids "$OLD_JSON" '{assetIds: $ids}')
  ok "$(api DELETE "/product/$PRODUCT_ID/inventory" "$REMOVE")" "could not remove older assets from $PRODUCT_ID"
  echo "removed $(jq length <<< "$OLD_JSON") older asset(s) from $PRODUCT_ID"
fi

# 2. Activate this release.
ACTIVATE=$(jq -nc --argjson ids "$NEW_JSON" '{assets: ($ids | map({(.): {isActive: true}}) | add)}')
ok "$(api POST /assets/update "$ACTIVATE")" "could not activate this release"

# 3. Add this release to the product inventory.
ADD=$(jq -nc --argjson ids "$NEW_JSON" '{assetIds: $ids}')
RESP=$(api POST "/product/$PRODUCT_ID/inventory" "$ADD") || die "inventory add request failed for $PRODUCT_ID"
jq -e '.success == true' <<< "$RESP" >/dev/null || die "inventory add failed for $PRODUCT_ID: $RESP"
echo "attached $(jq length <<< "$NEW_JSON") asset(s) to $PRODUCT_ID"
