#!/usr/bin/env bash
# The key file opens only under an id derived from the API key, so the cache
# name carries a hash of that key: a rotated key restores nothing.
set -euo pipefail

PRODUCT=skytale
HOME_DIR="${SKYTALE_ACTION_HOME:-$HOME/.$PRODUCT-ci}"
[ -n "${SKYTALE_API_KEY:-}" ] || {
    echo "::error::No api-key given. Pass your Skytale API key from a secret: api-key: \${{ secrets.SKYTALE_API_KEY }}"
    exit 1
}
KEY_ID="$(printf '%s' "$SKYTALE_API_KEY" | openssl dgst -sha256 | awk '{print substr($NF, 1, 16)}')"
{
    echo "home=$HOME_DIR"
    echo "prefix=$PRODUCT-ci-$SKYTALE_ACTION_RUNNER-$KEY_ID-"
} >> "${GITHUB_OUTPUT:-/dev/null}"
