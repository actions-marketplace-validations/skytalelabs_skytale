#!/usr/bin/env bash
# Download the signed release, verify it, confirm its source matches this src/, and
# unpack its closed component and dependencies so build_auditable.sh runs here.
set -euo pipefail

PRODUCT=skytale
BASE_URL="${SKYTALE_DOWNLOAD_URL:-https://skytalelabs.com/releases}"
DIR="$(cd "$(dirname "$0")/.." && pwd)"

case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) PLATFORM=darwin-arm64 ;;
    Linux-x86_64) PLATFORM=linux-x86_64 ;;
    *) echo "No release for $(uname -s)-$(uname -m)." >&2; exit 1 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
NAME="$PRODUCT-$PLATFORM.tar.gz"
curl -fsSL "$BASE_URL/$NAME" -o "$TMP/$NAME"
curl -fsSL "$BASE_URL/$NAME.sig384" -o "$TMP/$NAME.sig384"
cat > "$TMP/release.pub" <<'PEM'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApxHARYmQho51Z9gEaqUX
eA+DpNA9n653FE6QT9SznyA2bsI36HZFH/qen2kgPeurbqChL6S1gjuAnyAiUMPi
IwcoPlaKT0KWKLjtNjlW0ZfQaL6DJKGAgnGBpyMVjRGHjWxmNBK1NCwQ9YdZXNIO
PeeRgDmuvTeDd2HhrLB+9bgwZOwGiXtsPgyU+4izIU/v4SQjE+b3trKagWwvtFof
rZjtIoxjJ0Ee2yureJ98Nm8/PRlFe0bqx0SLIBcPpIU2PofcxJhL2vFaSNpvGF5x
PlBhdBC3Hn9GynO2cIMdLkoUJyIUP+DpUixXnDHTq8rmjqUKbOCnez4wUF7yqmdG
H+G46Yb+3WpQKwWOztMZxEyqn3Nw2A2J6UPvXj2kl1HSGif0GhqqUSLME6qBzdGo
s/wfLLvA838Js6KeWnQafdC+A9PNfMuOsifCD/UziTeK6cmyRvJTjvDaBDgg/oDX
mgjEkdeivzHlOnDsHqyOCS/qFITkMnsCM248ldL9pl19/g0u6XL05cuPr8u4i/xV
HuyeBZaQvDMSHY0AUwI14itM5go67ymtVuXauChTuk82Nteq6sha3ntcd/Nnkm9h
gbuAxJwL8MmdY+B8LTpuUuJe4Q/umOr5FWcjF7mWK+yN5TeLPmQCnXcnjiKdO3G3
/jYwFVV09MVXeNgQXXATr3cCAwEAAQ==
-----END PUBLIC KEY-----
PEM
openssl dgst -sha384 -verify "$TMP/release.pub" -signature "$TMP/$NAME.sig384" "$TMP/$NAME" >/dev/null \
    || { echo "Signature check failed: this is not a Skytale release." >&2; exit 1; }
echo "Signature OK: $NAME"

tar xzf "$TMP/$NAME" -C "$TMP"
RELEASE="$(dirname "$(find "$TMP" -maxdepth 2 -name "$PRODUCT.sha384" | head -1)")"
DIFF="$(diff -r "$RELEASE/src" "$DIR/src" || true)"
if [ -n "$DIFF" ]; then
    echo "$DIFF" >&2
    echo "The release's shipped source differs from this repo." >&2
    echo "Check out the commit of this repository whose SOURCE matches release $(cat "$RELEASE/VERSION")." >&2
    exit 1
fi
echo "Source OK: the release's src/ matches this repo's src/."

rm -rf "${DIR:?}/lib" "${DIR:?}/deps"
cp -R "$RELEASE/lib" "$RELEASE/deps" "$DIR/"
# BASE_IMAGE comes from the release: it pins the toolchain image that release's
# binary was linked in.
cp "$RELEASE/$PRODUCT" "$RELEASE/$PRODUCT.sha384" "$RELEASE/VERSION" "$RELEASE/BASE_IMAGE" "$DIR/"
# The recipe that produced this release's OpenFHE. deps_recipe.sh resolves the
# other two from its own directory, so all three travel together.
cp "$RELEASE/deps_recipe.sh" "$RELEASE/fetch_dep.sh" "$RELEASE/deps.lock" "$DIR/"
# The macOS toolchain pin; a Linux release ships none, so it is copied only
# when present.
[ ! -f "$RELEASE/MACOS_TOOLCHAIN" ] || cp "$RELEASE/MACOS_TOOLCHAIN" "$DIR/"
echo "Release $(cat "$DIR/VERSION") unpacked. Next: bash scripts/build_auditable.sh"
