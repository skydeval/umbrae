#!/bin/sh
# Refresh the upstream lexicon snapshot (crates/umbrae-lexicons/upstream/)
# that the parity test checks parity.json against. It needs Docker. Run it
# from the workspace root, like ci.sh:
#   sh scripts/refresh-upstream-lexicons.sh [atproto-ref] [bsky-ref]
#
# The atproto ref defaults to the reference PDS pin, PIN in
# scripts/build-reference-pds.sh, and the bsky ref to main. It sparse-clones
# the lexicons/ directories of bluesky-social/atproto and
# bluesky-social/bsky, copies @atproto/pds/dist/lexicons/ out of the
# reference PDS image that script builds, with docker create and docker cp
# (the image bundles third-party record types that aren't on either main,
# as generated .defs.js files only), and runs the refresh_upstream example,
# which rewrites the snapshot and prints the record types added, removed
# and changed. The image must be built from the same atproto commit: to
# move the atproto ref, move PIN and run build-reference-pds.sh first.
#
# Then review every changed record type, update parity.json (its fields,
# the Umbrae side, and reviewed), and commit both together.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
PIN=$(sed -n 's/^PIN=//p' "$here/scripts/build-reference-pds.sh")
ATPROTO_REF=${1:-$PIN}
BSKY_REF=${2:-main}
IMAGE=atproto-reference:beta-$(printf '%.10s' "$PIN")
out="$here/crates/umbrae-lexicons/upstream"
tmp=$(mktemp -d)
box=
cleanup() {
	[ -n "$box" ] && docker rm -f "$box" >/dev/null 2>&1
	rm -rf "$tmp"
	return 0
}
trap cleanup EXIT

clone() {
	git clone -q --filter=blob:none --no-checkout --sparse \
		"https://github.com/bluesky-social/$1.git" "$tmp/$1"
	git -C "$tmp/$1" sparse-checkout set lexicons
	git -C "$tmp/$1" -c advice.detachedHead=false checkout -q "$2"
	git -C "$tmp/$1" rev-parse HEAD
}
echo "== atproto $ATPROTO_REF"
ATPROTO_COMMIT=$(clone atproto "$ATPROTO_REF")
echo "$ATPROTO_COMMIT"
echo "== bsky $BSKY_REF"
BSKY_COMMIT=$(clone bsky "$BSKY_REF")
echo "$BSKY_COMMIT"

echo "== $IMAGE"
IMAGE_REVISION=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE")
# A local build has no repo digest; its image ID identifies it.
IMAGE_DIGEST=$(docker image inspect --format '{{.Id}}' "$IMAGE")
echo "revision $IMAGE_REVISION, $IMAGE_DIGEST"
[ "$IMAGE_REVISION" = "$ATPROTO_COMMIT" ] || {
	echo "$IMAGE is built from $IMAGE_REVISION, not $ATPROTO_COMMIT"
	exit 1
}
box=$(docker create "$IMAGE")
lex=$(docker run --rm --entrypoint sh "$IMAGE" -c \
	'find / -type d -path "*/@atproto/pds/dist/lexicons" 2>/dev/null | head -n 1')
[ -n "$lex" ] || { echo "no @atproto/pds/dist/lexicons in the image"; exit 1; }
docker cp -q "$box:$lex" "$tmp/r"
docker rm -f "$box" >/dev/null
box=

echo "== refresh"
mkdir -p "$out"
REFRESHED=$(date -u +%F) ATPROTO_COMMIT=$ATPROTO_COMMIT BSKY_COMMIT=$BSKY_COMMIT \
	IMAGE=$IMAGE IMAGE_REVISION=$IMAGE_REVISION IMAGE_DIGEST=$IMAGE_DIGEST \
	cargo run -q -p umbrae-lexicons --example refresh_upstream -- \
	"$tmp/atproto/lexicons" "$tmp/bsky/lexicons" "$tmp/r" "$out"
echo "== done: update parity.json"
