#!/bin/sh
# Refresh the upstream lexicon snapshot (crates/umbrae-lexicons/upstream/)
# that the parity test checks parity.json against. Run it on the build
# machine from the workspace root, like ci.sh:
#   sh scripts/refresh-upstream-lexicons.sh [atproto-ref] [bsky-ref]
#
# The refs default to main. It sparse-clones the lexicons/ directories of
# bluesky-social/atproto and bluesky-social/bsky, copies
# @atproto/pds/dist/lexicons/ out of the reference spaces PDS image with
# docker create and docker cp (the spaces record types are on neither main
# yet, and the image carries only generated .defs.js files for them), and
# runs the refresh_upstream example, which rewrites the snapshot and prints
# the record types added, removed and changed.
#
# Then copy upstream/ back to the working tree, re-review every changed
# record type, update parity.json (its fields, the Umbrae side, and
# reviewed), and commit both together.
set -eu

ATPROTO_REF=${1:-main}
BSKY_REF=${2:-main}
IMAGE=ghcr.io/bluesky-social/atproto:pds-spaces-alpha
here=$(cd "$(dirname "$0")/.." && pwd)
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
IMAGE_DIGEST=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE" | sed 's/.*@//')
echo "revision $IMAGE_REVISION, $IMAGE_DIGEST"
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
echo "== done: copy $out back and update parity.json"
