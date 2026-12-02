#!/bin/sh
# Build the reference PDS (bluesky-social/atproto) as a Docker image for the
# interop harness (sh scripts/interop.sh, PDS_IMPL=reference). It needs
# Docker:
#   sh scripts/build-reference-pds.sh
#
# The commit is pinned here and moved by hand. The image is the pds target of
# the repository's own Dockerfile, tagged
# atproto-reference:beta-<first 10 characters of PIN> and labelled with the
# commit; an existing one is kept unless REBUILD=1. The clone is a scratch
# directory, removed afterwards.
set -u

REPO=https://github.com/bluesky-social/atproto
PIN=209184efa72fe60e6374bed5a8e9ad07bf9e0838
short=$(printf '%.10s' "$PIN")
tag=atproto-reference:beta-$short

if [ "${REBUILD:-0}" != 1 ] && docker image inspect "$tag" >/dev/null 2>&1; then
	echo "== $tag exists (REBUILD=1 to build it again)"
	exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q "$REPO" "$tmp/src" || exit 1
git -C "$tmp/src" checkout -q "$PIN" || exit 1
echo "== building $tag $(date -u +%FT%TZ)"
DOCKER_BUILDKIT=1 docker build -f "$tmp/src/Dockerfile" --target pds \
	--label org.opencontainers.image.revision="$PIN" \
	--label org.opencontainers.image.source="$REPO" \
	-t "$tag" "$tmp/src" >"$tmp/build.log" 2>&1
status=$?
tail -5 "$tmp/build.log"
echo "== build exit $status $(date -u +%FT%TZ)"
exit $status
