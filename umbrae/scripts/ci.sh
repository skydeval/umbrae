#!/bin/sh
# The full CI run. Builds and tests everything; any failure fails the run.
#
# Run it from the workspace root:
#   sh scripts/ci.sh
set -eu

cargo="${CARGO:-cargo}"

echo "== fmt"
"$cargo" fmt --all --check

echo "== clippy"
"$cargo" clippy --locked --all-targets -- -D warnings

echo "== tests"
"$cargo" test --locked

echo "ci: all steps passed"
