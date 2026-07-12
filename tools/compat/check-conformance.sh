#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RUST_REPO=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
REFERENCE=${1:-"$RUST_REPO/testdata/compat/go-baseline/manifest.json"}

if [ "$#" -gt 0 ]; then
    shift
fi

exec python3 "$SCRIPT_DIR/conformance.py" "$REFERENCE" "$@"
