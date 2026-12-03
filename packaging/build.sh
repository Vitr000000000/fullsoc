#!/bin/sh
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(dirname "$DIR")"
STAGING="$DIR/build-root"

cp "$ROOT/src/mini_soc_linux.py" "$STAGING/opt/mini-soc/"
mkdir -p "$STAGING/opt/mini-soc/rules"
cp "$ROOT/rules/default-rules.json" "$STAGING/opt/mini-soc/rules/"

dpkg-deb --build --root-owner-group \
    "$STAGING" "$ROOT/mini-soc_1.0.0_amd64.deb"
