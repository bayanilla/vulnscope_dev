#!/bin/sh
# Rebuild vulnflow/static/vendor/three.min.js (the global THREE the Explorer's 3D views use) from the
# three.js release on npm. Needs Node.js on the machine that runs it; VulnScope itself never runs Node.
#   scripts/vendor/build_three.sh [version]      (default: the version below)
# Then update three.LICENSE and THIRD_PARTY_NOTICES.md, and check 3D and the Timeline in every theme.
set -eu
VERSION="${1:-0.187.0}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp "$ROOT/scripts/vendor/three-entry.js" "$WORK/entry.js"
cd "$WORK"
npm init -y >/dev/null
npm install --silent --no-audit --no-fund "three@$VERSION" esbuild@0.24.2
npx esbuild entry.js --bundle --minify --format=iife --global-name=THREE --target=es2020 \
  --legal-comments=none --banner:js="/**
 * three.js r$(echo "$VERSION" | cut -d. -f2) (https://threejs.org), only the classes VulnScope uses
 * Copyright 2010-2026 Three.js Authors
 * SPDX-License-Identifier: MIT
 */" --outfile="$ROOT/vulnflow/static/vendor/three.min.js"
cp node_modules/three/LICENSE "$ROOT/vulnflow/static/vendor/three.LICENSE"
echo "three.js $VERSION -> vulnflow/static/vendor/three.min.js ($(wc -c < "$ROOT/vulnflow/static/vendor/three.min.js") bytes)"
