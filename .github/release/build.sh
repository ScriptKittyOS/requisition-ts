#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Builds the release file of COMMIT into OUT (a new folder): the npm package tarball. The sources are
# `git archive COMMIT`, unpacked into a new folder beside OUT, so nothing in the working tree can reach the build.
# The dependencies are installed with `npm ci` from package-lock.json (exact versions, sha512 integrity), without
# their install scripts; `npm pack` then runs the package's own prepack script (the TypeScript build) and writes the
# tarball. npm writes fixed timestamps and sorted entries, so the same sources, node 22.23.2 and npm 12.2.0 give the
# same bytes.
# RELEASE_NODE_MODULES=<folder> links an existing node_modules installed from the same package-lock.json instead of
# running `npm ci` (a local rehearsal without the network); the release workflow never sets it.
# Usage: build.sh COMMIT OUT
set -euo pipefail
# a file's permissions can reach the package (npm pack keeps them as they are on disk): the same for every build
umask 022
[ "$#" = 2 ] || { echo "usage: build.sh COMMIT OUT" >&2; exit 2; }
commit=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
[ ! -e "$out" ] || { echo "build.sh: $out already exists" >&2; exit 2; }
node_version=$(node --version)
npm_version=$(npm --version)
[ "$node_version" = "v22.23.2" ] || { echo "build.sh: node $node_version, the release is built with v22.23.2" >&2; exit 1; }
[ "$npm_version" = "12.2.0" ] || { echo "build.sh: npm $npm_version, the release is built with 12.2.0" >&2; exit 1; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
src="$out.src"
mkdir "$src"
git -C "$root" archive "$commit" | tar -x -C "$src"
if [ -n "${RELEASE_NODE_MODULES:-}" ]; then
  ln -s "$RELEASE_NODE_MODULES" "$src/node_modules"
else
  (cd "$src" && npm ci --ignore-scripts --no-audit --no-fund)
fi
(cd "$src" && npm pack --pack-destination "$out" --json > "$out.pack.json")
(cd "$out" && sha256sum -- *)
