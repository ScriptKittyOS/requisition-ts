#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Installs Node.js 22.23.2, the version that built the reviewed package file, from nodejs.org's linux-x64 tarball,
# refused unless its SHA-256 is the one pinned here (its line in https://nodejs.org/dist/v22.23.2/SHASUMS256.txt).
# Unpacks it into WORK_DIR/node and adds its bin folder to GITHUB_PATH (the later steps of the job), or prints that
# folder when GITHUB_PATH is not set.
# Usage: install-node.sh WORK_DIR
set -euo pipefail
[ "$#" = 1 ] || { echo "usage: install-node.sh WORK_DIR" >&2; exit 2; }
version=22.23.2
sha256=d60acfe00a2932254bb0ad20e01b0d74397a0875595de719654b214f4b03f307
name="node-v$version-linux-x64"
tarball="$1/$name.tar.xz"
curl --fail --silent --show-error --location --proto '=https' --output "$tarball" "https://nodejs.org/dist/v$version/$name.tar.xz"
echo "$sha256  $tarball" | sha256sum --strict --check --quiet
mkdir "$1/node"
tar -xJf "$tarball" -C "$1/node" --strip-components 1
node_dir="$1/node/bin"
[ "$("$node_dir/node" --version)" = "v$version" ] || { echo "install-node: $("$node_dir/node" --version) after the install" >&2; exit 1; }
if [ -n "${GITHUB_PATH:-}" ]; then echo "$node_dir" >> "$GITHUB_PATH"; else echo "$node_dir"; fi
echo "install-node: node v$version installed (SHA-256 checked)" >&2
