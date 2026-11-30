#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Installs npm 12.2.0, the version that built the reviewed package file, from the registry's tarball, refused unless
# its SHA-512 is the one pinned here (the registry's dist.integrity for npm@12.2.0). npm bundles all of its own
# dependencies, so nothing else is downloaded. Trusted publishing needs npm 11.5.1 or later.
# Usage: install-npm.sh WORK_DIR
set -euo pipefail
[ "$#" = 1 ] || { echo "usage: install-npm.sh WORK_DIR" >&2; exit 2; }
sha512=66c2632a94e796649738b2d7894d710c2cc2e1696893823066687f6b0d8a52e5f2b54eeaeaa32ffdc513ecca1e49ff794a5c2ec3f9515d879f1b3182b291cf35
tarball="$1/npm-12.2.0.tgz"
curl --fail --silent --show-error --location --proto '=https' --output "$tarball" https://registry.npmjs.org/npm/-/npm-12.2.0.tgz
echo "$sha512  $tarball" | sha512sum --strict --check --quiet
npm install --global --no-audit --no-fund "$tarball"
[ "$(npm --version)" = "12.2.0" ] || { echo "install-npm: npm $(npm --version) after the install" >&2; exit 1; }
echo "install-npm: npm 12.2.0 installed (SHA-512 checked)"
