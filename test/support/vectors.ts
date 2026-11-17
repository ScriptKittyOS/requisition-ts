// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const VECTORS = join(ROOT, "test", "vectors");

export function load(rel: string): any {
  return JSON.parse(readFileSync(join(VECTORS, rel), "utf8"));
}

export const b64 = (s: string): Buffer => Buffer.from(s, "base64");
