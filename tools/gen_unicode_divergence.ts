// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Writes test/vectors/node/unicode-divergence.json: the canonical composition pairs this Node's ICU composes
// that Python's unicodedata (test/vectors/python/unicode.json) does not. In those, TS
// refuses string_not_nfc where Python accepts (the fail-closed direction). test/unicode.test.ts recomputes
// the list and requires it equal, so a Node/ICU upgrade that moves it is caught.
//   node tools/gen_unicode_divergence.ts
import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export function nodeCompositionPairs(): Array<[number, number, number]> {
  const out: Array<[number, number, number]> = [];
  for (let cp = 0; cp < 0x110000; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const ch = String.fromCodePoint(cp);
    const d = [...ch.normalize("NFD")];
    if (d.length < 2) continue;
    const head = [...d.slice(0, -1).join("").normalize("NFC")];
    if (head.length !== 1) continue;
    const a = head[0].codePointAt(0)!, b = d[d.length - 1].codePointAt(0)!;
    if ((head[0] + d[d.length - 1]).normalize("NFC") === ch) out.push([a, b, cp]);
  }
  return out;
}

export function divergence(): Array<[number, number, number]> {
  const py = JSON.parse(readFileSync(join(ROOT, "test/vectors/python/unicode.json"), "utf8"));
  const known = new Set(py.composition_pairs.map((p: number[]) => `${p[0]},${p[1]}`));
  // Hangul syllables compose algorithmically in both (no decomposition mapping in unicodedata), so they are
  // not in Python's pair list: excluded here.
  return nodeCompositionPairs().filter(([a, b, cp]) => !(cp >= 0xac00 && cp <= 0xd7a3) && !known.has(`${a},${b}`)
    && !py.nfc_changing.includes(a) && (String.fromCodePoint(a) + String.fromCodePoint(b)).normalize("NFC").length < 3);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const pairs = divergence();
  const out = { node: process.versions.node, icu: process.versions.icu, unicode: process.versions.unicode, python_unidata: "15.0.0", pairs_ts_only: pairs };
  writeFileSync(join(ROOT, "test/vectors/node/unicode-divergence.json"), JSON.stringify(out, null, 1) + "\n");
  console.log(`unicode ${process.versions.unicode}: ${pairs.length} pairs compose in Node but not in Python`);
}
