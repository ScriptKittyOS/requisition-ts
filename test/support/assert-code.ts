// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
import assert from "node:assert/strict";

/** fn must throw an instance of cls (with `code`, when given); a mismatch fails NAMING the error caught,
 * so a red shows why it is red (e.g. "caught NotImplementedError: …"). */
export function throwsCode(fn: () => unknown, cls: Function, code: string | null, label = "", extra: (e: any) => boolean = () => true): void {
  let caught: any = undefined;
  try {
    fn();
  } catch (e) {
    caught = e;
  }
  const want = `${cls.name}${code ? `(${code})` : ""}`;
  if (caught === undefined) assert.fail(`${label}: expected ${want}, nothing thrown`);
  if (!(caught instanceof cls) || (code !== null && (caught as any).code !== code) || !extra(caught)) {
    assert.fail(`${label}: expected ${want}, caught ${caught?.name}: ${caught?.message}`);
  }
}
