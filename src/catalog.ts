// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// G2, the tool-definition digest (the rug-pull refusal): a port of requisition-aws requisition_aws/catalog.py.
// tool_digest = lower-case hex SHA-384 of CanonicalPayload v3 (the act hash's own encoder) over the
// definition's present members among name, title, description, inputSchema, outputSchema, annotations (MCP Tool).
// A definition the encoder cannot encode (a float anywhere) has NO digest: catalog_unencodable (fail closed).
// A v2 act type declares tool_digest as an enum of the approved digests; the registration pins the definition.

import { createHash } from "node:crypto";
import { encode } from "./canonical.ts";
import { isPlainObject } from "./util.ts";

export const MEMBERS = ["name", "title", "description", "inputSchema", "outputSchema", "annotations"] as const;
export const DIGEST_PATH = "tool_digest";

export class CatalogRefusal extends Error {
  readonly code: string; // catalog_unreadable | catalog_unencodable | catalog_drift
  constructor(code: string, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "CatalogRefusal";
    this.code = code;
  }
}

export function definitionView(definition: unknown): Record<string, unknown> {
  if (!isPlainObject(definition) || typeof definition.name !== "string") {
    throw new CatalogRefusal("catalog_unreadable", "a tool definition is not an object with a name");
  }
  const view: Record<string, unknown> = Object.create(null);
  for (const k of MEMBERS) if (Object.prototype.hasOwnProperty.call(definition, k)) view[k] = definition[k];
  return view;
}

export function toolDigest(definition: unknown): string {
  const view = definitionView(definition);
  let encoded: Buffer;
  try {
    encoded = encode(view);
  } catch (error: any) {
    throw new CatalogRefusal("catalog_unencodable", error?.name ?? "Error");
  }
  return createHash("sha384").update(encoded).digest("hex");
}

/** The approved digests a display schema pins (its tool_digest enum), or []. */
export function pinnedDigests(displaySchema: unknown): string[] {
  for (const entry of Array.isArray(displaySchema) ? displaySchema : []) {
    if (isPlainObject(entry) && entry.path === DIGEST_PATH) {
      const values = entry.values;
      if (entry.type !== "enum" || !Array.isArray(values) || values.length === 0 || !values.every((v) => typeof v === "string")) {
        throw new Error("a tool_digest member must be an enum of digests");
      }
      return [...values];
    }
  }
  return [];
}
