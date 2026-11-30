// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Tool -> act type registry (requisition-aws registry.py). A tool not registered is denied. G2: a v2 act
// type's display_schema pins the approved tool digests; `pin` is the digest THIS form sends (one enum value is its
// own pin, several need one named, a pin outside the enum refuses). The approval names the act type, not the tool, so
// one act type is reached through one tool: a second tool name on an act type already bound is refused.

import { readFileSync } from "node:fs";
import { ArgsSchema } from "./canonical.ts";
import { pinnedDigests } from "./catalog.ts";
import { parseBounded } from "./json.ts";
import { isPlainObject } from "./util.ts";

export type ToolBinding = { toolName: string; actType: string; schema: ArgsSchema | null; pinnedDigests: string[]; pin: string | null };

export class ToolRegistry {
  private readonly tools = new Map<string, ToolBinding>();

  register(toolName: string, actType: string, displaySchema?: unknown[] | null, pin?: string | null): ToolBinding {
    if (this.tools.has(toolName)) throw new Error(`tool ${JSON.stringify(toolName)} registered twice`);
    for (const other of this.tools.values()) {
      if (other.actType === actType) {
        throw new Error(`tool ${JSON.stringify(toolName)}: act type ${JSON.stringify(actType)} is already bound to tool ${JSON.stringify(other.toolName)}; `
          + "one act type is reached through one tool (an approval names the act type, not the tool)");
      }
    }
    const pinned = pinnedDigests(displaySchema);
    if (pin !== undefined && pin !== null && !pinned.includes(pin)) {
      throw new Error(`tool ${JSON.stringify(toolName)}: pin is not one of its act type's registered tool digests`);
    }
    const chosen = pin ?? (pinned.length === 1 ? pinned[0] : null);
    const binding = { toolName, actType, schema: displaySchema ? new ArgsSchema(displaySchema) : null, pinnedDigests: pinned, pin: chosen };
    this.tools.set(toolName, binding);
    return binding;
  }

  get(toolName: unknown): ToolBinding | null {
    return typeof toolName === "string" ? this.tools.get(toolName) ?? null : null;
  }

  names(): string[] {
    return [...this.tools.keys()].sort();
  }

  /** Bind {tool_name: act_type} with each act type's display_schema from a requisition.lab.seed.v1 file. */
  static fromSeed(seedPath: string, tools: Record<string, string | { act_type: string; tool_digest?: string }>): ToolRegistry {
    const seed = parseBounded(readFileSync(seedPath));
    const rows = new Map<string, any>();
    for (const row of (isPlainObject(seed) && Array.isArray(seed.act_types) ? seed.act_types : [])) {
      if (isPlainObject(row) && isPlainObject(row.registration)) rows.set(row.registration.name, row.registration);
    }
    const registry = new ToolRegistry();
    for (const [toolName, spec] of Object.entries(tools)) {
      let actType: string, pin: string | undefined;
      if (isPlainObject(spec)) {
        if (Object.keys(spec).some((k) => k !== "act_type" && k !== "tool_digest") || typeof spec.act_type !== "string") {
          throw new Error(`tool ${JSON.stringify(toolName)}: binding must be {act_type, tool_digest}`);
        }
        actType = spec.act_type;
        pin = spec.tool_digest;
      } else {
        actType = spec as string;
      }
      const row = rows.get(actType);
      if (!row) throw new Error(`act type ${JSON.stringify(actType)} is not in ${seedPath}`);
      if (row.act_hash_derivation !== "args_sha384") throw new Error(`act type ${JSON.stringify(actType)} is not an argument row (args_sha384)`);
      registry.register(toolName, actType, row.display_schema, pin);
    }
    return registry;
  }
}
