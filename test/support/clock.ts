// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A controllable clock (requisition-aws tests/conftest.py Clock): 2026-11-09T12:00:00Z, advanced by hand.
export class Clock {
  t = Date.UTC(2026, 10, 9, 12, 0, 0) / 1000;
  readonly fn = (): number => this.t; // seconds, as Python's time.time
  now = (): Date => new Date(this.t * 1000);
  advance(seconds: number): void {
    this.t += seconds;
  }
}

// The refund act type's display_schema (requisition-aws tests/test_canonical.py SEED_SCHEMA).
export const ACT_TYPE = "payments.refund_send";
export const TOOL = "payments_refund_send";
export const SEED_SCHEMA = [
  { path: "agent", type: "s", required: true, min_length: 1, max_length: 64 },
  { path: "session", type: "s", required: true, min_length: 1, max_length: 64 },
  { path: "tool", type: "enum", required: true, values: ["payments.refund_send"] },
  { path: "args", type: "obj", required: true },
  { path: "args.amount_minor", type: "i", required: true, min: 1, max: 100000000 },
  { path: "args.currency", type: "enum", required: true, values: ["USD", "EUR", "GBP"] },
  { path: "args.account", type: "s", required: true, min_length: 1, max_length: 64 },
  { path: "args.reason", type: "s", required: true, min_length: 1, max_length: 200 },
];

export function refundArgs(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { amount_minor: 1250, currency: "USD", account: "acct-7781", reason: "duplicate charge", ...over };
}

export function argumentsObject(agent: string, session: string, tool: string, toolArgs: Record<string, unknown>) {
  return { agent, session, tool, args: toolArgs };
}
