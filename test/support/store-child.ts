// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A child process for the cross-process store test: claim one key (or admit one spend) and print the result.
import { Store } from "../../src/store.ts";

const [path, mode, key, payload] = process.argv.slice(2);
const store = new Store(path);
if (mode === "create") {
  const [created] = store.createIfAbsent("ran", key, { by: process.pid });
  process.stdout.write(created ? "won\n" : "lost\n");
} else {
  const record = JSON.parse(payload);
  const admission = store.admit(record, { spend: { statement_id: key, approval_request_id: "appr-1", by: process.pid } });
  process.stdout.write((admission.code ?? "admitted") + "\n");
}
store.close();
