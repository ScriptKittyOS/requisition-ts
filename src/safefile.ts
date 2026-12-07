// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The one way this package makes a file it later trusts (the store, store.ts; requisition-aws's safefile.py is the
// same rule in Python).
//
// The folder: privateFolder makes it (mode 0700) when it is absent, and refuses one that is a link, is not a folder,
// is owned by another account, or may be written by another account: by every account (unless the sticky bit is
// set), or by a group other than this process's own. A folder another account made first is refused by name, never
// trusted. Nothing but this account can then add, swap or link a name in it, so a name checked there stays checked.
//
// The file: newOrOwnFile creates it with O_CREAT | O_EXCL | O_NOFOLLOW and mode 0600, or opens the one there with
// O_NOFOLLOW (a link at the name is refused, never followed), and checks it on its descriptor: a regular file, owned
// by this account, readable and writable by this account alone. A file of another form, owner or mode is refused.
// Where the platform has no account ids (process.getuid absent), the owner checks are not made; the mode checks are.
import { closeSync, fstatSync, lstatSync, mkdirSync, openSync, constants as FS, type Stats } from "node:fs";
import { dirname, resolve } from "node:path";

const NOFOLLOW = FS.O_NOFOLLOW ?? 0;

/** A folder or file this package refuses to trust (its form, owner or mode). */
export class UnsafeFile extends Error {
  readonly path: string;
  readonly reason: string;
  constructor(path: string, reason: string) {
    super(`${path}: ${reason}; refused`);
    this.name = "UnsafeFile";
    this.path = path;
    this.reason = reason;
  }
}

const uid = (): number | null => (typeof process.getuid === "function" ? process.getuid() : null);
const gid = (): number | null => (typeof process.getgid === "function" ? process.getgid() : null);

function folderRefusal(info: Stats): string | null {
  const mode = info.mode & 0o7777;
  if (!info.isDirectory()) return "not a folder";
  const me = uid();
  if (me !== null && info.uid !== me) return `owned by another account (uid ${info.uid})`;
  if (mode & 0o002 && !(mode & 0o1000)) return `every account may write in it (mode ${mode.toString(8)})`;
  const group = gid();
  if (mode & 0o020 && group !== null && info.gid !== group) {
    return `the group ${info.gid}, not this process's own, may write in it (mode ${mode.toString(8)})`;
  }
  return null;
}

/** The folder `path`, made with mode 0700 (its missing parents with the process's default) when absent; refused
 * (UnsafeFile) when it is a link or not a folder of this account that no other account may write. */
export function privateFolder(path: string): string {
  const folder = resolve(path);
  mkdirSync(dirname(folder), { recursive: true });
  try {
    mkdirSync(folder, { mode: 0o700 });
  } catch (error: any) {
    if (error?.code !== "EEXIST") throw error;
  }
  const info = lstatSync(folder);
  if (info.isSymbolicLink()) throw new UnsafeFile(folder, "a link, not a folder");
  const refusal = folderRefusal(info);
  if (refusal !== null) throw new UnsafeFile(folder, refusal);
  return folder;
}

function fileRefusal(info: Stats): string | null {
  const me = uid();
  if (!info.isFile()) return "not a regular file";
  if (me !== null && info.uid !== me) return `owned by another account (uid ${info.uid})`;
  if (info.mode & 0o077) return `mode ${(info.mode & 0o777).toString(8)}, wider than 600`;
  return null;
}

/** The file `path` in a private folder: created new (O_CREAT | O_EXCL | O_NOFOLLOW, mode 0600) when absent, else the
 * one there opened with O_NOFOLLOW; either way checked on its descriptor (above), then closed. */
export function newOrOwnFile(path: string): void {
  let fd: number;
  try {
    fd = openSync(path, FS.O_CREAT | FS.O_EXCL | FS.O_WRONLY | NOFOLLOW, 0o600);
  } catch (error: any) {
    if (error?.code !== "EEXIST") throw error;
    try {
      fd = openSync(path, FS.O_RDONLY | NOFOLLOW);
    } catch (again: any) {
      if (again?.code === "ELOOP") throw new UnsafeFile(path, "a link, never followed");
      throw again;
    }
  }
  try {
    const refusal = fileRefusal(fstatSync(fd));
    if (refusal !== null) throw new UnsafeFile(path, refusal);
  } finally {
    closeSync(fd);
  }
}
