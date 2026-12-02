// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { type AuditTrigger, auditEntrySchema, type KeyId, type OnBehalfOf } from "../protocol";

export const AUDITED_COMMANDS = ["server.start", "server.stop", "server.restart"] as const;

export const DEFAULT_AUDIT_MAX_ENTRIES = 5000;
const COMPACT_EVERY_WRITES = 500;

export interface AuditEntry {
  at: number;
  type: string;
  server_id: string;
  account: KeyId;
  ok: boolean;
  error_code?: string;
  on_behalf_of?: OnBehalfOf;
  /** What woke or stopped the server when no command did. */
  trigger?: AuditTrigger;
  /** Player the trigger came from, when it came from a join attempt. */
  player?: string;
}

export interface AuditLog {
  record(entry: AuditEntry): void;
  list(params: { server_id?: string; before?: number; limit: number }): AuditEntry[];
}

export function isAuditedCommand(type: string): boolean {
  return (AUDITED_COMMANDS as readonly string[]).includes(type);
}

function selectEntries(
  entries: readonly AuditEntry[],
  params: { server_id?: string; before?: number; limit: number },
  maxEntries: number,
): AuditEntry[] {
  const limit = Math.max(1, Math.min(params.limit, maxEntries));
  const selected: AuditEntry[] = [];
  for (let i = entries.length - 1; i >= 0 && selected.length < limit; i--) {
    const entry = entries[i];
    if (entry === undefined) {
      continue;
    }
    if (params.server_id !== undefined && entry.server_id !== params.server_id) {
      continue;
    }
    if (params.before !== undefined && entry.at >= params.before) {
      continue;
    }
    selected.push(entry);
  }
  return selected;
}

function parseLines(raw: string): AuditEntry[] {
  const entries: AuditEntry[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }
    let value: unknown;
    try {
      value = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const parsed = auditEntrySchema.safeParse(value);
    if (parsed.success) {
      const entry = parsed.data;
      entries.push({
        at: entry.at,
        type: entry.type,
        server_id: entry.server_id,
        account: entry.account,
        ok: entry.ok,
        ...(entry.error_code !== undefined ? { error_code: entry.error_code } : {}),
        ...(entry.on_behalf_of !== undefined ? { on_behalf_of: entry.on_behalf_of } : {}),
        ...(entry.trigger !== undefined ? { trigger: entry.trigger } : {}),
        ...(entry.player !== undefined ? { player: entry.player } : {}),
      });
    }
  }
  return entries;
}

export function createMemoryAuditLog(options?: { maxEntries?: number }): AuditLog {
  const maxEntries = options?.maxEntries ?? DEFAULT_AUDIT_MAX_ENTRIES;
  const entries: AuditEntry[] = [];
  return {
    record(entry: AuditEntry): void {
      entries.push(entry);
      if (entries.length > maxEntries) {
        entries.splice(0, entries.length - maxEntries);
      }
    },
    list(params): AuditEntry[] {
      return selectEntries(entries, params, maxEntries);
    },
  };
}

export function createFileAuditLog(path: string, options?: { maxEntries?: number }): AuditLog {
  const maxEntries = options?.maxEntries ?? DEFAULT_AUDIT_MAX_ENTRIES;
  mkdirSync(dirname(path), { recursive: true });
  if (!existsSync(path)) {
    writeFileSync(path, "", { mode: 0o600 });
  }
  if (process.platform !== "win32") {
    chmodSync(path, 0o600);
  }

  let writes = 0;

  function readEntries(): AuditEntry[] {
    try {
      return parseLines(readFileSync(path, "utf8"));
    } catch {
      return [];
    }
  }

  function compact(): void {
    const entries = readEntries();
    if (entries.length <= maxEntries) {
      return;
    }
    const kept = entries.slice(-maxEntries);
    const body =
      kept.length > 0 ? `${kept.map((entry) => JSON.stringify(entry)).join("\n")}\n` : "";
    writeFileSync(path, body, { mode: 0o600 });
    if (process.platform !== "win32") {
      chmodSync(path, 0o600);
    }
  }

  return {
    record(entry: AuditEntry): void {
      appendFileSync(path, `${JSON.stringify(entry)}\n`);
      writes++;
      if (writes % COMPACT_EVERY_WRITES === 0) {
        compact();
      }
    },
    list(params): AuditEntry[] {
      return selectEntries(readEntries(), params, maxEntries);
    },
  };
}
