// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { writeFileAtomic } from "../agent/state";
import {
  ProtocolError,
  SERVER_ID_REGEX,
  type ServerSleepSettings,
  serverIdSchema,
  serverSleepSettingsSchema,
} from "../protocol";

export const SLEEP_DIR_MODE = 0o700;
export const SLEEP_FILE_MODE = 0o600;
export const MAX_STATUS_CACHE_BYTES = 64 * 1024;

/**
 * Per-server sleep state, kept in the agent's state folder: the server process can
 * write its own folder, so nothing here can live with the server's files.
 */
export interface SleepRecord {
  readonly v: 1;
  readonly settings: ServerSleepSettings;
  /** How long the last boot took, from the start request to the first status answer. */
  readonly last_boot_ms: number | null;
}

export interface StatusCache {
  readonly v: 1;
  readonly captured_at: number;
  /** The raw status JSON the server answered with, as an object. */
  readonly json: Record<string, unknown>;
}

export interface SleepStore {
  read(serverId: string): SleepRecord | null;
  writeSettings(serverId: string, settings: ServerSleepSettings): SleepRecord;
  setLastBootMs(serverId: string, ms: number): void;
  readStatusCache(serverId: string): StatusCache | null;
  /** Stores the status unless only the player count or sample changed. Returns true when written. */
  writeStatusCache(serverId: string, json: Record<string, unknown>, at: number): boolean;
  remove(serverId: string): void;
  /** Ids of servers that have a sleep record. */
  listConfigured(): string[];
}

const sleepRecordSchema = z
  .object({
    v: z.literal(1),
    settings: serverSleepSettingsSchema,
    last_boot_ms: z.number().int().nonnegative().nullable(),
  })
  .strict();

const statusCacheSchema = z
  .object({
    v: z.literal(1),
    captured_at: z.number().int().nonnegative(),
    json: z.record(z.string(), z.unknown()),
  })
  .strict();

const statusTimestampSchema = z.number().int().nonnegative();

function assertServerId(serverId: string): string {
  if (!serverIdSchema.safeParse(serverId).success) {
    throw new ProtocolError("invalid_body", "Invalid server id");
  }
  return serverId;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Everything in a status answer that does not change just because players came and went. */
function stableStatusPart(json: Record<string, unknown>): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...json };
  const players = json.players;
  if (isRecord(players)) {
    const rest: Record<string, unknown> = { ...players };
    delete rest.online;
    delete rest.sample;
    copy.players = rest;
  }
  return copy;
}

function readJsonFile(path: string): unknown {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return null;
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

function parseOrThrow<S extends z.ZodType>(schema: S, value: unknown): z.output<S> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new ProtocolError("invalid_body", "Invalid sleep state");
  }
  return parsed.data;
}

export function createSleepStore(sleepDir: string): SleepStore {
  /** Last stable part written or read per server, so a status only rewrites when it changes. */
  const stableParts = new Map<string, string>();

  function recordPath(serverId: string): string {
    return join(sleepDir, `${serverId}.json`);
  }

  function statusPath(serverId: string): string {
    return join(sleepDir, `${serverId}.status.json`);
  }

  function writeRecord(serverId: string, record: SleepRecord): void {
    const content = `${JSON.stringify(record, null, 2)}\n`;
    writeFileAtomic(recordPath(serverId), content, {
      mode: SLEEP_FILE_MODE,
      dirMode: SLEEP_DIR_MODE,
    });
  }

  function read(serverId: string): SleepRecord | null {
    const validId = assertServerId(serverId);
    const parsed = sleepRecordSchema.safeParse(readJsonFile(recordPath(validId)));
    if (!parsed.success) {
      return null;
    }
    return parsed.data;
  }

  function writeSettings(serverId: string, settings: ServerSleepSettings): SleepRecord {
    const validId = assertServerId(serverId);
    const existing = read(validId);
    const record = parseOrThrow(sleepRecordSchema, {
      v: 1,
      settings,
      last_boot_ms: existing?.last_boot_ms ?? null,
    });
    writeRecord(validId, record);
    return record;
  }

  function setLastBootMs(serverId: string, ms: number): void {
    const validId = assertServerId(serverId);
    const existing = read(validId);
    if (existing === null) {
      return;
    }
    const record = parseOrThrow(sleepRecordSchema, {
      v: 1,
      settings: existing.settings,
      last_boot_ms: ms,
    });
    writeRecord(validId, record);
  }

  function readStatusCache(serverId: string): StatusCache | null {
    const validId = assertServerId(serverId);
    const parsed = statusCacheSchema.safeParse(readJsonFile(statusPath(validId)));
    if (!parsed.success) {
      return null;
    }
    return parsed.data;
  }

  function writeStatusCache(serverId: string, json: Record<string, unknown>, at: number): boolean {
    const validId = assertServerId(serverId);
    const capturedAt = parseOrThrow(statusTimestampSchema, at);
    const cache = parseOrThrow(statusCacheSchema, { v: 1, captured_at: capturedAt, json });
    if (Buffer.byteLength(JSON.stringify(json), "utf8") > MAX_STATUS_CACHE_BYTES) {
      return false;
    }
    const content = `${JSON.stringify(cache, null, 2)}\n`;

    const stable = JSON.stringify(stableStatusPart(json));
    let previous = stableParts.get(validId);
    if (previous === undefined) {
      const existing = readStatusCache(validId);
      if (existing !== null) {
        previous = JSON.stringify(stableStatusPart(existing.json));
        stableParts.set(validId, previous);
      }
    }
    if (previous === stable) {
      return false;
    }

    writeFileAtomic(statusPath(validId), content, {
      mode: SLEEP_FILE_MODE,
      dirMode: SLEEP_DIR_MODE,
    });
    stableParts.set(validId, stable);
    return true;
  }

  function remove(serverId: string): void {
    const validId = assertServerId(serverId);
    rmSync(recordPath(validId), { force: true });
    rmSync(statusPath(validId), { force: true });
    stableParts.delete(validId);
  }

  function listConfigured(): string[] {
    let names: string[];
    try {
      names = readdirSync(sleepDir);
    } catch {
      return [];
    }

    const ids: string[] = [];
    for (const name of names) {
      if (!name.endsWith(".json") || name.endsWith(".status.json")) {
        continue;
      }
      const id = name.slice(0, -".json".length);
      if (!SERVER_ID_REGEX.test(id)) {
        continue;
      }
      ids.push(id);
    }
    ids.sort((a, b) => a.localeCompare(b));
    return ids;
  }

  return {
    read,
    writeSettings,
    setLastBootMs,
    readStatusCache,
    writeStatusCache,
    remove,
    listConfigured,
  };
}
