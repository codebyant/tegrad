// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { closeSync, constants as fsConstants, fstatSync, readSync } from "node:fs";
import { resolve } from "node:path";
import { z } from "zod";
import { openBeneath } from "../server/open-beneath";

export const WHITELIST_FILE = "whitelist.json";
export const SERVER_PROPERTIES_FILE = "server.properties";
export const MAX_WHITELIST_BYTES = 1024 * 1024;
export const MAX_PROPERTIES_BYTES = 256 * 1024;

const DEFAULT_MAX_PLAYERS = 20;
const MAX_MAX_PLAYERS = 100_000;

const whitelistEntrySchema = z.object({ name: z.string() });
const whitelistFileSchema = z.array(z.unknown());

const propertiesLineRegex = /^([a-zA-Z0-9_.-]+)\s*(?:[=:]|\s)\s*(.*)$/;

/**
 * Reads a file the Minecraft process owns without following a symbolic link and
 * without reading more than `maxBytes`. Any failure reads as null.
 */
function readServerFile(serverDir: string, name: string, maxBytes: number): string | null {
  let fd: number | undefined;
  try {
    fd = openBeneath(serverDir, resolve(serverDir, name), fsConstants.O_RDONLY);
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > maxBytes) {
      return null;
    }
    // Read exactly the size checked above, so a file that grows while it is being
    // read cannot make this allocate past the limit.
    const buffer = Buffer.allocUnsafe(stat.size);
    let read = 0;
    while (read < stat.size) {
      const chunk = readSync(fd, buffer, read, stat.size - read, read);
      if (chunk <= 0) {
        break;
      }
      read += chunk;
    }
    return buffer.subarray(0, read).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // The read already failed or finished; a close error changes nothing here.
      }
    }
  }
}

/** Player names in whitelist.json, or null when the file is missing or invalid. */
export function readWhitelistNames(serverDir: string): string[] | null {
  const content = readServerFile(serverDir, WHITELIST_FILE, MAX_WHITELIST_BYTES);
  if (content === null) {
    return null;
  }

  let value: unknown;
  try {
    value = JSON.parse(content) as unknown;
  } catch {
    return null;
  }

  const parsed = whitelistFileSchema.safeParse(value);
  if (!parsed.success) {
    return null;
  }

  const names: string[] = [];
  for (const item of parsed.data) {
    const entry = whitelistEntrySchema.safeParse(item);
    if (entry.success) {
      names.push(entry.data.name);
    }
  }
  return names;
}

/** Values of server.properties the sleep listener needs. */
export interface SleepProperties {
  /** `server-ip`; empty when unset, which means every address. */
  readonly server_ip: string;
  readonly max_players: number;
  /** Raw `motd`, null when unset. */
  readonly motd: string | null;
}

function parseMaxPlayers(raw: string): number | null {
  if (!/^\d+$/.test(raw)) {
    return null;
  }
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0 || value > MAX_MAX_PLAYERS) {
    return null;
  }
  return value;
}

export function readSleepProperties(serverDir: string): SleepProperties {
  const defaults: SleepProperties = {
    server_ip: "",
    max_players: DEFAULT_MAX_PLAYERS,
    motd: null,
  };
  const content = readServerFile(serverDir, SERVER_PROPERTIES_FILE, MAX_PROPERTIES_BYTES);
  if (content === null) {
    return defaults;
  }

  let serverIp: string | null = null;
  let maxPlayers: number | null = null;
  let motd: string | null = null;

  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      continue;
    }
    const match = propertiesLineRegex.exec(trimmed);
    if (match === null) {
      continue;
    }
    const key = (match[1] ?? "").toLowerCase();
    const value = (match[2] ?? "").trim();
    if (key === "server-ip" && serverIp === null) {
      serverIp = value;
    } else if (key === "max-players" && maxPlayers === null) {
      maxPlayers = parseMaxPlayers(value);
    } else if (key === "motd" && motd === null) {
      motd = value;
    }
  }

  return {
    server_ip: serverIp ?? "",
    max_players: maxPlayers ?? DEFAULT_MAX_PLAYERS,
    motd,
  };
}
