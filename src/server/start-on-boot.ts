// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Logger } from "../agent/logger";
import { writeFileAtomic } from "../agent/state";
import { DEFAULT_START_ON_BOOT, ProtocolError } from "../protocol";
import type { ServerMetadata } from "./registry";

/** Remembers the boot the servers were last brought up for, so a tegrad restart starts nothing. */
export const START_ON_BOOT_FILENAME = "start-on-boot.json";
const BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id";

export interface StartOnBootOptions {
  readonly stateDir: string;
  readonly listServers: () => readonly ServerMetadata[];
  readonly startServer: (serverId: string) => Promise<void>;
  readonly logger?: Logger;
  /** The machine's current boot, or null when it cannot be told (then servers are never started). */
  readonly readBootId?: () => string | null;
}

export function readLinuxBootId(): string | null {
  try {
    const id = readFileSync(BOOT_ID_PATH, "utf8").trim();
    return id.length > 0 ? id : null;
  } catch {
    return null;
  }
}

/** Whether a server comes up on this boot, from its start_on_boot choice. */
export function shouldStartOnBoot(meta: ServerMetadata): boolean {
  const mode = meta.start_on_boot ?? DEFAULT_START_ON_BOOT;
  if (mode === "on") return true;
  if (mode === "off") return false;
  return meta.last_running === true;
}

/**
 * Starts the servers set to come up with the machine, once per boot. Restarting tegrad
 * (an update, a crash) on the same boot leaves servers as they are.
 */
export async function applyStartOnBoot(options: StartOnBootOptions): Promise<string[]> {
  const bootId = (options.readBootId ?? readLinuxBootId)();
  if (bootId === null) return [];
  const markerPath = join(options.stateDir, START_ON_BOOT_FILENAME);
  if (readMarker(markerPath) === bootId) return [];
  // Written first: a server that brings tegrad down must not be started again on its restart.
  writeFileAtomic(markerPath, `${JSON.stringify({ boot_id: bootId })}\n`, {
    mode: 0o600,
    dirMode: 0o700,
  });

  const started: string[] = [];
  for (const server of options.listServers()) {
    if (!shouldStartOnBoot(server)) continue;
    try {
      await options.startServer(server.id);
      started.push(server.id);
      options.logger?.info("Started server with the machine", { serverId: server.id });
    } catch (error) {
      // Already running is fine; anything else (a port another server took, no memory) is logged.
      if (error instanceof ProtocolError && error.code === "server_running") continue;
      options.logger?.warn("Could not start server with the machine", {
        serverId: server.id,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return started;
}

function readMarker(path: string): string | null {
  if (!existsSync(path)) return null;
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as { boot_id?: unknown };
    return typeof parsed.boot_id === "string" ? parsed.boot_id : null;
  } catch {
    return null;
  }
}
