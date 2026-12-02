// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import type { Logger } from "../agent/logger";
import type { ServerState } from "../protocol";
import type { SlpDetailed } from "../server/slp";
import type { SleepStore } from "./store";

/** How often the monitor looks at every server. */
export const SLEEP_MONITOR_TICK_MS = 5_000;
/** How often one server is pinged for its player count and status cache. */
export const IDLE_CHECK_INTERVAL_MS = 30_000;
/** A boot that never answers within this window is not measured. */
export const BOOT_MEASURE_MAX_MS = 20 * 60 * 1000;

/** How long a requested start may stay non-running before the boot is considered failed. */
const BOOT_FAILED_GRACE_MS = 60_000;

export interface SleepMonitorTimers {
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
}

export interface SleepMonitorOptions {
  readonly store: SleepStore;
  /** Servers of this agent (id and port). */
  readonly listServers: () => readonly { readonly id: string; readonly port: number }[];
  readonly getState: (serverId: string) => Promise<ServerState | null>;
  readonly ping: (port: number) => Promise<SlpDetailed | null>;
  readonly stopServer: (serverId: string) => Promise<void>;
  /** Called after a server was stopped for being empty, with how long it was empty. */
  readonly onIdleStop?: (serverId: string, emptyMs: number) => void;
  readonly logger?: Logger;
  readonly now?: () => number;
  readonly timers?: SleepMonitorTimers;
  readonly tickMs?: number;
  readonly idleCheckMs?: number;
}

export interface SleepMonitor {
  start(): void;
  stop(): void;
  /** Runs one pass now (tests and the first pass after start). */
  tick(): Promise<void>;
  /** Records that a start was requested, to measure how long the boot takes. */
  noteStartRequested(serverId: string, at: number): void;
  /** Drops what is kept in memory for a server (deleted, or settings changed). */
  forget(serverId: string): void;
}

const defaultTimers: SleepMonitorTimers = {
  setInterval: (fn, ms) => setInterval(fn, ms),
  clearInterval: (handle) => clearInterval(handle as ReturnType<typeof setInterval>),
};

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export function createSleepMonitor(options: SleepMonitorOptions): SleepMonitor {
  const now = options.now ?? (() => Date.now());
  const timers = options.timers ?? defaultTimers;
  const tickMs = options.tickMs ?? SLEEP_MONITOR_TICK_MS;
  const idleCheckMs = options.idleCheckMs ?? IDLE_CHECK_INTERVAL_MS;
  const logger = options.logger;

  const emptySince = new Map<string, number>();
  const lastIdleCheckAt = new Map<string, number>();
  const startRequestedAt = new Map<string, number>();
  const stopping = new Set<string>();

  let handle: unknown = null;
  let ticking = false;

  async function pingServer(port: number): Promise<SlpDetailed | null> {
    try {
      return await options.ping(port);
    } catch {
      return null;
    }
  }

  async function readState(serverId: string): Promise<ServerState | null> {
    try {
      return await options.getState(serverId);
    } catch {
      return null;
    }
  }

  async function stopEmptyServer(serverId: string, since: number, at: number): Promise<void> {
    stopping.add(serverId);
    try {
      await options.stopServer(serverId);
      options.onIdleStop?.(serverId, at - since);
      logger?.info("Stopped empty server", { serverId });
    } catch (error) {
      logger?.warn("Could not stop empty server", { serverId, message: errorMessage(error) });
    } finally {
      stopping.delete(serverId);
      emptySince.delete(serverId);
      lastIdleCheckAt.delete(serverId);
    }
  }

  async function processServer(server: {
    readonly id: string;
    readonly port: number;
  }): Promise<void> {
    const serverId = server.id;
    const record = options.store.read(serverId);
    if (record === null && !startRequestedAt.has(serverId)) {
      emptySince.delete(serverId);
      return;
    }

    const state = await readState(serverId);
    if (state === null) {
      return;
    }
    const at = now();
    if (state !== "running") {
      emptySince.delete(serverId);
      const requestedAt = startRequestedAt.get(serverId);
      if (
        (state === "stopped" || state === "crashed") &&
        requestedAt !== undefined &&
        at - requestedAt > BOOT_FAILED_GRACE_MS
      ) {
        startRequestedAt.delete(serverId);
      }
      return;
    }

    let detailed: SlpDetailed | null = null;
    let pinged = false;
    const requestedAt = startRequestedAt.get(serverId);
    if (requestedAt !== undefined) {
      if (at - requestedAt > BOOT_MEASURE_MAX_MS) {
        startRequestedAt.delete(serverId);
      } else {
        // A successful ping is also the first status answer of the boot.
        pinged = true;
        detailed = await pingServer(server.port);
        if (detailed !== null) {
          options.store.setLastBootMs(serverId, at - requestedAt);
          startRequestedAt.delete(serverId);
          if (record !== null) {
            options.store.writeStatusCache(serverId, detailed.raw, at);
          }
        }
      }
    }
    if (record === null) {
      return;
    }

    const autoStopMinutes = record.settings.auto_stop_minutes;
    if (autoStopMinutes !== null && stopping.has(serverId)) {
      return;
    }

    const lastCheck = lastIdleCheckAt.get(serverId);
    if (lastCheck !== undefined && at - lastCheck < idleCheckMs) {
      return;
    }
    lastIdleCheckAt.set(serverId, at);

    if (!pinged) {
      detailed = await pingServer(server.port);
    }
    if (detailed === null) {
      // An unknown state never counts as empty.
      emptySince.delete(serverId);
      return;
    }

    options.store.writeStatusCache(serverId, detailed.raw, at);
    if (autoStopMinutes === null) {
      return;
    }
    if (detailed.result.online > 0) {
      emptySince.delete(serverId);
      return;
    }

    const since = emptySince.get(serverId) ?? at;
    emptySince.set(serverId, since);
    if (at - since >= autoStopMinutes * 60_000) {
      await stopEmptyServer(serverId, since, at);
    }
  }

  async function tick(): Promise<void> {
    if (ticking) {
      return;
    }
    ticking = true;
    try {
      for (const server of options.listServers()) {
        try {
          await processServer(server);
        } catch (error) {
          logger?.warn("Sleep monitor pass failed for server", {
            serverId: server.id,
            message: errorMessage(error),
          });
        }
      }
    } finally {
      ticking = false;
    }
  }

  return {
    start(): void {
      if (handle !== null) {
        return;
      }
      handle = timers.setInterval(() => {
        void tick();
      }, tickMs);
    },

    stop(): void {
      if (handle !== null) {
        timers.clearInterval(handle);
        handle = null;
      }
    },

    tick,

    noteStartRequested(serverId: string, at: number): void {
      startRequestedAt.set(serverId, at);
    },

    forget(serverId: string): void {
      emptySince.delete(serverId);
      lastIdleCheckAt.delete(serverId);
      startRequestedAt.delete(serverId);
      stopping.delete(serverId);
    },
  };
}
