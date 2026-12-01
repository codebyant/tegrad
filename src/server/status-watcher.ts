// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import type { ServerState, ServerStatusChanged } from "../protocol";

export const DEFAULT_STATUS_POLL_INTERVAL_MS = 3_000;
export const DEFAULT_PLAYERS_POLL_INTERVAL_MS = 30_000;

/** Maps a systemd `ActiveState` to the state clients see, or null when it is not meaningful. */
export function mapUnitState(activeState: string): ServerState | null {
  switch (activeState) {
    case "active":
    case "reloading":
      return "running";
    case "activating":
      return "starting";
    case "deactivating":
      return "stopping";
    case "inactive":
      return "stopped";
    case "failed":
      return "crashed";
    default:
      return null;
  }
}

export interface StatusWatcherTimers {
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
}

export interface StatusWatcherOptions {
  readonly listServerIds: () => readonly string[];
  readonly getState: (serverId: string) => Promise<ServerState | null>;
  readonly emit: (change: ServerStatusChanged) => void;
  /** Polling only runs while this returns true (e.g. while someone is subscribed). */
  readonly shouldPoll?: () => boolean;
  /** Reads the players online of a running server, or null when unknown. */
  readonly readPlayers?: (serverId: string) => Promise<{ online: number; max: number } | null>;
  readonly playersIntervalMs?: number;
  readonly now?: () => number;
  readonly intervalMs?: number;
  readonly timers?: StatusWatcherTimers;
}

export interface ServerStatusWatcher {
  start(): void;
  stop(): void;
  /** Reads the server's state now and emits a change if it differs from the last one seen. */
  refresh(serverId: string): Promise<void>;
  /** Forgets a server that no longer exists. */
  forget(serverId: string): void;
  pollOnce(): Promise<void>;
}

const defaultTimers: StatusWatcherTimers = {
  setInterval: (fn, ms) => setInterval(fn, ms),
  clearInterval: (handle) => clearInterval(handle as ReturnType<typeof setInterval>),
};

export function createServerStatusWatcher(options: StatusWatcherOptions): ServerStatusWatcher {
  const now = options.now ?? (() => Date.now());
  const timers = options.timers ?? defaultTimers;
  const intervalMs = options.intervalMs ?? DEFAULT_STATUS_POLL_INTERVAL_MS;
  const playersIntervalMs = options.playersIntervalMs ?? DEFAULT_PLAYERS_POLL_INTERVAL_MS;
  const lastStates = new Map<string, ServerState>();
  const lastPlayers = new Map<string, { online: number; max: number } | null>();
  const playersReadAt = new Map<string, number>();
  let handle: unknown = null;
  let polling = false;

  async function readPlayers(serverId: string): Promise<{ online: number; max: number } | null> {
    if (options.readPlayers === undefined) {
      return null;
    }
    try {
      return await options.readPlayers(serverId);
    } catch {
      return null;
    }
  }

  /** Reads players while the interval allows and emits when online or max changed. */
  async function pollPlayers(serverId: string, state: ServerState): Promise<void> {
    if (state !== "running" || options.readPlayers === undefined) {
      return;
    }
    if (options.shouldPoll !== undefined && !options.shouldPoll()) {
      return;
    }
    const at = now();
    const lastRead = playersReadAt.get(serverId);
    if (lastRead !== undefined && at - lastRead < playersIntervalMs) {
      return;
    }
    playersReadAt.set(serverId, at);
    const players = await readPlayers(serverId);
    if (players === null) {
      return;
    }
    const previous = lastPlayers.get(serverId);
    lastPlayers.set(serverId, players);
    if (previous === undefined) {
      return;
    }
    if (previous !== null && previous.online === players.online && previous.max === players.max) {
      return;
    }
    options.emit({ server_id: serverId, state, at, players });
  }

  async function observe(serverId: string, emitFirst: boolean): Promise<void> {
    let state: ServerState | null;
    try {
      state = await options.getState(serverId);
    } catch {
      return;
    }
    if (state === null) {
      return;
    }
    const previous = lastStates.get(serverId);
    lastStates.set(serverId, state);
    if (previous === state) {
      await pollPlayers(serverId, state);
      return;
    }
    if (previous === undefined && !emitFirst) {
      // The first poll is a silent baseline; players are recorded below it.
      await pollPlayers(serverId, state);
      return;
    }
    const at = now();
    if (options.readPlayers === undefined) {
      options.emit({ server_id: serverId, state, at });
      return;
    }
    if (state === "running") {
      const players = await readPlayers(serverId);
      lastPlayers.set(serverId, players);
      playersReadAt.set(serverId, at);
      options.emit({ server_id: serverId, state, at, players });
      return;
    }
    lastPlayers.set(serverId, null);
    playersReadAt.delete(serverId);
    options.emit({ server_id: serverId, state, at, players: null });
  }

  async function pollOnce(): Promise<void> {
    if (polling) {
      return;
    }
    polling = true;
    try {
      const ids = options.listServerIds();
      const known = new Set(ids);
      for (const id of lastStates.keys()) {
        if (!known.has(id)) {
          lastStates.delete(id);
          lastPlayers.delete(id);
          playersReadAt.delete(id);
        }
      }
      for (const id of ids) {
        await observe(id, false);
      }
    } finally {
      polling = false;
    }
  }

  return {
    start(): void {
      if (handle !== null) {
        return;
      }
      handle = timers.setInterval(() => {
        if (options.shouldPoll !== undefined && !options.shouldPoll()) {
          lastStates.clear();
          lastPlayers.clear();
          playersReadAt.clear();
          return;
        }
        void pollOnce();
      }, intervalMs);
    },

    stop(): void {
      if (handle !== null) {
        timers.clearInterval(handle);
        handle = null;
      }
    },

    refresh(serverId: string): Promise<void> {
      return observe(serverId, true);
    },

    forget(serverId: string): void {
      lastStates.delete(serverId);
      lastPlayers.delete(serverId);
      playersReadAt.delete(serverId);
    },

    pollOnce,
  };
}
