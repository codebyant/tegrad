// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import type { Logger } from "../agent/logger";
import type { ServerState, SleepErrorCode } from "../protocol";
import type { ServerMetadata } from "../server/registry";
import {
  type LoginDecision,
  openSleepListener,
  SleepListenError,
  type SleepListener,
  type SleepListenerOptions,
} from "./listener";
import { readSleepProperties, readWhitelistNames, type SleepProperties } from "./server-files";
import { buildSleepingStatus, fillMinutes, wakeMinutes } from "./status-json";
import type { SleepRecord, SleepStore, StatusCache } from "./store";

export const SLEEP_MANAGER_TICK_MS = 5_000;
export const BIND_RETRY_MS = 30_000;
export const WAKE_LIMIT = 3;
export const WAKE_WINDOW_MS = 10 * 60 * 1000;

export interface SleepServerInfo {
  readonly sleeping: boolean;
  readonly sleep_error: SleepErrorCode | null;
}

export interface SleepManagerOptions {
  readonly store: SleepStore;
  readonly listServers: () => readonly ServerMetadata[];
  readonly getState: (serverId: string) => Promise<ServerState | null>;
  /** Starts the server through the normal path (which calls beforeStart first). */
  readonly startServer: (serverId: string) => Promise<void>;
  readonly serverDir: (serverId: string) => string;
  readonly openListener?: (options: SleepListenerOptions) => Promise<SleepListener>;
  readonly readWhitelist?: (serverDir: string) => string[] | null;
  readonly readProperties?: (serverDir: string) => SleepProperties;
  /** Sleeping or the error changed for a server. */
  readonly onChange?: (serverId: string, info: SleepServerInfo) => void;
  /** A player woke the server (before the start finishes). */
  readonly onWake?: (serverId: string, player: string) => void;
  /** Wakes were refused by the loop guard; called once per window. */
  readonly onWakeLimited?: (serverId: string, player: string) => void;
  readonly logger?: Logger;
  readonly now?: () => number;
  readonly timers?: {
    setInterval(fn: () => void, ms: number): unknown;
    clearInterval(handle: unknown): void;
  };
  readonly tickMs?: number;
}

export interface SleepManager {
  start(): void;
  /** Closes every listener. */
  stop(): void;
  info(serverId: string): SleepServerInfo;
  /** Closes the server's listener (if open) so the server can take its port. */
  beforeStart(serverId: string): Promise<void>;
  /** Brings one server in line now (after a stop, a settings change or a port change). */
  reconcile(serverId: string): Promise<void>;
  /** Runs reconcile for every server (the timer calls this). */
  tick(): Promise<void>;
  forget(serverId: string): void;
}

interface ServerRuntime {
  listener: SleepListener | null;
  listenerHost: string | null;
  listenerPort: number | null;
  waking: boolean;
  sleepError: SleepErrorCode | null;
  /** Timestamps of the wakes granted inside the current window. */
  wakes: number[];
  limitedNotifiedAt: number | null;
  lastBindFailAt: number | null;
  /** Serializes reconcile, beforeStart and the wake path of one server. */
  queue: Promise<void>;
  lastNotified: SleepServerInfo;
}

const PROPERTY_DEFAULTS: SleepProperties = {
  server_ip: "",
  max_players: 20,
  motd: null,
};

const defaultTimers = {
  setInterval: (fn: () => void, ms: number): unknown => setInterval(fn, ms),
  clearInterval: (handle: unknown): void => {
    clearInterval(handle as ReturnType<typeof setInterval>);
  },
};

function emptyInfo(): SleepServerInfo {
  return { sleeping: false, sleep_error: null };
}

function newRuntime(): ServerRuntime {
  return {
    listener: null,
    listenerHost: null,
    listenerPort: null,
    waking: false,
    sleepError: null,
    wakes: [],
    limitedNotifiedAt: null,
    lastBindFailAt: null,
    queue: Promise.resolve(),
    lastNotified: emptyInfo(),
  };
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export function createSleepManager(options: SleepManagerOptions): SleepManager {
  const now = options.now ?? (() => Date.now());
  const timers = options.timers ?? defaultTimers;
  const tickMs = options.tickMs ?? SLEEP_MANAGER_TICK_MS;
  const logger = options.logger;
  const openListenerFn = options.openListener ?? openSleepListener;
  const readWhitelistFn = options.readWhitelist ?? readWhitelistNames;
  const readPropertiesFn = options.readProperties ?? readSleepProperties;

  const runtimes = new Map<string, ServerRuntime>();
  let handle: unknown = null;

  function runtimeFor(serverId: string): ServerRuntime {
    const existing = runtimes.get(serverId);
    if (existing !== undefined) {
      return existing;
    }
    const created = newRuntime();
    runtimes.set(serverId, created);
    return created;
  }

  function info(serverId: string): SleepServerInfo {
    const runtime = runtimes.get(serverId);
    if (runtime === undefined) {
      return emptyInfo();
    }
    return { sleeping: runtime.listener !== null, sleep_error: runtime.sleepError };
  }

  function notifyChange(serverId: string, runtime: ServerRuntime): void {
    const next = info(serverId);
    const previous = runtime.lastNotified;
    if (previous.sleeping === next.sleeping && previous.sleep_error === next.sleep_error) {
      return;
    }
    runtime.lastNotified = next;
    options.onChange?.(serverId, next);
  }

  function notifyRemoved(serverId: string, before: SleepServerInfo): void {
    const after = info(serverId);
    if (before.sleeping === after.sleeping && before.sleep_error === after.sleep_error) {
      return;
    }
    options.onChange?.(serverId, after);
  }

  function closeListener(runtime: ServerRuntime): boolean {
    const listener = runtime.listener;
    if (listener === null) {
      return false;
    }
    runtime.listener = null;
    runtime.listenerHost = null;
    runtime.listenerPort = null;
    try {
      listener.close();
    } catch (error) {
      logger?.warn("Sleep listener close failed", { message: errorMessage(error) });
    }
    return true;
  }

  function findServer(serverId: string): ServerMetadata | undefined {
    return options.listServers().find((server) => server.id === serverId);
  }

  function readRecord(serverId: string): SleepRecord | null {
    try {
      return options.store.read(serverId);
    } catch (error) {
      logger?.warn("Could not read the sleep record", {
        serverId,
        message: errorMessage(error),
      });
      return null;
    }
  }

  function readStatusCache(serverId: string): StatusCache | null {
    try {
      return options.store.readStatusCache(serverId);
    } catch (error) {
      logger?.warn("Could not read the status cache", {
        serverId,
        message: errorMessage(error),
      });
      return null;
    }
  }

  function readWhitelist(serverDir: string): string[] | null {
    try {
      return readWhitelistFn(serverDir);
    } catch (error) {
      logger?.warn("Could not read the whitelist", { message: errorMessage(error) });
      return null;
    }
  }

  function readProperties(serverDir: string): SleepProperties {
    try {
      return readPropertiesFn(serverDir);
    } catch (error) {
      logger?.warn("Could not read the server properties", { message: errorMessage(error) });
      return PROPERTY_DEFAULTS;
    }
  }

  async function readState(serverId: string): Promise<ServerState | null> {
    try {
      return await options.getState(serverId);
    } catch (error) {
      logger?.debug("Could not read the server state", {
        serverId,
        message: errorMessage(error),
      });
      return null;
    }
  }

  function pruneWakes(runtime: ServerRuntime, at: number): void {
    runtime.wakes = runtime.wakes.filter((wake) => at - wake < WAKE_WINDOW_MS);
  }

  function wakeLimitReached(runtime: ServerRuntime, at: number): boolean {
    pruneWakes(runtime, at);
    return runtime.wakes.length >= WAKE_LIMIT;
  }

  /** Clears the error of a server that must not sleep, keeping a loop guard still in force. */
  function clearErrorWhenIdle(runtime: ServerRuntime, at: number): void {
    if (runtime.sleepError === null) {
      return;
    }
    if (runtime.sleepError === "wake_limited" && wakeLimitReached(runtime, at)) {
      return;
    }
    runtime.sleepError = null;
  }

  /** Clears the error after a listener opened, keeping a failed start or an active loop guard. */
  function clearErrorOnOpen(runtime: ServerRuntime, at: number): void {
    const error = runtime.sleepError;
    if (error === null) {
      return;
    }
    if (error === "start_failed") {
      return;
    }
    if (error === "wake_limited" && wakeLimitReached(runtime, at)) {
      return;
    }
    runtime.sleepError = null;
  }

  function enqueue(serverId: string, task: () => Promise<void>): Promise<void> {
    const runtime = runtimeFor(serverId);
    const run = runtime.queue.then(task, task);
    runtime.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  function statusJsonFor(serverId: string, clientProtocol: number): string {
    const record = readRecord(serverId);
    const meta = findServer(serverId);
    const cache = readStatusCache(serverId);
    const props = readProperties(options.serverDir(serverId));
    return buildSleepingStatus({
      cache: cache === null ? null : cache.json,
      motd: record?.settings.sleeping_motd ?? "",
      minecraftVersion: meta?.minecraft_version ?? "",
      maxPlayers: props.max_players,
      clientProtocol,
    });
  }

  function decideLoginFor(serverId: string, nick: string): LoginDecision {
    const runtime = runtimeFor(serverId);
    const record = readRecord(serverId);
    const settings = record?.settings;
    if (settings === undefined || settings.wake_on_join === "off") {
      return { kind: "refuse", message: settings?.wake_denied_message ?? "" };
    }

    if (settings.wake_on_join === "whitelist") {
      const names = readWhitelist(options.serverDir(serverId));
      const wanted = nick.toLowerCase();
      const allowed = names?.some((name) => name.toLowerCase() === wanted);
      if (!allowed) {
        return { kind: "refuse", message: settings.wake_denied_message };
      }
    }

    const at = now();
    if (wakeLimitReached(runtime, at)) {
      runtime.sleepError = "wake_limited";
      notifyChange(serverId, runtime);
      const windowStart = at - WAKE_WINDOW_MS;
      if (runtime.limitedNotifiedAt === null || runtime.limitedNotifiedAt < windowStart) {
        runtime.limitedNotifiedAt = at;
        options.onWakeLimited?.(serverId, nick);
      }
      return { kind: "refuse", message: settings.wake_blocked_message };
    }

    runtime.wakes.push(at);
    return {
      kind: "wake",
      message: fillMinutes(settings.wake_kick_message, wakeMinutes(record?.last_boot_ms ?? null)),
    };
  }

  /**
   * Closes the listener inside the server's queue, then starts the server outside it: the
   * normal start path calls beforeStart, which waits on the same queue. `waking` keeps
   * reconcile from reopening the listener while the start runs.
   */
  async function runWake(serverId: string, nick: string): Promise<void> {
    const runtime = runtimeFor(serverId);
    await enqueue(serverId, async () => {
      runtime.waking = true;
      options.onWake?.(serverId, nick);
      closeListener(runtime);
      notifyChange(serverId, runtime);
    });
    try {
      await options.startServer(serverId);
    } catch (error) {
      runtime.sleepError = "start_failed";
      logger?.warn("Could not start a server woken by a player", {
        serverId,
        message: errorMessage(error),
      });
    } finally {
      runtime.waking = false;
    }
    notifyChange(serverId, runtime);
  }

  function handleWake(serverId: string, nick: string): void {
    void runWake(serverId, nick).catch((error: unknown) => {
      runtimeFor(serverId).waking = false;
      logger?.warn("Sleep wake failed", { serverId, message: errorMessage(error) });
    });
  }

  async function runBeforeStart(serverId: string): Promise<void> {
    const runtime = runtimeFor(serverId);
    const closed = closeListener(runtime);
    let cleared = false;
    if (runtime.sleepError === "start_failed") {
      runtime.sleepError = null;
      cleared = true;
    }
    if (closed || cleared) {
      notifyChange(serverId, runtime);
    }
  }

  async function runReconcile(serverId: string): Promise<void> {
    const meta = findServer(serverId);
    if (meta === undefined) {
      const runtime = runtimes.get(serverId);
      if (runtime === undefined) {
        return;
      }
      const before = info(serverId);
      closeListener(runtime);
      runtimes.delete(serverId);
      notifyRemoved(serverId, before);
      return;
    }

    const runtime = runtimeFor(serverId);
    const record = readRecord(serverId);
    // An unknown state is never a reason to open or close anything.
    const state = await readState(serverId);
    if (state === null) {
      return;
    }

    const settings = record?.settings;
    const shouldSleep =
      settings !== undefined &&
      settings.wake_on_join !== "off" &&
      !runtime.waking &&
      (state === "stopped" || state === "crashed");

    if (!shouldSleep) {
      closeListener(runtime);
      clearErrorWhenIdle(runtime, now());
      notifyChange(serverId, runtime);
      return;
    }

    const port = meta.port;
    const portTaken = options
      .listServers()
      .some((server) => server.id !== serverId && server.port === port);
    if (portTaken) {
      closeListener(runtime);
      runtime.sleepError = "port_shared";
      notifyChange(serverId, runtime);
      return;
    }

    const props = readProperties(options.serverDir(serverId));
    if (
      runtime.listener !== null &&
      runtime.listenerPort === port &&
      runtime.listenerHost === props.server_ip
    ) {
      clearErrorOnOpen(runtime, now());
      notifyChange(serverId, runtime);
      return;
    }
    closeListener(runtime);

    const at = now();
    if (runtime.lastBindFailAt !== null && at - runtime.lastBindFailAt < BIND_RETRY_MS) {
      notifyChange(serverId, runtime);
      return;
    }

    try {
      const listener = await openListenerFn({
        host: props.server_ip,
        port,
        statusJson: (clientProtocol) => statusJsonFor(serverId, clientProtocol),
        decideLogin: (nick) => decideLoginFor(serverId, nick),
        onWake: (nick) => {
          handleWake(serverId, nick);
        },
        ...(logger === undefined ? {} : { logger }),
      });
      runtime.listener = listener;
      runtime.listenerHost = props.server_ip;
      runtime.listenerPort = port;
      runtime.lastBindFailAt = null;
      clearErrorOnOpen(runtime, now());
    } catch (error) {
      const code = error instanceof SleepListenError ? error.code : "bind_failed";
      if (code !== "port_in_use") {
        logger?.warn("Sleep listener could not open", {
          serverId,
          message: errorMessage(error),
        });
      }
      runtime.sleepError = "port_in_use";
      runtime.lastBindFailAt = now();
    }
    notifyChange(serverId, runtime);
  }

  async function tick(): Promise<void> {
    const servers = [...options.listServers()];
    const present = new Set(servers.map((server) => server.id));
    for (const server of servers) {
      try {
        await enqueue(server.id, () => runReconcile(server.id));
      } catch (error) {
        logger?.warn("Sleep manager pass failed for a server", {
          serverId: server.id,
          message: errorMessage(error),
        });
      }
    }
    for (const serverId of [...runtimes.keys()]) {
      if (present.has(serverId)) {
        continue;
      }
      const runtime = runtimes.get(serverId);
      if (runtime === undefined) {
        continue;
      }
      try {
        const before = info(serverId);
        closeListener(runtime);
        runtimes.delete(serverId);
        notifyRemoved(serverId, before);
      } catch (error) {
        logger?.warn("Sleep manager could not drop a removed server", {
          serverId,
          message: errorMessage(error),
        });
      }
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
      void tick();
    },

    stop(): void {
      if (handle !== null) {
        timers.clearInterval(handle);
        handle = null;
      }
      for (const runtime of runtimes.values()) {
        closeListener(runtime);
      }
    },

    info,

    beforeStart(serverId: string): Promise<void> {
      return enqueue(serverId, () => runBeforeStart(serverId));
    },

    reconcile(serverId: string): Promise<void> {
      return enqueue(serverId, () => runReconcile(serverId));
    },

    tick,

    forget(serverId: string): void {
      const runtime = runtimes.get(serverId);
      if (runtime === undefined) {
        return;
      }
      closeListener(runtime);
      runtimes.delete(serverId);
    },
  };
}
