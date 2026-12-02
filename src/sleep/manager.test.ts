// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServerSleepSettings, ServerState } from "../protocol";
import type { ServerMetadata } from "../server/registry";
import { SleepListenError, type SleepListener, type SleepListenerOptions } from "./listener";
import {
  BIND_RETRY_MS,
  createSleepManager,
  SLEEP_MANAGER_TICK_MS,
  type SleepManager,
  type SleepManagerOptions,
  type SleepServerInfo,
  WAKE_WINDOW_MS,
} from "./manager";
import type { SleepProperties } from "./server-files";
import { createSleepStore, type SleepStore } from "./store";

const SERVER_ID = "survival";
const PORT = 25_565;

const SETTINGS: ServerSleepSettings = {
  auto_stop_minutes: 15,
  wake_on_join: "anyone",
  sleeping_motd: "Sleeping until someone joins",
  wake_kick_message: "Waking up, try again in {minutes} minutes",
  wake_denied_message: "This server only wakes for whitelisted players",
  wake_blocked_message: "This server cannot wake right now",
};

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeSleepDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-sleep-manager-"));
  tempDirs.push(dir);
  return dir;
}

function metadata(id: string, port: number): ServerMetadata {
  return {
    v: 1,
    id,
    name: id,
    minecraft_version: "1.21.4",
    loader: "vanilla",
    loader_version: null,
    memory_mb: 1024,
    jvm_args: [],
    port,
    created_at: 0,
  };
}

interface Deferred<T> {
  readonly promise: Promise<T>;
  resolve(value: T): void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

interface OpenedListener {
  readonly options: SleepListenerOptions;
  closeCount: number;
}

interface FakeTimers {
  readonly intervals: Array<{ readonly handle: unknown; readonly ms: number }>;
  readonly cleared: unknown[];
  setInterval(_fn: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
}

interface SetupConfig {
  readonly wakeOnJoin?: ServerSleepSettings["wake_on_join"];
  readonly configured?: boolean;
  readonly state?: ServerState;
  readonly whitelist?: string[] | null;
  readonly servers?: readonly ServerMetadata[];
  readonly props?: Partial<SleepProperties>;
  readonly failBind?: boolean;
  readonly holdStart?: boolean;
  readonly failStart?: boolean;
  /** Makes the fake start call beforeStart first, like the real start path does. */
  readonly startCallsBeforeStart?: boolean;
}

interface Harness {
  readonly manager: SleepManager;
  readonly store: SleepStore;
  readonly clock: { now: number };
  readonly servers: ServerMetadata[];
  readonly states: Map<string, ServerState>;
  readonly opened: OpenedListener[];
  readonly changes: Array<{ serverId: string; info: SleepServerInfo }>;
  readonly wakes: Array<{ serverId: string; player: string }>;
  readonly limited: Array<{ serverId: string; player: string }>;
  readonly starts: string[];
  readonly order: string[];
  readonly timers: FakeTimers;
  readonly attempts: { count: number };
  readonly startSignal: Promise<void>;
  releaseStart(): void;
}

function setup(config: SetupConfig = {}): Harness {
  const dir = makeSleepDir();
  const store = createSleepStore(dir);
  const servers = [...(config.servers ?? [metadata(SERVER_ID, PORT)])];
  const clock = { now: 0 };
  const states = new Map<string, ServerState>();
  for (const server of servers) {
    states.set(server.id, config.state ?? "stopped");
  }
  if (config.configured !== false) {
    for (const server of servers) {
      store.writeSettings(server.id, {
        ...SETTINGS,
        wake_on_join: config.wakeOnJoin ?? "anyone",
      });
    }
  }

  const opened: OpenedListener[] = [];
  const changes: Array<{ serverId: string; info: SleepServerInfo }> = [];
  const wakes: Array<{ serverId: string; player: string }> = [];
  const limited: Array<{ serverId: string; player: string }> = [];
  const starts: string[] = [];
  const order: string[] = [];
  const attempts = { count: 0 };
  const startGate = deferred<void>();
  const startSignal = deferred<void>();

  const intervals: Array<{ readonly handle: unknown; readonly ms: number }> = [];
  const cleared: unknown[] = [];
  const timers: FakeTimers = {
    intervals,
    cleared,
    setInterval(_fn: () => void, ms: number): unknown {
      const handle = { id: intervals.length };
      intervals.push({ handle, ms });
      return handle;
    },
    clearInterval(handle: unknown): void {
      cleared.push(handle);
    },
  };

  const props: SleepProperties = {
    server_ip: "127.0.0.1",
    max_players: 20,
    motd: null,
    ...config.props,
  };

  let managerRef: SleepManager | null = null;
  const options: SleepManagerOptions = {
    store,
    listServers: () => servers,
    getState: async (serverId) => states.get(serverId) ?? null,
    startServer: async (serverId) => {
      if (config.startCallsBeforeStart === true) {
        await managerRef?.beforeStart(serverId);
      }
      starts.push(serverId);
      order.push(`start:${serverId}`);
      startSignal.resolve();
      if (config.holdStart === true) {
        await startGate.promise;
      }
      if (config.failStart === true) {
        throw new Error("start failed");
      }
      states.set(serverId, "running");
    },
    serverDir: (serverId) => join(dir, serverId),
    openListener: async (listenerOptions) => {
      attempts.count += 1;
      order.push("open");
      if (config.failBind === true) {
        throw new SleepListenError("port_in_use", "port in use");
      }
      const record: OpenedListener = { options: listenerOptions, closeCount: 0 };
      opened.push(record);
      const listener: SleepListener = {
        port: listenerOptions.port,
        connectionCount: () => 0,
        close: () => {
          record.closeCount += 1;
          order.push("close");
        },
      };
      return listener;
    },
    readProperties: () => props,
    onChange: (serverId, info) => {
      changes.push({ serverId, info });
    },
    onWake: (serverId, player) => {
      wakes.push({ serverId, player });
    },
    onWakeLimited: (serverId, player) => {
      limited.push({ serverId, player });
    },
    now: () => clock.now,
    timers,
    ...(config.whitelist === undefined ? {} : { readWhitelist: () => config.whitelist ?? null }),
  };

  const manager = createSleepManager(options);
  managerRef = manager;
  return {
    manager,
    store,
    clock,
    servers,
    states,
    opened,
    changes,
    wakes,
    limited,
    starts,
    order,
    timers,
    attempts,
    startSignal: startSignal.promise,
    releaseStart: () => {
      startGate.resolve();
    },
  };
}

describe("sleep manager", () => {
  test("opens on the metadata port and the server-ip host while the server is stopped", async () => {
    const harness = setup();
    const before = harness.changes.length;

    await harness.manager.tick();

    expect(harness.opened).toHaveLength(1);
    expect(harness.opened[0]?.options.port).toBe(PORT);
    expect(harness.opened[0]?.options.host).toBe("127.0.0.1");
    expect(harness.manager.info(SERVER_ID)).toEqual({ sleeping: true, sleep_error: null });
    expect(harness.changes.length).toBeGreaterThan(before);
    expect(harness.changes.at(-1)?.info).toEqual({ sleeping: true, sleep_error: null });
  });

  test("does not open while the server runs, and closes a listener that was open", async () => {
    const harness = setup({ state: "running" });

    await harness.manager.tick();
    expect(harness.opened).toHaveLength(0);

    harness.states.set(SERVER_ID, "stopped");
    await harness.manager.tick();
    expect(harness.opened).toHaveLength(1);
    expect(harness.manager.info(SERVER_ID).sleeping).toBe(true);

    const listener = harness.opened[0];
    expect(listener).toBeDefined();
    harness.states.set(SERVER_ID, "running");
    await harness.manager.tick();

    expect(listener?.closeCount).toBe(1);
    expect(harness.manager.info(SERVER_ID)).toEqual({ sleeping: false, sleep_error: null });
  });

  test("does not open without a sleep record or with wake_on_join off", async () => {
    const off = setup({ wakeOnJoin: "off" });
    await off.manager.tick();
    expect(off.opened).toHaveLength(0);
    expect(off.manager.info(SERVER_ID)).toEqual({ sleeping: false, sleep_error: null });

    const missing = setup({ configured: false });
    await missing.manager.tick();
    expect(missing.opened).toHaveLength(0);
  });

  test("a crashed server sleeps too", async () => {
    const harness = setup({ state: "crashed" });

    await harness.manager.tick();

    expect(harness.opened).toHaveLength(1);
    expect(harness.manager.info(SERVER_ID).sleeping).toBe(true);
  });

  test("anyone wakes with the last boot time filled into the message", async () => {
    const harness = setup();
    harness.store.setLastBootMs(SERVER_ID, 150_000);
    await harness.manager.tick();

    const decision = harness.opened[0]?.options.decideLogin("Alex");

    expect(decision).toEqual({ kind: "wake", message: "Waking up, try again in 3 minutes" });
  });

  test("whitelist wakes only the names on the list, ignoring letter case", async () => {
    const harness = setup({ wakeOnJoin: "whitelist", whitelist: ["Steve"] });
    await harness.manager.tick();
    const decide = harness.opened[0]?.options.decideLogin;

    expect(decide?.("steve")).toEqual({
      kind: "wake",
      message: "Waking up, try again in 2 minutes",
    });
    expect(decide?.("Alex")).toEqual({
      kind: "refuse",
      message: SETTINGS.wake_denied_message,
    });

    const noList = setup({ wakeOnJoin: "whitelist", whitelist: null });
    await noList.manager.tick();
    expect(noList.opened[0]?.options.decideLogin("Steve")).toEqual({
      kind: "refuse",
      message: SETTINGS.wake_denied_message,
    });
  });

  test("a wake closes the listener before starting the server", async () => {
    const harness = setup({ holdStart: true });
    await harness.manager.tick();
    const listener = harness.opened[0];
    expect(listener).toBeDefined();

    listener?.options.onWake("Steve");
    await harness.startSignal;

    expect(harness.wakes).toEqual([{ serverId: SERVER_ID, player: "Steve" }]);
    expect(harness.manager.info(SERVER_ID).sleeping).toBe(false);
    expect(listener?.closeCount).toBe(1);
    expect(harness.order.indexOf("close")).toBeLessThan(
      harness.order.indexOf(`start:${SERVER_ID}`),
    );

    harness.releaseStart();
    await harness.manager.beforeStart(SERVER_ID);
    expect(harness.starts).toEqual([SERVER_ID]);
  });

  test("a wake completes when the start path calls beforeStart", async () => {
    const harness = setup({ startCallsBeforeStart: true });
    await harness.manager.tick();
    harness.opened[0]?.options.onWake("Steve");
    await harness.startSignal;

    expect(harness.starts).toEqual([SERVER_ID]);
    await harness.manager.tick();
    expect(harness.states.get(SERVER_ID)).toBe("running");
    expect(harness.manager.info(SERVER_ID)).toEqual({ sleeping: false, sleep_error: null });
    expect(harness.opened).toHaveLength(1);
  });

  test("a failed start reports start_failed and the next tick opens again", async () => {
    const harness = setup({ failStart: true });
    await harness.manager.tick();
    expect(harness.opened).toHaveLength(1);

    harness.opened[0]?.options.onWake("Alex");
    await harness.manager.tick();

    expect(harness.starts).toEqual([SERVER_ID]);
    expect(harness.opened).toHaveLength(2);
    expect(harness.manager.info(SERVER_ID)).toEqual({
      sleeping: true,
      sleep_error: "start_failed",
    });
  });

  test("the loop guard refuses the fourth wake in ten minutes and releases afterwards", async () => {
    const harness = setup();
    await harness.manager.tick();
    const decide = harness.opened[0]?.options.decideLogin;

    for (let index = 0; index < 3; index += 1) {
      expect(decide?.(`Player${index}`)?.kind).toBe("wake");
    }

    expect(decide?.("Player3")).toEqual({
      kind: "refuse",
      message: SETTINGS.wake_blocked_message,
    });
    expect(harness.manager.info(SERVER_ID).sleep_error).toBe("wake_limited");
    expect(harness.limited).toEqual([{ serverId: SERVER_ID, player: "Player3" }]);

    decide?.("Player4");
    decide?.("Player5");
    expect(harness.limited).toHaveLength(1);

    harness.clock.now += WAKE_WINDOW_MS;
    await harness.manager.tick();

    expect(harness.manager.info(SERVER_ID).sleep_error).toBeNull();
    expect(decide?.("Player6")?.kind).toBe("wake");
  });

  test("two servers on the same port both report port_shared and neither opens", async () => {
    const harness = setup({
      servers: [metadata("alpha", PORT), metadata("beta", PORT)],
    });

    await harness.manager.tick();

    expect(harness.opened).toHaveLength(0);
    expect(harness.manager.info("alpha")).toEqual({ sleeping: false, sleep_error: "port_shared" });
    expect(harness.manager.info("beta")).toEqual({ sleeping: false, sleep_error: "port_shared" });
  });

  test("a port already in use is reported and retried only after the backoff", async () => {
    const harness = setup({ failBind: true });

    await harness.manager.tick();
    expect(harness.manager.info(SERVER_ID).sleep_error).toBe("port_in_use");
    expect(harness.attempts.count).toBe(1);

    harness.clock.now = BIND_RETRY_MS - 1;
    await harness.manager.tick();
    expect(harness.attempts.count).toBe(1);

    harness.clock.now = BIND_RETRY_MS;
    await harness.manager.tick();
    expect(harness.attempts.count).toBe(2);
  });

  test("a port change closes the old listener and opens the new one", async () => {
    const harness = setup();
    await harness.manager.tick();
    const first = harness.opened[0];
    expect(first).toBeDefined();

    harness.servers[0] = metadata(SERVER_ID, PORT + 1);
    await harness.manager.tick();

    expect(first?.closeCount).toBe(1);
    expect(harness.opened).toHaveLength(2);
    expect(harness.opened[1]?.options.port).toBe(PORT + 1);
    expect(harness.manager.info(SERVER_ID).sleeping).toBe(true);
  });

  test("beforeStart closes the listener and is harmless when there is none", async () => {
    const harness = setup();
    await harness.manager.tick();
    const listener = harness.opened[0];

    await harness.manager.beforeStart(SERVER_ID);
    expect(listener?.closeCount).toBe(1);
    expect(harness.manager.info(SERVER_ID).sleeping).toBe(false);

    await harness.manager.beforeStart(SERVER_ID);
    expect(listener?.closeCount).toBe(1);
  });

  test("a server removed from the list loses its listener on the tick", async () => {
    const harness = setup();
    await harness.manager.tick();
    const listener = harness.opened[0];

    harness.servers.length = 0;
    await harness.manager.tick();

    expect(listener?.closeCount).toBe(1);
    expect(harness.manager.info(SERVER_ID).sleeping).toBe(false);
  });

  test("the status json follows the cache and the current settings", async () => {
    const harness = setup();
    harness.store.writeSettings(SERVER_ID, { ...SETTINGS, sleeping_motd: "First motd" });
    harness.store.writeStatusCache(
      SERVER_ID,
      {
        version: { name: "1.20.1", protocol: 763 },
        players: { max: 40, online: 2, sample: [{ name: "Ana", id: "b".repeat(32) }] },
        favicon: "data:image/png;base64,BBBB",
        forgeData: { mods: [] },
      },
      1,
    );
    await harness.manager.tick();
    const statusJson = harness.opened[0]?.options.statusJson;
    expect(statusJson).toBeDefined();

    const first = JSON.parse(statusJson?.(765) ?? "{}") as Record<string, unknown>;
    expect(first.description).toEqual({ text: "First motd" });
    expect(first.players).toEqual({ max: 40, online: 0 });
    expect(first.forgeData).toEqual({ mods: [] });
    expect(first.favicon).toBe("data:image/png;base64,BBBB");

    harness.store.writeSettings(SERVER_ID, { ...SETTINGS, sleeping_motd: "Second motd" });
    const second = JSON.parse(statusJson?.(765) ?? "{}") as Record<string, unknown>;
    expect(second.description).toEqual({ text: "Second motd" });
  });

  test("start schedules the tick and stop cancels it and closes every listener", async () => {
    const running = setup({ state: "running" });
    running.manager.start();
    expect(running.timers.intervals.map((interval) => interval.ms)).toEqual([
      SLEEP_MANAGER_TICK_MS,
    ]);
    running.manager.stop();
    expect(running.timers.cleared).toHaveLength(1);

    const sleeping = setup();
    await sleeping.manager.tick();
    expect(sleeping.opened).toHaveLength(1);
    sleeping.manager.stop();
    expect(sleeping.opened[0]?.closeCount).toBe(1);
    expect(sleeping.manager.info(SERVER_ID).sleeping).toBe(false);
  });
});
