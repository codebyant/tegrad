// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServerSleepSettings, ServerState } from "../protocol";
import type { SlpDetailed } from "../server/slp";
import {
  BOOT_MEASURE_MAX_MS,
  createSleepMonitor,
  type SleepMonitor,
  type SleepMonitorOptions,
} from "./monitor";
import { createSleepStore, type SleepStore } from "./store";

const SERVER_ID = "survival";
const PORT = 25_565;

const SETTINGS: ServerSleepSettings = {
  auto_stop_minutes: 15,
  wake_on_join: "anyone",
  sleeping_motd: "Sleeping until someone joins",
  wake_kick_message: "The server is waking up, try again in a minute",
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
  const dir = mkdtempSync(join(tmpdir(), "tegrad-sleep-monitor-"));
  tempDirs.push(dir);
  return dir;
}

function detailed(online: number): SlpDetailed {
  return {
    result: { online, max: 20, motd: "Hello", version: "1.21.4" },
    raw: {
      version: { name: "1.21.4", protocol: 765 },
      players: { online, max: 20 },
      description: "Hello",
    },
  };
}

interface SetupConfig {
  readonly autoStopMinutes?: number | null;
  readonly idleCheckMs?: number;
  readonly state?: ServerState;
  readonly ping?: () => Promise<SlpDetailed | null>;
  readonly stop?: (serverId: string) => Promise<void>;
}

interface Harness {
  readonly monitor: SleepMonitor;
  readonly store: SleepStore;
  readonly clock: { now: number };
  readonly holder: { state: ServerState };
  readonly pings: number[];
  readonly stops: string[];
  readonly idleStops: Array<{ serverId: string; emptyMs: number }>;
}

function setup(config: SetupConfig = {}): Harness {
  const store = createSleepStore(makeSleepDir());
  store.writeSettings(SERVER_ID, {
    ...SETTINGS,
    auto_stop_minutes: config.autoStopMinutes === undefined ? 15 : config.autoStopMinutes,
  });

  const clock = { now: 0 };
  const holder = { state: config.state ?? ("running" as ServerState) };
  const pings: number[] = [];
  const stops: string[] = [];
  const idleStops: Array<{ serverId: string; emptyMs: number }> = [];

  const options: SleepMonitorOptions = {
    store,
    listServers: () => [{ id: SERVER_ID, port: PORT }],
    getState: async () => holder.state,
    ping: async () => {
      pings.push(clock.now);
      return config.ping === undefined ? detailed(0) : config.ping();
    },
    stopServer: async (serverId) => {
      stops.push(serverId);
      if (config.stop !== undefined) {
        await config.stop(serverId);
        return;
      }
      holder.state = "stopped";
    },
    onIdleStop: (serverId, emptyMs) => {
      idleStops.push({ serverId, emptyMs });
    },
    now: () => clock.now,
    ...(config.idleCheckMs !== undefined ? { idleCheckMs: config.idleCheckMs } : {}),
  };

  return {
    monitor: createSleepMonitor(options),
    store,
    clock,
    holder,
    pings,
    stops,
    idleStops,
  };
}

describe("sleep monitor", () => {
  test("stops a server empty for the configured minutes, only once", async () => {
    const harness = setup({ autoStopMinutes: 1 });

    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(0);

    harness.clock.now = 30_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(0);

    harness.clock.now = 60_000;
    await harness.monitor.tick();
    expect(harness.stops).toEqual([SERVER_ID]);
    expect(harness.idleStops).toEqual([{ serverId: SERVER_ID, emptyMs: 60_000 }]);

    harness.clock.now = 90_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(1);
  });

  test("a player joining resets the empty count", async () => {
    let online = 0;
    const harness = setup({ autoStopMinutes: 1, ping: async () => detailed(online) });

    await harness.monitor.tick();

    online = 1;
    harness.clock.now = 30_000;
    await harness.monitor.tick();

    online = 0;
    harness.clock.now = 60_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(0);

    harness.clock.now = 90_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(0);

    harness.clock.now = 120_000;
    await harness.monitor.tick();
    expect(harness.stops).toEqual([SERVER_ID]);
    expect(harness.idleStops).toEqual([{ serverId: SERVER_ID, emptyMs: 60_000 }]);
  });

  test("an unanswered ping resets the empty count and does not stop the server", async () => {
    let fail = false;
    const harness = setup({
      autoStopMinutes: 1,
      ping: async () => (fail ? null : detailed(0)),
    });

    await harness.monitor.tick();

    fail = true;
    harness.clock.now = 30_000;
    await harness.monitor.tick();

    fail = false;
    harness.clock.now = 60_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(0);
  });

  test("without auto_stop_minutes the server is never stopped, but the cache is written", async () => {
    const harness = setup({ autoStopMinutes: null });

    await harness.monitor.tick();
    harness.clock.now = 30_000;
    await harness.monitor.tick();

    expect(harness.stops).toHaveLength(0);
    expect(harness.pings).toEqual([0, 30_000]);
    const cache = harness.store.readStatusCache(SERVER_ID);
    expect(cache).not.toBeNull();
    expect(cache?.json).toEqual(detailed(0).raw);
  });

  test("a stopped server is neither pinged nor stopped", async () => {
    const harness = setup({ state: "stopped" });

    await harness.monitor.tick();
    harness.clock.now = 60_000;
    await harness.monitor.tick();

    expect(harness.pings).toHaveLength(0);
    expect(harness.stops).toHaveLength(0);
  });

  test("idle checks respect idleCheckMs", async () => {
    const harness = setup({ autoStopMinutes: 15, idleCheckMs: 30_000 });

    for (const at of [0, 5_000, 10_000, 15_000, 20_000, 25_000, 30_000]) {
      harness.clock.now = at;
      await harness.monitor.tick();
    }

    expect(harness.pings).toEqual([0, 30_000]);
  });

  test("measures the boot from the start request to the first status answer", async () => {
    let ready = false;
    const harness = setup({
      autoStopMinutes: 15,
      ping: async () => (ready ? detailed(0) : null),
    });
    harness.monitor.noteStartRequested(SERVER_ID, 0);

    for (const at of [0, 5_000, 10_000, 15_000, 20_000, 25_000, 30_000, 35_000, 40_000, 45_000]) {
      harness.clock.now = at;
      await harness.monitor.tick();
    }
    expect(harness.store.read(SERVER_ID)?.last_boot_ms).toBeNull();

    ready = true;
    harness.clock.now = 50_000;
    await harness.monitor.tick();
    expect(harness.store.read(SERVER_ID)?.last_boot_ms).toBe(50_000);

    harness.clock.now = 55_000;
    await harness.monitor.tick();
    expect(harness.store.read(SERVER_ID)?.last_boot_ms).toBe(50_000);
  });

  test("discards a boot that runs past BOOT_MEASURE_MAX_MS", async () => {
    const harness = setup({ autoStopMinutes: 15 });
    harness.monitor.noteStartRequested(SERVER_ID, 0);

    harness.clock.now = BOOT_MEASURE_MAX_MS + 1;
    await harness.monitor.tick();

    expect(harness.store.read(SERVER_ID)?.last_boot_ms).toBeNull();
  });

  test("discards a boot measurement when the server goes back to stopped", async () => {
    const harness = setup({ autoStopMinutes: 15 });
    harness.monitor.noteStartRequested(SERVER_ID, 0);

    harness.holder.state = "stopped";
    harness.clock.now = 61_000;
    await harness.monitor.tick();
    expect(harness.pings).toHaveLength(0);

    harness.holder.state = "running";
    harness.clock.now = 120_000;
    await harness.monitor.tick();
    expect(harness.store.read(SERVER_ID)?.last_boot_ms).toBeNull();
  });

  test("a stop that throws does not propagate and the next tick still works", async () => {
    let failures = 1;
    const harness = setup({
      autoStopMinutes: 1,
      stop: async () => {
        if (failures > 0) {
          failures -= 1;
          throw new Error("stop failed");
        }
      },
    });

    await harness.monitor.tick();

    harness.clock.now = 60_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(1);

    harness.clock.now = 90_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(1);

    harness.clock.now = 150_000;
    await harness.monitor.tick();
    expect(harness.stops).toHaveLength(2);
  });

  test("two ticks at the same time do not stop the server twice", async () => {
    let releaseStop: () => void = () => {};
    const stopGate = new Promise<void>((resolve) => {
      releaseStop = resolve;
    });
    let notifyStopStarted: () => void = () => {};
    const stopStarted = new Promise<void>((resolve) => {
      notifyStopStarted = resolve;
    });
    const harness = setup({
      autoStopMinutes: 1,
      stop: async () => {
        notifyStopStarted();
        await stopGate;
      },
    });

    await harness.monitor.tick();
    harness.clock.now = 60_000;

    const first = harness.monitor.tick();
    await stopStarted;

    const second = harness.monitor.tick();
    await second;
    expect(harness.stops).toHaveLength(1);

    releaseStop();
    await first;
    expect(harness.stops).toHaveLength(1);
  });
});
