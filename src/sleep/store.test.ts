// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProtocolError, type ServerSleepSettings } from "../protocol";
import { createSleepStore, MAX_STATUS_CACHE_BYTES, type SleepStore } from "./store";

const SETTINGS: ServerSleepSettings = {
  auto_stop_minutes: 15,
  wake_on_join: "anyone",
  sleeping_motd: "Sleeping until someone joins",
  wake_kick_message: "The server is waking up, try again in a minute",
  wake_denied_message: "This server only wakes for whitelisted players",
  wake_blocked_message: "This server cannot wake right now",
};

const tempDirs: string[] = [];

function makeSleepDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-sleep-store-"));
  tempDirs.push(dir);
  return dir;
}

function makeStore(dir = makeSleepDir()): { store: SleepStore; dir: string } {
  return { store: createSleepStore(dir), dir };
}

function recordPath(dir: string, serverId: string): string {
  return join(dir, `${serverId}.json`);
}

function statusPath(dir: string, serverId: string): string {
  return join(dir, `${serverId}.status.json`);
}

function statusJson(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: { name: "1.21.4", protocol: 769 },
    players: { online: 1, max: 20, sample: [{ name: "Ana", id: "0".repeat(32) }] },
    motd: { raw: "Hello", clean: "Hello" },
    ...overrides,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("sleep store", () => {
  test("writes and reads the settings back, in a 0600 file", () => {
    const { store, dir } = makeStore();

    const written = store.writeSettings("survival", SETTINGS);
    expect(written).toEqual({ v: 1, settings: SETTINGS, last_boot_ms: null });
    expect(store.read("survival")).toEqual(written);

    if (process.platform !== "win32") {
      expect(statSync(recordPath(dir, "survival")).mode & 0o777).toBe(0o600);
    }
  });

  test("a corrupt or wrongly shaped record reads as null", () => {
    const { store, dir } = makeStore();
    store.writeSettings("survival", SETTINGS);

    writeFileSync(recordPath(dir, "survival"), "{not json");
    expect(store.read("survival")).toBeNull();

    writeFileSync(recordPath(dir, "survival"), JSON.stringify({ v: 2, settings: SETTINGS }));
    expect(store.read("survival")).toBeNull();

    writeFileSync(
      recordPath(dir, "survival"),
      JSON.stringify({ v: 1, settings: SETTINGS, last_boot_ms: 1, extra: true }),
    );
    expect(store.read("survival")).toBeNull();

    writeFileSync(
      recordPath(dir, "survival"),
      JSON.stringify({
        v: 1,
        settings: { ...SETTINGS, wake_on_join: "everyone" },
        last_boot_ms: null,
      }),
    );
    expect(store.read("survival")).toBeNull();
  });

  test("setLastBootMs keeps the settings and does nothing without a record", () => {
    const { store, dir } = makeStore();
    store.writeSettings("survival", SETTINGS);

    store.setLastBootMs("survival", 42_000);
    expect(store.read("survival")).toEqual({ v: 1, settings: SETTINGS, last_boot_ms: 42_000 });

    store.setLastBootMs("missing", 42_000);
    expect(existsSync(recordPath(dir, "missing"))).toBe(false);

    store.writeSettings("survival", { ...SETTINGS, auto_stop_minutes: null });
    expect(store.read("survival")?.settings.auto_stop_minutes).toBeNull();
    expect(store.read("survival")?.last_boot_ms).toBe(42_000);
  });

  test("the status cache ignores changes that are only players, and rewrites for the rest", () => {
    const { store } = makeStore();

    expect(store.writeStatusCache("survival", statusJson(), 1_700_000_000_000)).toBe(true);
    const cache = store.readStatusCache("survival");
    expect(cache?.captured_at).toBe(1_700_000_000_000);
    expect(cache?.json).toEqual(statusJson());

    expect(
      store.writeStatusCache(
        "survival",
        statusJson({
          players: { online: 9, max: 20, sample: [{ name: "Bob", id: "1".repeat(32) }] },
        }),
        1_700_000_001_000,
      ),
    ).toBe(false);
    expect(store.readStatusCache("survival")?.captured_at).toBe(1_700_000_000_000);

    expect(
      store.writeStatusCache("survival", statusJson({ motd: { raw: "Bye" } }), 1_700_000_002_000),
    ).toBe(true);
    expect(store.readStatusCache("survival")?.captured_at).toBe(1_700_000_002_000);
  });

  test("a fresh store compares against the status cache already on disk", () => {
    const { store, dir } = makeStore();
    expect(store.writeStatusCache("survival", statusJson(), 1)).toBe(true);

    const reopened = createSleepStore(dir);
    expect(
      reopened.writeStatusCache("survival", statusJson({ players: { online: 3, max: 20 } }), 2),
    ).toBe(false);
    expect(reopened.readStatusCache("survival")?.captured_at).toBe(1);
  });

  test("a status cache larger than the limit is not written", () => {
    const { store, dir } = makeStore();
    const huge = statusJson({ description: "x".repeat(MAX_STATUS_CACHE_BYTES) });

    expect(store.writeStatusCache("survival", huge, 1_700_000_000_000)).toBe(false);
    expect(existsSync(statusPath(dir, "survival"))).toBe(false);
  });

  test("remove deletes both files and listConfigured lists only sleep records", () => {
    const { store, dir } = makeStore();
    store.writeSettings("alpha", SETTINGS);
    store.writeStatusCache("alpha", statusJson(), 1);
    store.writeSettings("gamma", SETTINGS);
    writeFileSync(join(dir, "gamma.status.json"), "{}");
    writeFileSync(join(dir, "Bad_Name.json"), "{}");
    writeFileSync(join(dir, "notes.txt"), "not a record");
    expect(store.listConfigured()).toEqual(["alpha", "gamma"]);

    store.remove("alpha");
    expect(existsSync(recordPath(dir, "alpha"))).toBe(false);
    expect(existsSync(statusPath(dir, "alpha"))).toBe(false);
    expect(store.listConfigured()).toEqual(["gamma"]);
  });

  test("listConfigured ignores a folder that does not exist yet", () => {
    const store = createSleepStore(join(makeSleepDir(), "not-created"));
    expect(store.listConfigured()).toEqual([]);
  });

  test("an invalid server id is refused by every function", () => {
    const { store } = makeStore();

    expect(() => store.read("../x")).toThrow(ProtocolError);
    expect(() => store.writeSettings("../x", SETTINGS)).toThrow(ProtocolError);
    expect(() => store.setLastBootMs("../x", 1)).toThrow(ProtocolError);
    expect(() => store.readStatusCache("../x")).toThrow(ProtocolError);
    expect(() => store.writeStatusCache("../x", statusJson(), 1)).toThrow(ProtocolError);
    expect(() => store.remove("../x")).toThrow(ProtocolError);
  });
});
