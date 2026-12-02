// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { describe, expect, test } from "bun:test";
import { buildSleepingStatus, DEFAULT_WAKE_MINUTES, fillMinutes, wakeMinutes } from "./status-json";

function parse(json: string): Record<string, unknown> {
  return JSON.parse(json) as Record<string, unknown>;
}

describe("sleep status json", () => {
  test("wake minutes are rounded up from the last boot", () => {
    expect(wakeMinutes(null)).toBe(DEFAULT_WAKE_MINUTES);
    expect(wakeMinutes(0)).toBe(DEFAULT_WAKE_MINUTES);
    expect(wakeMinutes(1)).toBe(1);
    expect(wakeMinutes(60_000)).toBe(1);
    expect(wakeMinutes(61_000)).toBe(2);
    expect(wakeMinutes(150_000)).toBe(3);
  });

  test("fill minutes replaces every placeholder", () => {
    expect(fillMinutes("back in ~{minutes} min ({minutes})", 3)).toBe("back in ~3 min (3)");
    expect(fillMinutes("no placeholder", 4)).toBe("no placeholder");
  });

  test("keeps the cached server identity and changes only what sleeping means", () => {
    const cache: Record<string, unknown> = {
      version: { name: "1.20.1", protocol: 763 },
      players: {
        max: 50,
        online: 4,
        sample: [{ name: "Ana", id: "a".repeat(32) }],
      },
      description: { text: "Playing", extra: [{ text: " soon" }] },
      favicon: "data:image/png;base64,AAAA",
      forgeData: {
        channels: [],
        mods: [{ modId: "forge", modmarker: "47.2.0" }],
      },
      enforcesSecureChat: true,
    };

    const status = parse(
      buildSleepingStatus({
        cache,
        motd: "Sleeping until someone joins",
        minecraftVersion: "1.20.1",
        maxPlayers: 20,
        clientProtocol: 763,
      }),
    );

    expect(status.version).toEqual(cache.version);
    expect(status.favicon).toBe(cache.favicon);
    expect(status.forgeData).toEqual(cache.forgeData);
    expect(status.enforcesSecureChat).toBe(true);
    expect(status.description).toEqual({ text: "Sleeping until someone joins" });
    expect(status.players).toEqual({ max: 50, online: 0 });

    // The cached object is the owner of the data; building a status never writes to it.
    expect(cache.description).toEqual({ text: "Playing", extra: [{ text: " soon" }] });
    expect(cache.players).toEqual({
      max: 50,
      online: 4,
      sample: [{ name: "Ana", id: "a".repeat(32) }],
    });
  });

  test("falls back to the configured max players when the cache has no sane count", () => {
    const status = parse(
      buildSleepingStatus({
        cache: { version: { name: "1.20.1", protocol: 763 }, players: { max: -1 } },
        motd: "Asleep",
        minecraftVersion: "1.20.1",
        maxPlayers: 30,
        clientProtocol: 763,
      }),
    );
    expect(status.players).toEqual({ max: 30, online: 0 });
  });

  test("without a cache answers with the version the client speaks", () => {
    const status = parse(
      buildSleepingStatus({
        cache: null,
        motd: "Asleep",
        minecraftVersion: "1.21.4",
        maxPlayers: 25,
        clientProtocol: 769,
      }),
    );

    expect(status).toEqual({
      version: { name: "1.21.4", protocol: 769 },
      players: { max: 25, online: 0 },
      description: { text: "Asleep" },
    });
  });
});
