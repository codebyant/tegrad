// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import type { ServerState, ServerStatusChanged } from "../protocol";
import {
  motdFromDescription,
  pingLocalServer,
  pingLocalServerDetailed,
  stripFormatting,
} from "./slp";
import { createServerStatusWatcher } from "./status-watcher";

const servers: Array<{ stop(force?: boolean): void }> = [];

afterEach(() => {
  while (servers.length > 0) {
    const server = servers.pop();
    server?.stop(true);
  }
});

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function encodeVarInt(value: number): Uint8Array {
  const bytes: number[] = [];
  let remaining = value >>> 0;
  do {
    let byte = remaining & 0x7f;
    remaining >>>= 7;
    if (remaining !== 0) {
      byte |= 0x80;
    }
    bytes.push(byte);
  } while (remaining !== 0);
  return Uint8Array.from(bytes);
}

function stringField(value: string): Uint8Array {
  const bytes = new TextEncoder().encode(value);
  return concatBytes([encodeVarInt(bytes.length), bytes]);
}

function packet(id: number, payload: Uint8Array): Uint8Array {
  const body = concatBytes([encodeVarInt(id), payload]);
  return concatBytes([encodeVarInt(body.length), body]);
}

function statusPacket(json: string): Uint8Array {
  return packet(0x00, stringField(json));
}

/** Starts a loopback server that answers every request with `response`, or stays silent. */
function listen(response: Uint8Array | null): number {
  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      data(socket) {
        if (response !== null) {
          socket.write(response);
        }
      },
    },
  });
  servers.push(server);
  return server.port;
}

describe("server list ping", () => {
  test("reads online, max, MOTD and version from a status response", async () => {
    const port = listen(
      statusPacket(
        JSON.stringify({
          version: { name: "1.21.4", protocol: 765 },
          players: { online: 3, max: 20 },
          description: {
            text: "§aHello ",
            extra: [{ text: "§lWorld", extra: [{ text: "!" }] }],
          },
        }),
      ),
    );

    const result = await pingLocalServer(port, { timeoutMs: 1_000 });

    expect(result).not.toBeNull();
    expect(result?.online).toBe(3);
    expect(result?.max).toBe(20);
    expect(result?.motd).toBe("Hello World!");
    expect(result?.version).toBe("1.21.4");
  });

  test("keeps the raw status JSON, including fields the result does not read", async () => {
    const status = {
      version: { name: "1.21.4", protocol: 765 },
      players: { online: 1, max: 20 },
      description: "Hello",
      favicon: "data:image/png;base64,AAAA",
      forgeData: { channels: [{ res: "minecraft:brand", version: "1.0" }] },
    };
    const port = listen(statusPacket(JSON.stringify(status)));

    const detailed = await pingLocalServerDetailed(port, { timeoutMs: 1_000 });

    expect(detailed?.result.online).toBe(1);
    expect(detailed?.raw).toEqual(status);
  });

  test("returns null when the server does not answer within the timeout", async () => {
    const port = listen(null);

    const result = await pingLocalServer(port, { timeoutMs: 200 });

    expect(result).toBeNull();
  });

  test("returns null when the status response is not valid JSON", async () => {
    const port = listen(statusPacket("{not json"));

    const result = await pingLocalServer(port, { timeoutMs: 1_000 });

    expect(result).toBeNull();
  });

  test("returns null when the status response is larger than 64 KiB", async () => {
    const port = listen(
      statusPacket(
        JSON.stringify({
          players: { online: 0, max: 20 },
          description: "x".repeat(70_000),
        }),
      ),
    );

    const result = await pingLocalServer(port, { timeoutMs: 1_000 });

    expect(result).toBeNull();
  });

  test("strips formatting codes", () => {
    expect(stripFormatting("§aHello §lWorld")).toBe("Hello World");
  });

  test("flattens nested chat components", () => {
    expect(
      motdFromDescription({
        text: "a",
        extra: [{ text: "b", extra: [{ text: "c" }] }],
      }),
    ).toBe("abc");
  });
});

describe("status watcher players", () => {
  test("emits only when online or max changes", async () => {
    let now = 0;
    let players = { online: 0, max: 20 };
    const emitted: ServerStatusChanged[] = [];
    const watcher = createServerStatusWatcher({
      listServerIds: () => ["a"],
      getState: async () => "running",
      readPlayers: async () => players,
      playersIntervalMs: 30_000,
      now: () => now,
      emit: (change) => emitted.push(change),
    });

    await watcher.pollOnce();
    expect(emitted).toHaveLength(0);

    now += 30_000;
    await watcher.pollOnce();
    expect(emitted).toHaveLength(0);

    players = { online: 1, max: 20 };
    now += 30_000;
    await watcher.pollOnce();
    expect(emitted).toEqual([
      { server_id: "a", state: "running", at: 60_000, players: { online: 1, max: 20 } },
    ]);

    // Before the players interval elapses, a new value is not read or emitted.
    players = { online: 2, max: 20 };
    now += 15_000;
    await watcher.pollOnce();
    expect(emitted).toHaveLength(1);

    now += 15_000;
    await watcher.pollOnce();
    expect(emitted).toHaveLength(2);

    // Same values again: no new event.
    now += 30_000;
    await watcher.pollOnce();
    expect(emitted).toHaveLength(2);
  });

  test("a state change to a non-running state reports null players", async () => {
    let state: ServerState = "stopped";
    const emitted: ServerStatusChanged[] = [];
    const watcher = createServerStatusWatcher({
      listServerIds: () => ["a"],
      getState: async () => state,
      readPlayers: async () => ({ online: 0, max: 20 }),
      now: () => 1_000,
      emit: (change) => emitted.push(change),
    });

    state = "running";
    await watcher.refresh("a");
    expect(emitted).toEqual([
      { server_id: "a", state: "running", at: 1_000, players: { online: 0, max: 20 } },
    ]);

    state = "stopped";
    await watcher.refresh("a");
    expect(emitted).toEqual([
      { server_id: "a", state: "running", at: 1_000, players: { online: 0, max: 20 } },
      { server_id: "a", state: "stopped", at: 1_000, players: null },
    ]);
  });
});
