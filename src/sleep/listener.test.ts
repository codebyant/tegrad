// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import {
  type LoginDecision,
  openSleepListener,
  SLEEP_LISTENER_DEFAULTS,
  type SleepListenError,
  type SleepListener,
  type SleepListenerLimits,
} from "./listener";
import {
  decodeString,
  encodeString,
  encodeVarInt,
  type Frame,
  framePacket,
  readFrame,
} from "./mc-protocol";

const listeners: SleepListener[] = [];
const rawServers: Array<{ stop(force?: boolean): void }> = [];

afterEach(() => {
  while (listeners.length > 0) {
    listeners.pop()?.close();
  }
  while (rawServers.length > 0) {
    rawServers.pop()?.stop(true);
  }
});

function handshakePacket(nextState: number, protocol = 767, address = "localhost"): Buffer {
  const port = Buffer.alloc(2);
  port.writeUInt16BE(25565);
  return framePacket(
    0x00,
    Buffer.concat([encodeVarInt(protocol), encodeString(address), port, encodeVarInt(nextState)]),
  );
}

function loginStartPacket(name: string, extra: Buffer = Buffer.alloc(0)): Buffer {
  return framePacket(0x00, Buffer.concat([encodeString(name), extra]));
}

const statusRequestPacket = framePacket(0x00, Buffer.alloc(0));

function readFrames(buffer: Buffer): Frame[] {
  const frames: Frame[] = [];
  let rest = buffer;
  for (;;) {
    const frame = readFrame(rest, 64 * 1024);
    if (frame === null) {
      return frames;
    }
    frames.push(frame);
    rest = rest.subarray(frame.size);
  }
}

function textOf(frame: Frame): string {
  const text = decodeString(frame.data, 0, 65_536);
  if (text === null) {
    throw new Error("expected a complete string field");
  }
  return text.value;
}

function jsonOf(frame: Frame): unknown {
  return JSON.parse(textOf(frame)) as unknown;
}

async function waitUntil(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error("timed out waiting for the listener");
    }
    await Bun.sleep(5);
  }
}

interface FakeClient {
  write(data: Uint8Array): void;
  received(): Buffer;
  isClosed(): boolean;
  waitFor(predicate: (client: FakeClient) => boolean, timeoutMs?: number): Promise<void>;
  waitForClose(timeoutMs?: number): Promise<void>;
  waitForBytes(count: number, timeoutMs?: number): Promise<void>;
  terminate(): void;
}

/** A loopback client that keeps every byte it receives and notifies waiters on data and close. */
function connect(port: number): Promise<FakeClient> {
  return new Promise((resolve, reject) => {
    let received = Buffer.alloc(0);
    let closed = false;
    let socket: { write(data: Uint8Array): number; terminate(): void } | null = null;
    const waiters = new Set<() => void>();
    const notify = (): void => {
      for (const waiter of [...waiters]) {
        waiter();
      }
    };

    const client: FakeClient = {
      write(data): void {
        socket?.write(data);
      },
      received(): Buffer {
        return received;
      },
      isClosed(): boolean {
        return closed;
      },
      waitFor(predicate, timeoutMs = 2_000): Promise<void> {
        return new Promise<void>((resolveWait, rejectWait) => {
          let timer: ReturnType<typeof setTimeout> | null = null;
          const check = (): void => {
            if (!predicate(client)) {
              return;
            }
            if (timer !== null) {
              clearTimeout(timer);
            }
            waiters.delete(check);
            resolveWait();
          };
          waiters.add(check);
          timer = setTimeout(() => {
            waiters.delete(check);
            rejectWait(new Error("timed out waiting for the client"));
          }, timeoutMs);
          check();
        });
      },
      waitForClose(timeoutMs = 2_000): Promise<void> {
        return client.waitFor((self) => self.isClosed(), timeoutMs);
      },
      waitForBytes(count, timeoutMs = 2_000): Promise<void> {
        return client.waitFor((self) => self.received().length >= count, timeoutMs);
      },
      terminate(): void {
        socket?.terminate();
      },
    };

    void Bun.connect({
      hostname: "127.0.0.1",
      port,
      socket: {
        open(connected) {
          socket = {
            write: (data) => connected.write(data),
            terminate: () => connected.terminate(),
          };
          resolve(client);
        },
        data(_connected, chunk) {
          received = Buffer.concat([received, chunk]);
          notify();
        },
        close() {
          closed = true;
          notify();
        },
        error() {
          closed = true;
          notify();
        },
      },
    }).catch((error: unknown) => {
      reject(error instanceof Error ? error : new Error(String(error)));
    });
  });
}

/** Connects and waits for the peer to close, whether the handshake was refused or accepted. */
async function connectExpectClosed(port: number): Promise<void> {
  const client = await connect(port).catch(() => null);
  if (client !== null) {
    await client.waitForClose();
  }
}

interface StartOptions {
  readonly port?: number;
  readonly statusJson?: (clientProtocol: number) => string;
  readonly decideLogin?: (playerName: string) => LoginDecision;
  readonly onWake?: (playerName: string) => void;
  readonly limits?: SleepListenerLimits;
}

async function start(options: StartOptions = {}): Promise<SleepListener> {
  const listener = await openSleepListener({
    host: "127.0.0.1",
    port: options.port ?? 0,
    statusJson: options.statusJson ?? (() => "{}"),
    decideLogin:
      options.decideLogin ??
      ((playerName) => ({ kind: "wake", message: `waking for ${playerName}` })),
    onWake: options.onWake ?? (() => {}),
    ...(options.limits === undefined ? {} : { limits: options.limits }),
  });
  listeners.push(listener);
  return listener;
}

/** Reopens a listener on a fixed port, retrying while the operating system releases it. */
async function reopen(port: number, options: StartOptions = {}): Promise<SleepListener> {
  let lastError: unknown = null;
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      return await start({ ...options, port });
    } catch (error) {
      lastError = error;
      const code = (error as Partial<SleepListenError> | null)?.code;
      if (code !== "port_in_use") {
        throw error;
      }
      await Bun.sleep(20);
    }
  }
  throw lastError instanceof Error ? lastError : new Error("could not reopen the listener");
}

describe("sleep listener", () => {
  test("answers a status request with the JSON from statusJson", async () => {
    const protocols: number[] = [];
    const json = JSON.stringify({
      version: { name: "1.21.4", protocol: 767 },
      players: { online: 0, max: 20 },
      description: { text: "Sleeping" },
    });
    const listener = await start({
      statusJson: (clientProtocol) => {
        protocols.push(clientProtocol);
        return json;
      },
    });

    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(1, 767), statusRequestPacket]));
    await client.waitForBytes(1);

    const frames = readFrames(client.received());
    expect(frames).toHaveLength(1);
    expect(frames[0]?.id).toBe(0x00);
    expect(jsonOf(frames[0] as Frame)).toEqual(JSON.parse(json));
    expect(protocols).toEqual([767]);
  });

  test("answers a ping with the same 8 bytes and closes", async () => {
    const listener = await start();
    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(1), statusRequestPacket]));
    await client.waitForBytes(1);

    const payload = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7]);
    client.write(framePacket(0x01, payload));
    await client.waitForClose();

    const frames = readFrames(client.received());
    expect(frames).toHaveLength(2);
    expect(frames[1]?.id).toBe(0x01);
    expect(frames[1]?.data).toEqual(payload);
    expect(client.isClosed()).toBe(true);
  });

  test("answers a login with a disconnect and reports the wake once", async () => {
    const wakes: string[] = [];
    const listener = await start({
      decideLogin: () => ({ kind: "wake", message: "Hang on, waking up" }),
      onWake: (playerName) => wakes.push(playerName),
    });

    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(2), loginStartPacket("Steve")]));
    await client.waitForClose();
    await waitUntil(() => wakes.length > 0);

    const frames = readFrames(client.received());
    expect(frames).toHaveLength(1);
    expect(frames[0]?.id).toBe(0x00);
    expect(jsonOf(frames[0] as Frame)).toEqual({ text: "Hang on, waking up" });
    expect(wakes).toEqual(["Steve"]);
  });

  test("sends a refusal without reporting a wake", async () => {
    const wakes: string[] = [];
    const listener = await start({
      decideLogin: () => ({ kind: "refuse", message: "You are not on the whitelist" }),
      onWake: (playerName) => wakes.push(playerName),
    });

    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(2), loginStartPacket("Alex")]));
    await client.waitForClose();

    const frames = readFrames(client.received());
    expect(frames).toHaveLength(1);
    expect(jsonOf(frames[0] as Frame)).toEqual({ text: "You are not on the whitelist" });
    expect(wakes).toEqual([]);
  });

  test("treats next_state 3 (transfer) as a login", async () => {
    const players: string[] = [];
    const listener = await start({
      decideLogin: (playerName) => {
        players.push(playerName);
        return { kind: "wake", message: "Starting" };
      },
    });

    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(3), loginStartPacket("Herobrine")]));
    await client.waitForClose();

    expect(players).toEqual(["Herobrine"]);
    expect(jsonOf(readFrames(client.received())[0] as Frame)).toEqual({ text: "Starting" });
  });

  test("closes a legacy ping without writing anything", async () => {
    let statusAsked = false;
    let loginAsked = false;
    const listener = await start({
      statusJson: () => {
        statusAsked = true;
        return "{}";
      },
      decideLogin: () => {
        loginAsked = true;
        return { kind: "wake", message: "hi" };
      },
    });

    const client = await connect(listener.port);
    client.write(Buffer.from([0xfe, 0x01]));
    await client.waitForClose();

    expect(client.received().length).toBe(0);
    expect(statusAsked).toBe(false);
    expect(loginAsked).toBe(false);
  });

  test("reads a later packet whose length starts with the legacy ping byte", async () => {
    const wakes: string[] = [];
    const listener = await start({
      decideLogin: () => ({ kind: "wake", message: "Starting" }),
      onWake: (playerName) => wakes.push(playerName),
    });

    const client = await connect(listener.port);
    client.write(handshakePacket(2));
    await Bun.sleep(50);
    // A login start of 254 bytes (signed logins of some versions are this long) is framed
    // with a length whose first byte is 0xfe.
    const login = loginStartPacket("Steve", Buffer.alloc(247));
    expect(login[0]).toBe(0xfe);
    client.write(login);
    await client.waitForClose();
    await waitUntil(() => wakes.length > 0);

    expect(jsonOf(readFrames(client.received())[0] as Frame)).toEqual({ text: "Starting" });
    expect(wakes).toEqual(["Steve"]);
  });

  test("closes a connection that stays silent until the timeout", async () => {
    const listener = await start({ limits: { timeoutMs: 200 } });
    const client = await connect(listener.port);
    const startedAt = Date.now();

    await client.waitForClose(1_500);

    expect(client.isClosed()).toBe(true);
    expect(Date.now() - startedAt).toBeLessThan(1_000);
  });

  test("closes a connection that declares a packet larger than the limit", async () => {
    const listener = await start({ limits: { maxPacketBytes: 4096 } });
    const client = await connect(listener.port);

    client.write(encodeVarInt(5000));
    await client.waitForClose();

    expect(client.received().length).toBe(0);
  });

  test("closes a connection whose buffer grows past the limit", async () => {
    const listener = await start();
    const client = await connect(listener.port);

    // A frame that declares 4096 bytes and never completes: only the buffer limit can stop it.
    client.write(Buffer.from([0x80, 0x20]));
    const chunk = Buffer.alloc(1024);
    for (let i = 0; i < 20; i += 1) {
      client.write(chunk);
    }
    await client.waitForClose();
  });

  test("refuses connections past the total limit and frees the slot on close", async () => {
    const listener = await start({ limits: { maxConnections: 2 } });
    const first = await connect(listener.port);
    const second = await connect(listener.port);
    await waitUntil(() => listener.connectionCount() === 2);

    await connectExpectClosed(listener.port);
    expect(listener.connectionCount()).toBe(2);

    first.terminate();
    await waitUntil(() => listener.connectionCount() === 1);

    const third = await connect(listener.port);
    third.write(Buffer.concat([handshakePacket(1), statusRequestPacket]));
    await third.waitForBytes(1);
    expect(readFrames(third.received())[0]?.id).toBe(0x00);

    second.terminate();
    third.terminate();
  });

  test("refuses a second connection from the same address", async () => {
    const listener = await start({ limits: { maxConnectionsPerIp: 1 } });
    const first = await connect(listener.port);
    await waitUntil(() => listener.connectionCount() === 1);

    await connectExpectClosed(listener.port);

    expect(listener.connectionCount()).toBe(1);
    expect(first.isClosed()).toBe(false);
    first.terminate();
  });

  test("answers a handshake sent one byte at a time", async () => {
    const listener = await start({ statusJson: () => '{"ok":true}' });
    const client = await connect(listener.port);
    const request = Buffer.concat([handshakePacket(1), statusRequestPacket]);

    for (const byte of request) {
      client.write(Buffer.from([byte]));
      await Bun.sleep(1);
    }
    await client.waitForBytes(1);

    expect(jsonOf(readFrames(client.received())[0] as Frame)).toEqual({ ok: true });
  });

  test("closes a login with an invalid player name without deciding", async () => {
    let decisions = 0;
    const listener = await start({
      decideLogin: () => {
        decisions += 1;
        return { kind: "wake", message: "hi" };
      },
    });

    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(2), loginStartPacket("bad name!")]));
    await client.waitForClose();

    expect(client.received().length).toBe(0);
    expect(decisions).toBe(0);
  });

  test("rejects with port_in_use when the port is taken", async () => {
    const blocker = Bun.listen({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data() {},
      },
    });
    rawServers.push(blocker);

    let caught: unknown = null;
    try {
      await openSleepListener({
        host: "127.0.0.1",
        port: blocker.port,
        statusJson: () => "{}",
        decideLogin: () => ({ kind: "refuse", message: "no" }),
        onWake: () => {},
      });
    } catch (error) {
      caught = error;
    }

    expect((caught as Partial<SleepListenError> | null)?.code).toBe("port_in_use");
  });

  test("stops listening and can bind the same port again", async () => {
    const listener = await start();
    const port = listener.port;
    const client = await connect(port);
    await waitUntil(() => listener.connectionCount() === 1);

    listener.close();
    listener.close();
    await client.waitForClose();
    expect(listener.connectionCount()).toBe(0);
    await connectExpectClosed(port);

    const reopened = await reopen(port, { statusJson: () => '{"again":true}' });
    const second = await connect(reopened.port);
    second.write(Buffer.concat([handshakePacket(1), statusRequestPacket]));
    await second.waitForBytes(1);
    expect(jsonOf(readFrames(second.received())[0] as Frame)).toEqual({ again: true });
  });

  test("delivers the disconnect even when onWake closes the listener", async () => {
    let active: SleepListener | null = null;
    const listener = await start({
      decideLogin: () => ({ kind: "wake", message: "Waking up now" }),
      onWake: () => {
        active?.close();
      },
    });
    active = listener;

    const client = await connect(listener.port);
    client.write(Buffer.concat([handshakePacket(2), loginStartPacket("Steve")]));
    await client.waitForClose();

    const frames = readFrames(client.received());
    expect(frames).toHaveLength(1);
    expect(jsonOf(frames[0] as Frame)).toEqual({ text: "Waking up now" });
  });

  test("survives a decideLogin that throws and keeps serving", async () => {
    const listener = await start({
      decideLogin: () => {
        throw new Error("decision failed");
      },
    });

    const first = await connect(listener.port);
    first.write(Buffer.concat([handshakePacket(2), loginStartPacket("Steve")]));
    await first.waitForClose();
    expect(first.received().length).toBe(0);

    const second = await connect(listener.port);
    second.write(Buffer.concat([handshakePacket(1), statusRequestPacket]));
    await second.waitForBytes(1);
    expect(readFrames(second.received())[0]?.id).toBe(0x00);
  });

  test("uses documented defaults", () => {
    expect(SLEEP_LISTENER_DEFAULTS.maxConnections).toBe(32);
    expect(SLEEP_LISTENER_DEFAULTS.maxConnectionsPerIp).toBe(8);
    expect(SLEEP_LISTENER_DEFAULTS.timeoutMs).toBe(10_000);
    expect(SLEEP_LISTENER_DEFAULTS.maxPacketBytes).toBe(4096);
    expect(SLEEP_LISTENER_DEFAULTS.maxBufferBytes).toBe(16 * 1024);
  });
});
