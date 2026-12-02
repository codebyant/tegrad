// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { beforeAll, describe, expect, test } from "bun:test";
import { appendFileSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  fingerprint,
  generateSigningKeyPair,
  ready,
  type SigningKeyPair,
  toBase64Url,
} from "../crypto";
import {
  createCoreRegistry,
  createInMemoryTrustContext,
  createSignedCommand,
  type GrantableRole,
  type MemberEntry,
  type OnBehalfOf,
  openCommand,
  PROTOCOL_VERSION,
  ProtocolError,
  type SignedCommand,
  type TransportFrame,
} from "../protocol";
import { registerServerHandlers, type ServerManager } from "../server";
import { type AuditEntry, type AuditLog, createFileAuditLog, createMemoryAuditLog } from "./audit";
import { type CommandQueue, createCommandQueue, type TransportCommandFrame } from "./jobs";
import { createLogger } from "./logger";
import { openTestEvent } from "./test-events";

const NOW = 1_700_000_000_000;
const SERVER = "survival";
const silentLogger = createLogger({ level: "error", stdout: () => {}, stderr: () => {} });

const ON_BEHALF: OnBehalfOf = {
  via: "discord",
  user_id: "123456789012345678",
  display_name: "Ana",
  guild_id: "987654321098765432",
};

beforeAll(async () => {
  await ready();
});

function memberEntry(
  key: SigningKeyPair,
  owner: SigningKeyPair,
  role: GrantableRole,
  commands?: readonly string[],
): MemberEntry {
  return {
    account_key: toBase64Url(key.publicKey),
    account: fingerprint(key.publicKey),
    granted_by: fingerprint(owner.publicKey),
    role,
    servers: [SERVER, "broken"],
    ...(commands !== undefined ? { commands: [...commands] } : {}),
    issued_at: NOW,
  };
}

function makeManager(): ServerManager {
  return {
    startServer: async (serverId: string) => {
      if (serverId === "broken") {
        throw new ProtocolError("systemd_error", "Server failed to start");
      }
    },
    stopServer: async () => ({
      active_state: "inactive",
      sub_state: "dead",
      main_pid: null,
      memory_current_bytes: null,
    }),
    restartServer: async () => undefined,
    getServerStatus: async () => ({
      active_state: "inactive",
      sub_state: "dead",
      main_pid: null,
      memory_current_bytes: null,
    }),
  } as unknown as ServerManager;
}

interface Fixture {
  readonly agent: SigningKeyPair;
  readonly owner: SigningKeyPair;
  readonly restricted: SigningKeyPair;
  readonly admin: SigningKeyPair;
  readonly operator: SigningKeyPair;
  readonly registry: ReturnType<typeof createCoreRegistry>;
  readonly trust: ReturnType<typeof createInMemoryTrustContext>;
  readonly queue: CommandQueue;
  readonly sent: TransportFrame[];
  readonly audit: AuditLog;
  send(
    type: string,
    body: unknown,
    signer: SigningKeyPair,
    onBehalfOf?: OnBehalfOf,
  ): Promise<SignedCommand>;
}

function makeFixture(): Fixture {
  const agent = generateSigningKeyPair();
  const owner = generateSigningKeyPair();
  const restricted = generateSigningKeyPair();
  const admin = generateSigningKeyPair();
  const operator = generateSigningKeyPair();
  const registry = createCoreRegistry();
  const trust = createInMemoryTrustContext({
    agentKeyPair: agent,
    trustedAccountKeys: [owner.publicKey],
    members: [
      memberEntry(restricted, owner, "operator", ["server.start", "server.stop", "server.restart"]),
      memberEntry(admin, owner, "admin"),
      memberEntry(operator, owner, "operator"),
    ],
    now: () => NOW,
  });

  const audit = createMemoryAuditLog();
  const sent: TransportFrame[] = [];
  const queue = createCommandQueue({
    trust,
    registry,
    audit,
    sendFrame: (frame) => sent.push(frame),
    logger: silentLogger,
  });
  registerServerHandlers(queue, makeManager());

  const counters = new Map<string, number>();

  return {
    agent,
    owner,
    restricted,
    admin,
    operator,
    registry,
    trust,
    queue,
    sent,
    audit,
    async send(type, body, signer, onBehalfOf) {
      const key = fingerprint(signer.publicKey);
      const counter = (counters.get(key) ?? 0) + 1;
      counters.set(key, counter);
      const command = createSignedCommand(
        {
          type,
          body,
          agentPublicKey: agent.publicKey,
          signer,
          counter,
          now: NOW,
          ...(onBehalfOf !== undefined ? { onBehalfOf } : {}),
        },
        registry,
      );
      const frame: TransportCommandFrame = {
        v: PROTOCOL_VERSION,
        kind: "command",
        route: { agent: fingerprint(agent.publicKey) },
        body: command,
      };
      await queue.enqueue(frame);
      return command;
    },
  };
}

function lastAck(sent: readonly TransportFrame[]): { ok: boolean; code?: string } {
  for (let i = sent.length - 1; i >= 0; i--) {
    const frame = sent[i];
    if (frame?.kind === "ack") {
      return frame.body.code !== undefined
        ? { ok: frame.body.ok, code: frame.body.code }
        : { ok: frame.body.ok };
    }
  }
  throw new Error("no ack");
}

async function openError(
  promise: Promise<unknown>,
): Promise<{ code?: string; message?: string } | null> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof ProtocolError) {
      return { code: err.code, message: err.message };
    }
    return { message: err instanceof Error ? err.message : String(err) };
  }
  return null;
}

describe("on_behalf_of", () => {
  test("a restricted key may sign it and openCommand exposes it", async () => {
    const f = makeFixture();
    const command = createSignedCommand(
      {
        type: "server.start",
        body: { server_id: SERVER },
        agentPublicKey: f.agent.publicKey,
        signer: f.restricted,
        counter: 1,
        now: NOW,
        onBehalfOf: ON_BEHALF,
      },
      f.registry,
    );

    const opened = await openCommand(command, f.trust, f.registry);
    expect(opened.onBehalfOf).toEqual(ON_BEHALF);
  });

  test("the owner key is refused", async () => {
    const f = makeFixture();
    const command = createSignedCommand(
      {
        type: "server.start",
        body: { server_id: SERVER },
        agentPublicKey: f.agent.publicKey,
        signer: f.owner,
        counter: 1,
        now: NOW,
        onBehalfOf: ON_BEHALF,
      },
      f.registry,
    );

    const error = await openError(openCommand(command, f.trust, f.registry));
    expect(error).toEqual({
      code: "invalid_format",
      message: "on_behalf_of is only accepted from restricted keys",
    });
  });

  test("altering it after signing is a bad signature", async () => {
    const f = makeFixture();
    const command = createSignedCommand(
      {
        type: "server.start",
        body: { server_id: SERVER },
        agentPublicKey: f.agent.publicKey,
        signer: f.restricted,
        counter: 1,
        now: NOW,
        onBehalfOf: ON_BEHALF,
      },
      f.registry,
    );
    command.header.on_behalf_of = { ...ON_BEHALF, display_name: "Mallory" };

    const error = await openError(openCommand(command, f.trust, f.registry));
    expect(error?.code).toBe("bad_signature");
  });
});

describe("audit log", () => {
  test("server.start is recorded with and without on_behalf_of, server.status is not", async () => {
    const f = makeFixture();

    await f.send("server.start", { server_id: SERVER }, f.restricted, ON_BEHALF);
    expect(lastAck(f.sent)).toEqual({ ok: true });
    let entries = f.audit.list({ limit: 50 });
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      type: "server.start",
      server_id: SERVER,
      account: fingerprint(f.restricted.publicKey),
      ok: true,
      on_behalf_of: ON_BEHALF,
    });

    await f.send("server.start", { server_id: SERVER }, f.owner);
    expect(lastAck(f.sent)).toEqual({ ok: true });
    entries = f.audit.list({ limit: 50 });
    expect(entries).toHaveLength(2);
    expect(entries[0]?.on_behalf_of).toBeUndefined();

    await f.send("server.status", { server_id: SERVER }, f.owner);
    expect(lastAck(f.sent)).toEqual({ ok: true });
    expect(f.audit.list({ limit: 50 })).toHaveLength(2);
  });

  test("a command error is recorded with its code", async () => {
    const f = makeFixture();
    await f.send("server.start", { server_id: "broken" }, f.restricted, ON_BEHALF);
    expect(lastAck(f.sent)).toEqual({ ok: false, code: "systemd_error" });

    const entries = f.audit.list({ limit: 50 });
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      type: "server.start",
      server_id: "broken",
      ok: false,
      error_code: "systemd_error",
      on_behalf_of: ON_BEHALF,
    });
  });

  test("file log keeps the newest maxEntries, ignores corrupt lines and is 0600", () => {
    const dir = mkdtempSync(join(tmpdir(), "tegrad-audit-"));
    const path = join(dir, "audit.jsonl");
    try {
      const log = createFileAuditLog(path, { maxEntries: 5000 });
      for (let i = 1; i <= 5600; i++) {
        log.record({
          at: i,
          type: "server.start",
          server_id: SERVER,
          account: "a".repeat(32),
          ok: true,
        });
      }

      const entries = log.list({ limit: 10_000 });
      expect(entries).toHaveLength(5000);
      expect(entries[0]?.at).toBe(5600);
      expect(entries[entries.length - 1]?.at).toBe(601);

      appendFileSync(path, "{not json\n");
      expect(log.list({ limit: 10_000 })).toHaveLength(5000);

      if (process.platform !== "win32") {
        expect(statSync(path).mode & 0o777).toBe(0o600);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("agent.audit.list needs admin and returns entries to an admin", async () => {
    const f = makeFixture();
    await f.send("server.start", { server_id: SERVER }, f.owner);

    await f.send("agent.audit.list", { server_id: SERVER, limit: 10 }, f.operator);
    expect(lastAck(f.sent)).toEqual({ ok: false, code: "insufficient_role" });

    const before = f.sent.length;
    await f.send("agent.audit.list", { server_id: SERVER }, f.admin);
    expect(lastAck(f.sent)).toEqual({ ok: true });

    const event = f.sent.slice(before).find((frame) => frame.kind === "event");
    expect(event).toBeDefined();
    if (event?.kind === "event") {
      const opened = openTestEvent(event.body, f.agent.publicKey, f.admin);
      expect(opened.header.type).toBe("agent.audit.list.result");
      const data = opened.body as { entries: AuditEntry[] };
      expect(data.entries).toHaveLength(1);
      expect(data.entries[0]?.type).toBe("server.start");
    }
  });

  test("a sleep trigger and its player come back from the file log", () => {
    const dir = mkdtempSync(join(tmpdir(), "tegrad-audit-sleep-"));
    const path = join(dir, "audit.jsonl");
    try {
      const log = createFileAuditLog(path, { maxEntries: 100 });
      log.record({
        at: 1,
        type: "server.start",
        server_id: SERVER,
        account: "a".repeat(32),
        ok: true,
        trigger: "wake_on_join",
        player: "Ana_1",
      });
      log.record({
        at: 2,
        type: "server.stop",
        server_id: SERVER,
        account: "a".repeat(32),
        ok: true,
        trigger: "idle_stop",
      });

      const entries = log.list({ limit: 10 });
      expect(entries).toHaveLength(2);
      expect(entries[0]).toMatchObject({ trigger: "idle_stop" });
      expect(entries[0]?.player).toBeUndefined();
      expect(entries[1]).toMatchObject({ trigger: "wake_on_join", player: "Ana_1" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a line with an invalid player name is dropped when read", () => {
    const dir = mkdtempSync(join(tmpdir(), "tegrad-audit-bad-player-"));
    const path = join(dir, "audit.jsonl");
    try {
      const log = createFileAuditLog(path, { maxEntries: 100 });
      log.record({
        at: 1,
        type: "server.start",
        server_id: SERVER,
        account: "a".repeat(32),
        ok: true,
        trigger: "wake_on_join",
        player: "not a name!",
      });
      log.record({
        at: 2,
        type: "server.start",
        server_id: SERVER,
        account: "a".repeat(32),
        ok: true,
        trigger: "wake_on_join",
        player: "Ana_1",
      });

      const entries = log.list({ limit: 10 });
      expect(entries).toHaveLength(1);
      expect(entries[0]?.at).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
