// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { beforeAll, describe, expect, test } from "bun:test";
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
  PROTOCOL_VERSION,
  type TransportFrame,
} from "../protocol";
import { registerServerHandlers, type ServerManager } from "../server";
import { createFlapLimiter, FLAP_LIMIT_MAX } from "./flap-limit";
import { type CommandQueue, createCommandQueue, type TransportCommandFrame } from "./jobs";
import { createLogger } from "./logger";

const NOW = 1_700_000_000_000;
const SERVER = "survival";
const silentLogger = createLogger({ level: "error", stdout: () => {}, stderr: () => {} });

beforeAll(async () => {
  await ready();
});

interface Harness {
  readonly agent: SigningKeyPair;
  readonly owner: SigningKeyPair;
  readonly restricted: SigningKeyPair;
  readonly queue: CommandQueue;
  readonly sent: TransportFrame[];
  send(type: string, body: unknown, signer: SigningKeyPair): Promise<void>;
}

function makeManager(): ServerManager {
  return {
    startServer: async () => undefined,
    stopServer: async () => ({
      active_state: "inactive",
      sub_state: "dead",
      main_pid: null,
      memory_current_bytes: null,
    }),
    restartServer: async () => undefined,
  } as unknown as ServerManager;
}

function makeHarness(commands: readonly string[]): Harness {
  const agent = generateSigningKeyPair();
  const owner = generateSigningKeyPair();
  const restricted = generateSigningKeyPair();
  const registry = createCoreRegistry();
  const trust = createInMemoryTrustContext({
    agentKeyPair: agent,
    trustedAccountKeys: [owner.publicKey],
    members: [
      {
        account_key: toBase64Url(restricted.publicKey),
        account: fingerprint(restricted.publicKey),
        granted_by: fingerprint(owner.publicKey),
        role: "operator",
        servers: [SERVER],
        commands: [...commands],
        issued_at: NOW,
      },
    ],
    now: () => NOW,
  });

  const sent: TransportFrame[] = [];
  const queue = createCommandQueue({
    trust,
    registry,
    sendFrame: (frame) => sent.push(frame),
    logger: silentLogger,
  });
  registerServerHandlers(queue, makeManager(), {
    flapLimiter: createFlapLimiter(),
    isRestricted: (accountId) => trust.isRestricted(accountId),
  });

  const counters = new Map<string, number>();

  return {
    agent,
    owner,
    restricted,
    queue,
    sent,
    async send(type, body, signer) {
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

describe("restricted keys", () => {
  test("a restricted key may change a server's state six times in the window", async () => {
    const h = makeHarness(["server.start", "server.status"]);

    for (let i = 0; i < FLAP_LIMIT_MAX; i++) {
      await h.send("server.start", { server_id: SERVER }, h.restricted);
      expect(lastAck(h.sent)).toEqual({ ok: true });
    }

    await h.send("server.start", { server_id: SERVER }, h.restricted);
    expect(lastAck(h.sent)).toEqual({ ok: false, code: "rate_limited" });
  });

  test("the owner is not rate limited", async () => {
    const h = makeHarness(["server.start"]);

    for (let i = 0; i < FLAP_LIMIT_MAX + 1; i++) {
      await h.send("server.start", { server_id: SERVER }, h.owner);
      expect(lastAck(h.sent)).toEqual({ ok: true });
    }
  });

  test("a restricted key may only follow server status", async () => {
    const h = makeHarness(["agent.subscribe", "server.status"]);

    await h.send("agent.subscribe", { topics: ["server.status", "server.backup"] }, h.restricted);
    expect(lastAck(h.sent)).toEqual({ ok: false, code: "command_not_granted" });

    await h.send("agent.subscribe", { topics: ["server.status"] }, h.restricted);
    expect(lastAck(h.sent)).toEqual({ ok: true });
  });
});
