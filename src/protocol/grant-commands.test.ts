// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { beforeAll, describe, expect, test } from "bun:test";
import { applyMembersSet } from "../agent/members";
import { fingerprint, generateSigningKeyPair, ready, toBase64Url } from "../crypto";
import {
  agentMembersSetBodySchema,
  createCoreRegistry,
  createInMemoryTrustContext,
  createSignedCommand,
  type MemberEntry,
  openCommand,
  ProtocolError,
  type ProtocolErrorCode,
  type Role,
  RoleTable,
  signRoleGrant,
  verifyRoleGrant,
} from "./index";

const NOW = 1_700_000_000_000;
const GRANTER = "a".repeat(32);

beforeAll(async () => {
  await ready();
});

function expectThrowCode(fn: () => unknown, code: ProtocolErrorCode): void {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(ProtocolError);
    expect((err as ProtocolError).code).toBe(code);
    return;
  }
  throw new Error(`Expected ProtocolError ${code}`);
}

function memberEntry(
  accountKey: string,
  account: string,
  over: Partial<MemberEntry> = {},
): MemberEntry {
  return {
    account_key: accountKey,
    account,
    granted_by: GRANTER,
    role: "operator",
    servers: ["srv-a"],
    issued_at: NOW,
    ...over,
  };
}

function setup(commands?: readonly string[]) {
  const agent = generateSigningKeyPair();
  const owner = generateSigningKeyPair();
  const account = generateSigningKeyPair();
  const accountId = fingerprint(account.publicKey);
  const registry = createCoreRegistry();
  const trust = createInMemoryTrustContext({
    agentKeyPair: agent,
    trustedAccountKeys: [owner.publicKey],
    members: [
      memberEntry(toBase64Url(account.publicKey), accountId, {
        ...(commands !== undefined ? { commands: [...commands] } : {}),
      }),
    ],
    now: () => NOW,
  });
  let counter = 0;

  async function run(type: string, body: unknown): Promise<"ok" | ProtocolErrorCode> {
    const command = createSignedCommand(
      {
        type,
        body,
        agentPublicKey: agent.publicKey,
        signer: account,
        counter: ++counter,
        now: NOW,
      },
      registry,
    );
    try {
      await openCommand(command, trust, registry);
      return "ok";
    } catch (err) {
      if (err instanceof ProtocolError) {
        return err.code;
      }
      throw err;
    }
  }

  return { agent, owner, account, accountId, registry, trust, run };
}

describe("grants with a command list", () => {
  test("only the listed command types run, and only where the role applies", async () => {
    const { run } = setup(["server.status", "server.start"]);

    expect(await run("server.start", { server_id: "srv-a" })).toBe("ok");
    expect(await run("server.status", { server_id: "srv-a" })).toBe("ok");
    expect(await run("server.stop", { server_id: "srv-a" })).toBe("command_not_granted");
    expect(await run("server.start", { server_id: "srv-b" })).toBe("insufficient_role");
    expect(await run("server.console.send", { server_id: "srv-a", line: "list" })).toBe(
      "command_not_granted",
    );
  });

  test("agent-level commands also follow the list", async () => {
    const { run } = setup(["server.list"]);

    expect(await run("server.list", {})).toBe("ok");
    expect(await run("host.info", {})).toBe("command_not_granted");
  });

  test("a grant without commands keeps the role's whole command set", async () => {
    const { run } = setup();

    expect(await run("server.console.send", { server_id: "srv-a", line: "list" })).toBe("ok");
    expect(await run("server.stop", { server_id: "srv-a" })).toBe("ok");
  });

  test("owners are never restricted by a command list", () => {
    const agent = generateSigningKeyPair();
    const owner = generateSigningKeyPair();
    const account = generateSigningKeyPair();
    const ownerId = fingerprint(owner.publicKey);
    const accountId = fingerprint(account.publicKey);
    const trust = createInMemoryTrustContext({
      agentKeyPair: agent,
      trustedAccountKeys: [owner.publicKey],
      members: [
        memberEntry(toBase64Url(account.publicKey), accountId, { commands: ["server.start"] }),
      ],
      now: () => NOW,
    });

    expect(trust.isRestricted(ownerId)).toBe(false);
    expect(trust.mayRun(ownerId, "srv-a", "server.delete", "admin")).toBe(true);
    expect(trust.isRestricted(accountId)).toBe(true);
    expect(trust.mayRun(accountId, "srv-a", "server.start", "operator")).toBe(true);
    expect(trust.mayRun(accountId, "srv-a", "server.stop", "operator")).toBe(false);
  });
});

describe("signing grants with commands", () => {
  function signedGrant(commands?: readonly string[], over: Record<string, unknown> = {}) {
    const owner = generateSigningKeyPair();
    const member = generateSigningKeyPair();
    const grant = signRoleGrant({
      granter: owner,
      accountPublicKey: member.publicKey,
      agent: GRANTER,
      servers: ["srv-a"],
      role: "operator",
      ...(commands !== undefined ? { commands } : {}),
      issuedAt: NOW,
      ...over,
    });
    return { owner, grant };
  }

  test("commands round-trip through the signature", () => {
    const { owner, grant } = signedGrant(["server.start", "server.status"]);
    const verified = verifyRoleGrant(grant, owner.publicKey, { agent: GRANTER, now: NOW });
    expect(verified.grant.commands).toEqual(["server.start", "server.status"]);
  });

  test("signRoleGrant refuses a duplicate command", () => {
    expect(() => signedGrant(["server.start", "server.start"])).toThrow(RangeError);
  });

  test("verifyRoleGrant refuses a forged duplicate command", () => {
    const { owner, grant } = signedGrant(["server.start"]);
    expectThrowCode(
      () =>
        verifyRoleGrant({ ...grant, commands: ["server.start", "server.start"] }, owner.publicKey, {
          agent: GRANTER,
          now: NOW,
        }),
      "role_grant_invalid",
    );
  });

  test("an unknown field is still refused", () => {
    const { owner, grant } = signedGrant(["server.start"]);
    expectThrowCode(
      () =>
        verifyRoleGrant({ ...grant, extra: true }, owner.publicKey, { agent: GRANTER, now: NOW }),
      "role_grant_invalid",
    );
  });

  test("changing the command list after signing breaks the signature", () => {
    const { owner, grant } = signedGrant(["server.start"]);
    expectThrowCode(
      () =>
        verifyRoleGrant({ ...grant, commands: ["server.stop"] }, owner.publicKey, {
          agent: GRANTER,
          now: NOW,
        }),
      "role_grant_invalid",
    );
    expectThrowCode(
      () =>
        verifyRoleGrant({ ...grant, commands: ["server.start", "server.stop"] }, owner.publicKey, {
          agent: GRANTER,
          now: NOW,
        }),
      "role_grant_invalid",
    );
  });
});

describe("RoleTable with command lists", () => {
  test("set keeps an open and a restricted grant for the same account and servers", () => {
    const account = "b".repeat(32);
    const key = toBase64Url(generateSigningKeyPair().publicKey);
    const table = new RoleTable();
    table.set(memberEntry(key, account));
    table.set(memberEntry(key, account, { commands: ["server.start"] }));

    const entries = table.entries();
    expect(entries).toHaveLength(2);
    expect(entries.filter((entry) => entry.commands === undefined)).toHaveLength(1);
    expect(entries.filter((entry) => entry.commands !== undefined)).toHaveLength(1);
  });

  test("commandAllowed intersects the role with the command list", () => {
    const account = "b".repeat(32);
    const key = toBase64Url(generateSigningKeyPair().publicKey);
    const table = new RoleTable([
      memberEntry(key, account, { role: "operator", commands: ["server.start"] }),
    ]);

    expect(table.commandAllowed(account, "srv-a", "server.start", "operator", NOW)).toBe(true);
    expect(table.commandAllowed(account, "srv-a", "server.stop", "operator", NOW)).toBe(false);
    expect(table.commandAllowed(account, "srv-b", "server.start", "operator", NOW)).toBe(false);
    expect(table.commandAllowed(account, "*", "server.list", "viewer", NOW)).toBe(false);
    expect(table.isRestricted(account, NOW)).toBe(true);
    expect(table.isRestricted(account, NOW + 1)).toBe(true);

    const open = new RoleTable([memberEntry(key, account, { role: "viewer" })]);
    expect(open.commandAllowed(account, "*", "host.info", "viewer", NOW)).toBe(true);
    expect(open.isRestricted(account, NOW)).toBe(false);

    const perServer = new RoleTable([memberEntry(key, account, { servers: ["srv-a"] })]);
    expect(perServer.commandAllowed(account, "*", "server.list", "viewer", NOW)).toBe(true);
    expect(perServer.commandAllowed(account, "*", "agent.members.set", "admin", NOW)).toBe(false);
  });

  test("an expired grant is neither allowed nor restrictive", () => {
    const account = "b".repeat(32);
    const key = toBase64Url(generateSigningKeyPair().publicKey);
    const table = new RoleTable([
      memberEntry(key, account, { expires_at: NOW + 1000, commands: ["server.start"] }),
    ]);

    expect(table.commandAllowed(account, "srv-a", "server.start", "operator", NOW)).toBe(true);
    expect(table.isRestricted(account, NOW)).toBe(true);
    expect(table.commandAllowed(account, "srv-a", "server.start", "operator", NOW + 1000)).toBe(
      false,
    );
    expect(table.isRestricted(account, NOW + 1000)).toBe(false);
  });
});

describe("members.set", () => {
  test("stores the grant's command list in the member entry", async () => {
    const agent = generateSigningKeyPair();
    const owner = generateSigningKeyPair();
    const member = generateSigningKeyPair();
    const agentId = fingerprint(agent.publicKey);
    const registry = createCoreRegistry();
    const trust = createInMemoryTrustContext({
      agentKeyPair: agent,
      trustedAccountKeys: [owner.publicKey],
      now: () => NOW,
    });
    const grant = signRoleGrant({
      granter: owner,
      accountPublicKey: member.publicKey,
      agent: agentId,
      servers: ["srv-a"],
      role: "operator",
      commands: ["server.start"],
      issuedAt: NOW,
    });
    const command = createSignedCommand(
      {
        type: "agent.members.set",
        body: { grant },
        agentPublicKey: agent.publicKey,
        signer: owner,
        counter: 1,
        now: NOW,
      },
      registry,
    );
    const opened = await openCommand(command, trust, registry);
    const body = agentMembersSetBodySchema.parse(opened.body);
    const entry = applyMembersSet(opened, body, { trust, store: trust, agentId }, NOW);

    expect(entry.commands).toEqual(["server.start"]);
    expect(trust.listMembers()).toHaveLength(1);
    expect(trust.listMembers()[0]?.commands).toEqual(["server.start"]);
    expect(trust.isRestricted(fingerprint(member.publicKey))).toBe(true);
    const minRole: Role = "operator";
    expect(trust.mayRun(fingerprint(member.publicKey), "srv-a", "server.stop", minRole)).toBe(
      false,
    );
  });
});
