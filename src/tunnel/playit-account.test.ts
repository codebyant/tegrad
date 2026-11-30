// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProtocolError } from "../protocol";
import { savePlayitSecretKey } from "./key";
import type { PlayitTunnelManager } from "./playit";
import {
  createPlayitAccount,
  PLAYIT_ACCOUNT_FILENAME,
  type PlayitAccountOptions,
  type PlayitPortMove,
  tunnelName,
} from "./playit-account";
import {
  type PlayitAccountTunnel,
  type PlayitApi,
  PlayitApiFail,
  pickConnectAddress,
} from "./playit-api";

const KEY = "ab".repeat(32);
const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function stateDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-playit-account-"));
  dirs.push(dir);
  return dir;
}

function fakeTunnel(dir: string) {
  const calls: string[] = [];
  const manager = {
    setKey(key: string) {
      calls.push("setKey");
      savePlayitSecretKey(dir, key);
    },
    async apply() {
      calls.push("apply");
      return manager.status();
    },
    status: () => ({
      configured: true,
      running: true,
      pid: 1,
      version: "test",
      started_at: 0,
      last_exit_code: null,
      last_error: null,
    }),
  } as unknown as PlayitTunnelManager;
  return { manager, calls };
}

function tunnel(id: string, port: number, address = "fun-cat.gl.joinmc.link"): PlayitAccountTunnel {
  return {
    id,
    name: "Tegra Aged",
    user_enabled: true,
    offline_reasons: null,
    tunnel_type: "minecraft-java",
    origin: {
      type: "agent",
      details: {
        agent_id: "agent-1",
        config_data: {
          fields: [
            { name: "local_ip", value: "127.0.0.1" },
            { name: "local_port", value: String(port) },
          ],
        },
      },
    },
    connect_addresses: [{ type: "auto", value: { address } }],
  };
}

async function until(check: () => boolean): Promise<void> {
  for (let i = 0; i < 200 && !check(); i++) await new Promise((resolve) => setTimeout(resolve, 1));
}

describe("playit claim", () => {
  test("waits for approval, trades the code for a key, and starts the tunnel as self-managed", async () => {
    const dir = stateDir();
    const { manager, calls } = fakeTunnel(dir);
    const setup = ["WaitingForUserVisit", "WaitingForUser", "UserAccepted"];
    let exchanges = 0;
    const seen: Array<{ code: string; type: string }> = [];
    const api = {
      async claimSetup(code: string, type: string) {
        seen.push({ code, type });
        return setup.shift();
      },
      async claimExchange() {
        exchanges++;
        if (exchanges === 1) throw new PlayitApiFail("NotAccepted");
        return { secret_key: KEY };
      },
    } as unknown as PlayitApi;
    const account = createPlayitAccount({
      stateDir: dir,
      api,
      tunnel: manager,
      resolveServer: () => ({ name: "Aged", port: 25565 }),
      sleep: async () => {},
      randomCode: () => "0a1b2c3d4e",
    });

    const started = account.beginClaim();
    expect(started).toMatchObject({
      code: "0a1b2c3d4e",
      url: "https://playit.gg/claim/0a1b2c3d4e",
      status: "waiting",
    });
    await until(() => account.claimView()?.status !== "waiting");

    expect(account.claimView()?.status).toBe("approved");
    expect(seen[0]).toEqual({ code: "0a1b2c3d4e", type: "self-managed" });
    expect(calls).toEqual(["setKey", "apply"]);
    expect(account.isManaged()).toBe(true);
    expect(account.keyHint()).toBe(KEY.slice(-4));
  });

  test("a rejected claim saves nothing", async () => {
    const dir = stateDir();
    const { manager, calls } = fakeTunnel(dir);
    const api = { claimSetup: async () => "UserRejected" } as unknown as PlayitApi;
    const account = createPlayitAccount({
      stateDir: dir,
      api,
      tunnel: manager,
      resolveServer: () => ({ name: "Aged", port: 25565 }),
      sleep: async () => {},
    });
    account.beginClaim();
    await until(() => account.claimView()?.status !== "waiting");
    expect(account.claimView()?.status).toBe("rejected");
    expect(calls).toEqual([]);
    expect(existsSync(join(dir, PLAYIT_ACCOUNT_FILENAME))).toBe(false);
  });

  test("a cancelled claim stops polling", async () => {
    const dir = stateDir();
    const { manager, calls } = fakeTunnel(dir);
    const api = { claimSetup: async () => "WaitingForUser" } as unknown as PlayitApi;
    const account = createPlayitAccount({
      stateDir: dir,
      api,
      tunnel: manager,
      resolveServer: () => ({ name: "Aged", port: 25565 }),
      sleep: () => new Promise((resolve) => setTimeout(resolve, 1)),
    });
    account.beginClaim();
    expect(account.cancelClaim()?.status).toBe("cancelled");
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(account.claimView()?.status).toBe("cancelled");
    expect(calls).toEqual([]);
  });
});

describe("server tunnels", () => {
  async function linkedAccount(
    api: Partial<PlayitApi>,
    getPort: () => number = () => 25565,
    extra: Partial<PlayitAccountOptions> = {},
  ) {
    const dir = stateDir();
    const { manager } = fakeTunnel(dir);
    const account = createPlayitAccount({
      stateDir: dir,
      api: {
        claimSetup: async () => "UserAccepted",
        claimExchange: async () => ({ secret_key: KEY }),
        agentRunData: async () => ({ agent_id: "92eb9b09-cc13-4023-a4b7-1150ccc467bd" }),
        ...api,
      } as PlayitApi,
      tunnel: manager,
      resolveServer: () => ({ name: "Aged 🌿", port: getPort() }),
      sleep: async () => {},
      ...extra,
    });
    account.beginClaim();
    await until(() => account.claimView()?.status === "approved");
    return Object.assign(account, { stateDirForTests: dir });
  }

  test("creates the Minecraft tunnel once and reports its address", async () => {
    const tunnels: PlayitAccountTunnel[] = [];
    const created: Array<{ name: string; port: number; key: string; agentId: string }> = [];
    const account = await linkedAccount({
      listTunnels: async () => ({ tunnels }),
      createMinecraftTunnel: async (key, agentId, name, port) => {
        created.push({ key, agentId, name, port });
        tunnels.push(tunnel("t-1", port));
        return { id: "t-1" };
      },
    });

    expect(await account.getServerTunnel("aged")).toEqual({ managed: true, tunnel: null });
    const result = await account.createServerTunnel("aged");
    expect(created).toEqual([
      {
        key: KEY,
        agentId: "92eb9b09-cc13-4023-a4b7-1150ccc467bd",
        name: "Tegra Aged",
        port: 25565,
      },
    ]);
    expect(account.agentIdHint()).toBe("67bd");
    expect(result.tunnel).toMatchObject({
      id: "t-1",
      address: "fun-cat.gl.joinmc.link",
      port_matches: true,
    });

    await account.createServerTunnel("aged");
    expect(created).toHaveLength(1);
  });

  test("points an existing tunnel at the server's new port", async () => {
    const tunnels: PlayitAccountTunnel[] = [];
    const moved: number[] = [];
    let port = 25565;
    const account = await linkedAccount(
      {
        listTunnels: async () => ({ tunnels }),
        createMinecraftTunnel: async (_key, _agentId, _name, at) => {
          tunnels.push(tunnel("t-1", at));
          return { id: "t-1" };
        },
        setTunnelPort: async (_key, _id, next) => {
          moved.push(next);
          tunnels[0] = tunnel("t-1", next);
          return null;
        },
      },
      () => port,
    );
    await account.createServerTunnel("aged");
    port = 25570;
    expect((await account.getServerTunnel("aged")).tunnel?.port_matches).toBe(false);
    const fixed = await account.createServerTunnel("aged");
    expect(moved).toEqual([25570]);
    expect(fixed.tunnel?.port_matches).toBe(true);
  });

  test("servers sharing a port each get their own tunnel", async () => {
    const tunnels: PlayitAccountTunnel[] = [];
    let next = 0;
    const account = await linkedAccount({
      listTunnels: async () => ({ tunnels }),
      createMinecraftTunnel: async (_key, _agentId, _name, port) => {
        const id = `t-${++next}`;
        tunnels.push(tunnel(id, port, `${id}.joinmc.link`));
        return { id };
      },
    });
    const aged = await account.createServerTunnel("aged");
    const atmons = await account.createServerTunnel("atmons");
    expect(aged.tunnel?.id).toBe("t-1");
    expect(atmons.tunnel?.id).toBe("t-2");
    expect(atmons.tunnel?.address).toBe("t-2.joinmc.link");
  });

  test("a shared port moves to one of its own first, and moved servers keep their tunnels", async () => {
    const tunnels: PlayitAccountTunnel[] = [];
    const repointed: Array<{ id: string; port: number }> = [];
    let port = 25565;
    let next = 0;
    let moves: PlayitPortMove[] = [];
    const account = await linkedAccount(
      {
        listTunnels: async () => ({ tunnels }),
        createMinecraftTunnel: async (_key, _agentId, _name, at) => {
          const id = `t-${++next}`;
          tunnels.push(tunnel(id, at));
          return { id };
        },
        setTunnelPort: async (_key, id, at) => {
          repointed.push({ id, port: at });
          return null;
        },
      },
      () => port,
      {
        ensureUniquePort: async () => {
          const result = moves;
          for (const move of result) if (move.server_id === "atmons") port = move.to;
          return result;
        },
      },
    );
    await account.createServerTunnel("aged");

    // atmons is stopped and shares 25565: it moves, its tunnel is made on the new port.
    moves = [{ server_id: "atmons", from: 25565, to: 25566 }];
    const atmons = await account.createServerTunnel("atmons");
    expect(atmons.port_moves).toEqual(moves);
    expect(atmons.tunnel?.id).toBe("t-2");
    expect(atmons.tunnel?.local_port).toBe(25566);

    // A running server keeps its port; the stopped one with a tunnel moves and its tunnel follows.
    moves = [{ server_id: "aged", from: 25565, to: 25567 }];
    await account.createServerTunnel("atmons");
    expect(repointed).toEqual([{ id: "t-1", port: 25567 }]);
  });

  test("reports why playit holds back the public address", async () => {
    const stuck: PlayitAccountTunnel = {
      ...tunnel("t-1", 25565),
      connect_addresses: [],
      offline_reasons: ["PublicAllocationPending"],
      port_allocation_requests: [{ status: "AccountPortLimitReached" }],
    };
    const account = await linkedAccount({
      listTunnels: async () => ({ tunnels: [stuck] }),
      createMinecraftTunnel: async () => ({ id: "t-1" }),
    });
    const result = await account.createServerTunnel("aged");
    expect(result.tunnel).toMatchObject({
      address: null,
      allocation_error: "AccountPortLimitReached",
    });
  });

  test("a server recorded with another server's tunnel gets its own", async () => {
    const tunnels = [tunnel("t-1", 25565)];
    const account = await linkedAccount({
      listTunnels: async () => ({ tunnels }),
      createMinecraftTunnel: async (_key, _agentId, _name, port) => {
        tunnels.push(tunnel("t-2", port, "t-2.joinmc.link"));
        return { id: "t-2" };
      },
    });
    await account.createServerTunnel("aged");
    // The older bug: the second server was recorded with the first server's tunnel.
    const file = join(account.stateDirForTests, PLAYIT_ACCOUNT_FILENAME);
    const stored = JSON.parse(readFileSync(file, "utf8"));
    writeFileSync(
      file,
      JSON.stringify({ ...stored, tunnels: { ...stored.tunnels, atmons: "t-1" } }),
    );
    expect((await account.getServerTunnel("atmons")).tunnel).toBeNull();
    expect((await account.createServerTunnel("atmons")).tunnel?.id).toBe("t-2");
    expect((await account.getServerTunnel("aged")).tunnel?.id).toBe("t-1");
  });

  test("adopts a Minecraft tunnel already aimed at the server's port", async () => {
    let creates = 0;
    const account = await linkedAccount({
      listTunnels: async () => ({ tunnels: [tunnel("t-old", 25565)] }),
      createMinecraftTunnel: async () => {
        creates++;
        return { id: "t-new" };
      },
    });
    const result = await account.createServerTunnel("aged");
    expect(creates).toBe(0);
    expect(result.tunnel?.id).toBe("t-old");
  });

  test("replace drops the server's tunnel and makes a fresh one, never adopting", async () => {
    const tunnels: PlayitAccountTunnel[] = [tunnel("t-stray", 25566)];
    const deleted: string[] = [];
    let next = 0;
    let port = 25565;
    const account = await linkedAccount(
      {
        listTunnels: async () => ({ tunnels }),
        createMinecraftTunnel: async (_key, _agentId, _name, at) => {
          const id = `t-${++next}`;
          tunnels.push(tunnel(id, at, `${id}.joinmc.link`));
          return { id };
        },
        deleteTunnel: async (_key, id) => {
          deleted.push(id);
          tunnels.splice(
            tunnels.findIndex((entry) => entry.id === id),
            1,
          );
          return null;
        },
      },
      () => port,
    );
    await account.createServerTunnel("aged");
    port = 25566;
    const fresh = await account.createServerTunnel("aged", { replace: true });
    expect(deleted).toEqual(["t-1"]);
    expect(fresh.tunnel).toMatchObject({ id: "t-2", local_port: 25566, port_matches: true });
    expect(tunnels.map((entry) => entry.id)).toEqual(["t-stray", "t-2"]);
  });

  test("replace goes on when playit already removed the tunnel", async () => {
    const tunnels: PlayitAccountTunnel[] = [];
    let next = 0;
    const account = await linkedAccount({
      listTunnels: async () => ({ tunnels }),
      createMinecraftTunnel: async (_key, _agentId, _name, at) => {
        const id = `t-${++next}`;
        tunnels.push(tunnel(id, at));
        return { id };
      },
      deleteTunnel: async () => {
        throw new PlayitApiFail("TunnelNotFound");
      },
    });
    await account.createServerTunnel("aged");
    expect((await account.createServerTunnel("aged", { replace: true })).tunnel?.id).toBe("t-2");
  });

  test("a pasted key leaves tunnels to playit.gg", async () => {
    const dir = stateDir();
    const { manager } = fakeTunnel(dir);
    savePlayitSecretKey(dir, KEY);
    const account = createPlayitAccount({
      stateDir: dir,
      api: {} as PlayitApi,
      tunnel: manager,
      resolveServer: () => ({ name: "Aged", port: 25565 }),
    });
    expect(await account.getServerTunnel("aged")).toEqual({ managed: false, tunnel: null });
    await expect(account.createServerTunnel("aged")).rejects.toBeInstanceOf(ProtocolError);
  });
});

describe("helpers", () => {
  test("tunnel names are short ASCII", () => {
    expect(tunnelName("Aged 🌿")).toBe("Tegra Aged");
    expect(tunnelName("Ação")).toBe("Tegra Acao");
    expect(tunnelName("x".repeat(80)).length).toBeLessThanOrEqual(32);
  });

  test("connect address prefers a domain, then the automatic name, then an IP", () => {
    expect(
      pickConnectAddress([
        { type: "ip4", value: { address: "1.2.3.4", default_port: 1234 } },
        { type: "auto", value: { address: "fun-cat.gl.joinmc.link" } },
      ]),
    ).toBe("fun-cat.gl.joinmc.link");
    expect(
      pickConnectAddress([{ type: "ip4", value: { address: "1.2.3.4", default_port: 1234 } }]),
    ).toBe("1.2.3.4:1234");
    expect(pickConnectAddress([])).toBeNull();
  });
});
