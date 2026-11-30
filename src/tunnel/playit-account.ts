// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { Logger } from "../agent/logger";
import { writeFileAtomic } from "../agent/state";
import { ProtocolError } from "../protocol";
import { hasPlayitSecretKey, readPlayitSecretKey } from "./key";
import type { PlayitTunnelManager } from "./playit";
import {
  type PlayitAccountTunnel,
  type PlayitApi,
  PlayitApiFail,
  pickConnectAddress,
  playitClaimUrl,
  tunnelLocalPort,
} from "./playit-api";

/** Written when the key came from a claim, which makes the agent self-managed: it can create its own tunnels. */
export const PLAYIT_ACCOUNT_FILENAME = "playit-account.json";
const CLAIM_DEADLINE_MS = 10 * 60 * 1000;
const CLAIM_POLL_MS = 2_000;
const CLAIM_VERSION_TEXT = "Tegra Agent";

export type PlayitClaimStatus =
  | "waiting"
  | "approved"
  | "rejected"
  | "expired"
  | "failed"
  | "cancelled";

export interface PlayitClaimView {
  readonly code: string;
  readonly url: string;
  readonly status: PlayitClaimStatus;
  readonly error: string | null;
  readonly started_at: number;
}

export interface PlayitServerTunnelView {
  readonly id: string;
  readonly name: string | null;
  readonly address: string | null;
  readonly enabled: boolean;
  readonly offline_reasons: readonly string[];
  /**
   * Why playit has not given the tunnel a public address yet, as playit words it (for example
   * "AccountPortLimitReached"), or null when nothing is holding it back.
   */
  readonly allocation_error: string | null;
  readonly local_port: number | null;
  /** False when the server's port changed after the tunnel was made; creating again fixes it. */
  readonly port_matches: boolean;
}

interface AccountFile {
  readonly v: 1;
  readonly agent_type: "self-managed";
  readonly claimed_at: number;
  /** playit's id for this agent, the one shown on playit.gg. Tunnels are created for it. */
  readonly agent_id?: string;
  /** server_id → playit tunnel id, so renaming a server never loses its tunnel. */
  readonly tunnels: Record<string, string>;
}

export interface PlayitPortMove {
  readonly server_id: string;
  readonly from: number;
  readonly to: number;
}

export interface PlayitAccountOptions {
  readonly stateDir: string;
  readonly api: PlayitApi;
  readonly tunnel: PlayitTunnelManager;
  readonly resolveServer: (serverId: string) => { readonly name: string; readonly port: number };
  /**
   * Gives the server a port no other server uses before its tunnel is made, so two servers never
   * end up behind one address. Returns the servers whose port changed.
   */
  readonly ensureUniquePort?: (serverId: string) => Promise<readonly PlayitPortMove[]>;
  readonly logger?: Logger;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly randomCode?: () => string;
}

export function createPlayitAccount(options: PlayitAccountOptions) {
  const now = options.now ?? (() => Date.now());
  const sleep =
    options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const randomCode = options.randomCode ?? (() => randomBytes(5).toString("hex"));
  const accountPath = join(options.stateDir, PLAYIT_ACCOUNT_FILENAME);

  let claim: { view: PlayitClaimView; run: number } | null = null;
  let claimRun = 0;

  function readAccount(): AccountFile | null {
    if (!existsSync(accountPath)) return null;
    try {
      const parsed = JSON.parse(readFileSync(accountPath, "utf8")) as AccountFile;
      return parsed.agent_type === "self-managed"
        ? { ...parsed, tunnels: parsed.tunnels ?? {} }
        : null;
    } catch {
      return null;
    }
  }

  function writeAccount(account: AccountFile): void {
    writeFileAtomic(accountPath, `${JSON.stringify(account, null, 2)}\n`, {
      mode: 0o600,
      dirMode: 0o700,
    });
  }

  /** A key pasted by hand may belong to any kind of agent, so tunnels go back to being made on playit.gg. */
  function forgetAccount(): void {
    rmSync(accountPath, { force: true });
  }

  function isManaged(): boolean {
    return readAccount() !== null && hasPlayitSecretKey(options.stateDir);
  }

  function setClaim(run: number, patch: Partial<PlayitClaimView>): void {
    if (claim === null || claim.run !== run) return;
    claim = { run, view: { ...claim.view, ...patch } };
  }

  async function runClaim(run: number, code: string): Promise<void> {
    const deadline = now() + CLAIM_DEADLINE_MS;
    const active = () => claim !== null && claim.run === run && claim.view.status === "waiting";
    try {
      // 1. Wait for the user to approve the program on playit.gg.
      for (;;) {
        if (!active()) return;
        if (now() > deadline) return setClaim(run, { status: "expired" });
        let state: string;
        try {
          state = await options.api.claimSetup(code, "self-managed", CLAIM_VERSION_TEXT);
        } catch (error) {
          if (error instanceof PlayitApiFail) {
            const detail = String(error.detail);
            return setClaim(run, {
              status: detail === "CodeExpired" ? "expired" : "failed",
              error: detail,
            });
          }
          throw error;
        }
        if (state === "UserAccepted") break;
        if (state === "UserRejected") return setClaim(run, { status: "rejected" });
        await sleep(CLAIM_POLL_MS);
      }
      // 2. Trade the approved code for the agent's secret key.
      let secretKey: string | null = null;
      while (secretKey === null) {
        if (!active()) return;
        if (now() > deadline) return setClaim(run, { status: "expired" });
        try {
          secretKey = (await options.api.claimExchange(code)).secret_key;
        } catch (error) {
          if (!(error instanceof PlayitApiFail)) throw error;
          const detail = String(error.detail);
          if (detail === "UserRejected") return setClaim(run, { status: "rejected" });
          if (detail === "CodeExpired" || detail === "CodeNotFound")
            return setClaim(run, { status: "expired", error: detail });
          await sleep(CLAIM_POLL_MS);
        }
      }
      if (!active()) return;
      options.tunnel.setKey(secretKey);
      writeAccount({ v: 1, agent_type: "self-managed", claimed_at: now(), tunnels: {} });
      await learnAgentId(secretKey).catch(() => null);
      setClaim(run, { status: "approved" });
      options.logger?.info("Linked the playit agent through a claim");
      await options.tunnel.apply();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      options.logger?.warn("playit claim failed", { error: message });
      setClaim(run, { status: "failed", error: message });
    }
  }

  function beginClaim(): PlayitClaimView {
    const run = ++claimRun;
    const code = randomCode();
    claim = {
      run,
      view: { code, url: playitClaimUrl(code), status: "waiting", error: null, started_at: now() },
    };
    void runClaim(run, code);
    return claim.view;
  }

  function cancelClaim(): PlayitClaimView | null {
    if (claim !== null && claim.view.status === "waiting") {
      claim = { ...claim, view: { ...claim.view, status: "cancelled" } };
    }
    return claim?.view ?? null;
  }

  function requireManaged(): { account: AccountFile; key: string } {
    const account = readAccount();
    if (account === null || !hasPlayitSecretKey(options.stateDir)) {
      throw new ProtocolError(
        "tunnel_not_managed",
        "This agent was linked with a pasted key; create the tunnel on playit.gg",
      );
    }
    return { account, key: readPlayitSecretKey(options.stateDir) };
  }

  /** playit's id for the agent, asked once and kept in the account file. */
  async function learnAgentId(key: string): Promise<string> {
    const account = readAccount();
    if (account?.agent_id) return account.agent_id;
    const { agent_id } = await options.api.agentRunData(key);
    if (account !== null) writeAccount({ ...account, agent_id });
    return agent_id;
  }

  function toView(tunnel: PlayitAccountTunnel, serverPort: number): PlayitServerTunnelView {
    const localPort = tunnelLocalPort(tunnel);
    return {
      id: tunnel.id,
      name: tunnel.name,
      address: pickConnectAddress(tunnel.connect_addresses ?? []),
      enabled: tunnel.user_enabled,
      offline_reasons: tunnel.offline_reasons ?? [],
      allocation_error: allocationError(tunnel),
      local_port: localPort,
      port_matches: localPort === serverPort,
    };
  }

  /**
   * The server a tunnel belongs to: the first one that recorded it. A tunnel is never
   * shared, so a later server pointing at the same id (an older bug) counts as having none.
   */
  function ownerOf(account: AccountFile, tunnelId: string): string | undefined {
    return Object.entries(account.tunnels).find(([, id]) => id === tunnelId)?.[0];
  }

  async function findServerTunnel(key: string, account: AccountFile, serverId: string) {
    const tunnelId = account.tunnels[serverId];
    if (tunnelId === undefined || ownerOf(account, tunnelId) !== serverId) return null;
    const { tunnels } = await options.api.listTunnels(key);
    return tunnels.find((tunnel) => tunnel.id === tunnelId) ?? null;
  }

  /**
   * A Minecraft tunnel of this agent aimed at the port that no other server owns, made
   * earlier or by hand. Servers often share a port (only one runs at a time), and each
   * still gets its own tunnel.
   */
  async function findTunnelOnPort(key: string, account: AccountFile, port: number) {
    const { tunnels } = await options.api.listTunnels(key);
    return (
      tunnels.find(
        (tunnel) =>
          tunnel.tunnel_type === "minecraft-java" &&
          tunnelLocalPort(tunnel) === port &&
          ownerOf(account, tunnel.id) === undefined,
      ) ?? null
    );
  }

  async function getServerTunnel(serverId: string) {
    const server = options.resolveServer(serverId);
    if (!isManaged()) return { managed: false, tunnel: null };
    const { account, key } = requireManaged();
    if (!account.agent_id) await learnAgentId(key).catch(() => null);
    const found = await findServerTunnel(key, account, serverId);
    return { managed: true, tunnel: found ? toView(found, server.port) : null };
  }

  async function createServerTunnel(serverId: string, opts: { replace?: boolean } = {}) {
    const managed = requireManaged();
    const portMoves = (await options.ensureUniquePort?.(serverId)) ?? [];
    const server = options.resolveServer(serverId);
    const { key } = managed;
    let account = managed.account;
    let existing = await findServerTunnel(key, account, serverId);
    if (opts.replace === true) {
      if (existing !== null) {
        try {
          await options.api.deleteTunnel(key, existing.id);
        } catch (error) {
          // Already gone on playit.gg is what we wanted anyway.
          if (!(error instanceof PlayitApiFail && String(error.detail) === "TunnelNotFound")) {
            throw error instanceof PlayitApiFail
              ? new ProtocolError(
                  "tunnel_api_failed",
                  `playit refused to remove the tunnel: ${String(error.detail)}`,
                )
              : error;
          }
        }
      }
      const { [serverId]: _dropped, ...rest } = account.tunnels;
      account = { ...account, tunnels: rest };
      writeAccount(account);
      existing = null;
    }
    if (existing !== null) {
      if (tunnelLocalPort(existing) !== server.port) {
        await options.api.setTunnelPort(key, existing.id, server.port);
      }
    } else {
      const adopted =
        opts.replace === true ? null : await findTunnelOnPort(key, account, server.port);
      if (adopted !== null) {
        writeAccount({ ...account, tunnels: { ...account.tunnels, [serverId]: adopted.id } });
        await followMovedServers(key, serverId, portMoves);
        return { ...(await getServerTunnel(serverId)), port_moves: portMoves };
      }
      const agentId = await learnAgentId(key);
      let created: { id: string };
      try {
        created = await options.api.createMinecraftTunnel(
          key,
          agentId,
          tunnelName(server.name),
          server.port,
        );
      } catch (error) {
        if (error instanceof PlayitApiFail) {
          throw new ProtocolError(
            "tunnel_api_failed",
            `playit refused the tunnel: ${String(error.detail)}`,
          );
        }
        throw error;
      }
      const latest = readAccount() ?? account;
      writeAccount({ ...latest, tunnels: { ...latest.tunnels, [serverId]: created.id } });
    }
    await followMovedServers(key, serverId, portMoves);
    return { ...(await getServerTunnel(serverId)), port_moves: portMoves };
  }

  /** Other servers that moved to a port of their own keep their tunnels working. */
  async function followMovedServers(
    key: string,
    serverId: string,
    moves: readonly PlayitPortMove[],
  ): Promise<void> {
    const account = readAccount();
    if (account === null) return;
    for (const move of moves) {
      if (move.server_id === serverId) continue;
      const tunnelId = account.tunnels[move.server_id];
      if (tunnelId === undefined || ownerOf(account, tunnelId) !== move.server_id) continue;
      try {
        await options.api.setTunnelPort(key, tunnelId, move.to);
      } catch (error) {
        options.logger?.warn("Could not point a moved server's tunnel at its new port", {
          serverId: move.server_id,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  function keyHint(): string | null {
    if (!hasPlayitSecretKey(options.stateDir)) return null;
    return readPlayitSecretKey(options.stateDir).slice(-4);
  }

  /** Last characters of playit's agent id, matching what playit.gg shows. */
  function agentIdHint(): string | null {
    const id = readAccount()?.agent_id;
    return id ? id.slice(-4) : null;
  }

  return {
    agentIdHint,
    beginClaim,
    cancelClaim,
    claimView: () => claim?.view ?? null,
    isManaged,
    keyHint,
    forgetAccount,
    getServerTunnel,
    createServerTunnel,
  };
}

export type PlayitAccount = ReturnType<typeof createPlayitAccount>;

/** playit only takes short ASCII names. */
/** playit's reason for holding back the public address, from the tunnel's pending requests. */
function allocationError(tunnel: PlayitAccountTunnel): string | null {
  for (const request of tunnel.port_allocation_requests ?? []) {
    if (typeof request.status === "string" && request.status !== "Pending") return request.status;
  }
  return null;
}

export function tunnelName(serverName: string): string {
  const ascii = serverName
    .normalize("NFKD")
    .replace(/[^\x20-\x7e]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  return `Tegra ${ascii || "server"}`.slice(0, 32).trim();
}
