// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { ProtocolError } from "../protocol";
import type { TunnelFetchLike } from "./binary";

/**
 * A small client for the playit.gg control API, the one the official agent talks to
 * (see packages/api_client in playit-cloud/playit-agent). Every call is a JSON POST that
 * answers `{status: "success" | "fail" | "error", data}`.
 */
export const PLAYIT_API_BASE = "https://api.playit.gg";
export const PLAYIT_CLAIM_URL_BASE = "https://playit.gg/claim/";
const DEFAULT_TIMEOUT_MS = 15_000;

export type PlayitClaimAgentType = "assignable" | "self-managed";
export type PlayitClaimSetupState =
  | "WaitingForUserVisit"
  | "WaitingForUser"
  | "UserAccepted"
  | "UserRejected";

export interface PlayitAgentTunnelAttr {
  readonly name: string;
  readonly value: string;
}

export interface PlayitConnectAddress {
  readonly type: string;
  readonly value: {
    readonly address?: string;
    readonly default_port?: number;
    readonly domain?: string;
  };
}

export interface PlayitAccountTunnel {
  readonly id: string;
  readonly name: string | null;
  readonly user_enabled: boolean;
  readonly offline_reasons: readonly string[] | null;
  readonly tunnel_type: string | null;
  readonly origin:
    | {
        readonly type: "agent";
        readonly details: {
          readonly agent_id: string;
          readonly config_data: { readonly fields: readonly PlayitAgentTunnelAttr[] };
        };
      }
    | { readonly type: "not-set"; readonly details: unknown };
  readonly connect_addresses: readonly PlayitConnectAddress[];
  /** Addresses playit is still trying to hand out, with why one is stuck (a plan limit, say). */
  readonly port_allocation_requests?: readonly { readonly status?: string }[] | null;
}

export interface PlayitApiOptions {
  readonly fetchImpl?: TunnelFetchLike;
  readonly baseUrl?: string;
  readonly timeoutMs?: number;
}

/** A "fail" answer: an expected refusal such as a claim that is not approved yet. */
export class PlayitApiFail extends Error {
  constructor(readonly detail: unknown) {
    super(`playit refused the request: ${JSON.stringify(detail)}`);
    this.name = "PlayitApiFail";
  }
}

export function playitClaimUrl(code: string): string {
  return `${PLAYIT_CLAIM_URL_BASE}${code}`;
}

export function createPlayitApi(options: PlayitApiOptions = {}) {
  const fetchImpl = options.fetchImpl ?? (fetch as unknown as TunnelFetchLike);
  const baseUrl = options.baseUrl ?? PLAYIT_API_BASE;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  async function call<T>(path: string, body: unknown, secretKey?: string): Promise<T> {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (secretKey !== undefined) headers.authorization = `Agent-Key ${secretKey.trim()}`;
    let response: Response;
    try {
      response = await fetchImpl(`${baseUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new ProtocolError("tunnel_api_failed", "Could not reach playit.gg");
    }
    let payload: { status?: string; data?: unknown };
    try {
      payload = (await response.json()) as { status?: string; data?: unknown };
    } catch {
      throw new ProtocolError(
        "tunnel_api_failed",
        `playit.gg answered ${response.status} without JSON`,
      );
    }
    if (payload.status === "success") return payload.data as T;
    if (payload.status === "fail") throw new PlayitApiFail(payload.data);
    throw new ProtocolError(
      "tunnel_api_failed",
      `playit.gg error: ${JSON.stringify(payload.data ?? response.status)}`,
    );
  }

  return {
    claimSetup: (code: string, agentType: PlayitClaimAgentType, version: string) =>
      call<PlayitClaimSetupState>("/claim/setup", { code, agent_type: agentType, version }),
    claimExchange: (code: string) => call<{ secret_key: string }>("/claim/exchange", { code }),
    listTunnels: (secretKey: string) =>
      call<{ tunnels: PlayitAccountTunnel[] }>("/v1/tunnels/list", {}, secretKey),
    agentRunData: (secretKey: string) =>
      call<{ agent_id: string; permissions?: { is_self_managed?: boolean } }>(
        "/v1/agents/rundata",
        {},
        secretKey,
      ),
    // Same request as playit's own Minecraft plugin (agentkey_schema.ts in
    // playit-cloud/playit-minecraft-plugin): the shared global endpoint works on free accounts.
    createMinecraftTunnel: (secretKey: string, agentId: string, name: string, localPort: number) =>
      call<{ id: string }>(
        "/v1/tunnels/create",
        {
          name,
          protocol: { type: "tunnel-type", details: "minecraft-java" },
          origin: {
            type: "agent",
            data: { agent_id: agentId, config: { fields: localFields(localPort) } },
          },
          endpoint: { type: "region", details: { region: "global", port: null } },
          enabled: true,
          firewall_id: null,
        },
        secretKey,
      ),
    // playit has no /v1 delete; its own clients still call the older path.
    deleteTunnel: (secretKey: string, tunnelId: string) =>
      call<null>("/tunnels/delete", { tunnel_id: tunnelId }, secretKey),
    setTunnelPort: (secretKey: string, tunnelId: string, localPort: number) =>
      call<null>(
        "/v1/tunnels/config",
        { tunnel_id: tunnelId, new_agent_id: null, new_config: { fields: localFields(localPort) } },
        secretKey,
      ),
  };
}

export type PlayitApi = ReturnType<typeof createPlayitApi>;

function localFields(localPort: number): PlayitAgentTunnelAttr[] {
  return [
    { name: "local_ip", value: "127.0.0.1" },
    { name: "local_port", value: String(localPort) },
  ];
}

/** The address players type: a domain first, then the automatic name, then a raw IP. */
export function pickConnectAddress(addresses: readonly PlayitConnectAddress[]): string | null {
  const order = ["domain", "auto", "addr4", "ip4", "addr6", "ip6"];
  for (const type of order) {
    const found = addresses.find((entry) => entry.type === type);
    if (!found) continue;
    if (type === "ip4" || type === "ip6") {
      const port = found.value.default_port;
      return port ? `${found.value.address}:${port}` : (found.value.address ?? null);
    }
    if (found.value.address) return found.value.address;
  }
  return null;
}

export function tunnelLocalPort(tunnel: PlayitAccountTunnel): number | null {
  if (tunnel.origin.type !== "agent") return null;
  const field = tunnel.origin.details.config_data.fields.find((attr) => attr.name === "local_port");
  const port = field ? Number.parseInt(field.value, 10) : Number.NaN;
  return Number.isInteger(port) ? port : null;
}
