// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { z } from "zod";
import { type CommandRegistry, defineCommand } from "../registry";
import { serverIdSchema } from "./server";

export const PLAYIT_SECRET_KEY_REGEX = /^[0-9a-fA-F]{16,256}$/;

export const playitSecretKeySchema = z
  .string()
  .trim()
  .regex(PLAYIT_SECRET_KEY_REGEX, "secret_key must be a 16-256 character hexadecimal string")
  .refine((value) => value.length % 2 === 0, {
    message: "secret_key must have an even number of hexadecimal characters",
  });

export const tunnelPlayitSetKeyBodySchema = z
  .object({
    secret_key: playitSecretKeySchema,
  })
  .strict();

export type TunnelPlayitSetKeyBody = z.infer<typeof tunnelPlayitSetKeyBodySchema>;

export const tunnelPlayitSetKeyCommand = defineCommand({
  type: "tunnel.playit.set_key",
  level: "sudo",
  minRole: "admin",
  body: tunnelPlayitSetKeyBodySchema,
});

export const tunnelPlayitStartCommand = defineCommand({
  type: "tunnel.playit.start",
  level: "session",
  minRole: "admin",
  body: z.object({}).strict(),
});

export const tunnelPlayitStopCommand = defineCommand({
  type: "tunnel.playit.stop",
  level: "session",
  minRole: "admin",
  body: z.object({}).strict(),
});

export const tunnelPlayitStatusCommand = defineCommand({
  type: "tunnel.playit.status",
  level: "session",
  minRole: "viewer",
  body: z.object({}).strict(),
});

/** Links the agent to playit.gg through the browser, without copying a key: tegrad gets a self-managed agent. */
export const tunnelPlayitClaimBeginCommand = defineCommand({
  type: "tunnel.playit.claim.begin",
  level: "sudo",
  minRole: "admin",
  body: z.object({}).strict(),
});

export const tunnelPlayitClaimStatusCommand = defineCommand({
  type: "tunnel.playit.claim.status",
  level: "session",
  minRole: "admin",
  body: z.object({}).strict(),
});

export const tunnelPlayitClaimCancelCommand = defineCommand({
  type: "tunnel.playit.claim.cancel",
  level: "session",
  minRole: "admin",
  body: z.object({}).strict(),
});

export const serverTunnelBodySchema = z.object({ server_id: serverIdSchema }).strict();

export const serverTunnelCreateBodySchema = z
  .object({
    server_id: serverIdSchema,
    /** Drop the server's current tunnel and make a fresh one (new address) on its current port. */
    replace: z.boolean().optional(),
  })
  .strict();

/** The server's playit tunnel and its public address, when the agent manages its own tunnels. */
export const serverTunnelGetCommand = defineCommand({
  type: "server.tunnel.get",
  level: "session",
  minRole: "viewer",
  body: serverTunnelBodySchema,
});

/** Creates the server's Minecraft Java tunnel on playit (or points it at the server's current port). */
export const serverTunnelCreateCommand = defineCommand({
  type: "server.tunnel.create",
  level: "session",
  minRole: "admin",
  body: serverTunnelCreateBodySchema,
});

export const TUNNEL_COMMANDS = [
  tunnelPlayitSetKeyCommand,
  tunnelPlayitStartCommand,
  tunnelPlayitStopCommand,
  tunnelPlayitStatusCommand,
  tunnelPlayitClaimBeginCommand,
  tunnelPlayitClaimStatusCommand,
  tunnelPlayitClaimCancelCommand,
  serverTunnelGetCommand,
  serverTunnelCreateCommand,
] as const;

export function registerTunnelCommands(registry: CommandRegistry): CommandRegistry {
  return registry.registerAll(TUNNEL_COMMANDS);
}
