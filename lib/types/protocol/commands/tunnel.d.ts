import { z } from "zod";
import { type CommandRegistry } from "../registry";
export declare const PLAYIT_SECRET_KEY_REGEX: RegExp;
export declare const playitSecretKeySchema: z.ZodString;
export declare const tunnelPlayitSetKeyBodySchema: z.ZodObject<{
    secret_key: z.ZodString;
}, z.core.$strict>;
export type TunnelPlayitSetKeyBody = z.infer<typeof tunnelPlayitSetKeyBodySchema>;
export declare const tunnelPlayitSetKeyCommand: import("..").CommandDefinition<"tunnel.playit.set_key", {
    secret_key: string;
}>;
export declare const tunnelPlayitStartCommand: import("..").CommandDefinition<"tunnel.playit.start", Record<string, never>>;
export declare const tunnelPlayitStopCommand: import("..").CommandDefinition<"tunnel.playit.stop", Record<string, never>>;
export declare const tunnelPlayitStatusCommand: import("..").CommandDefinition<"tunnel.playit.status", Record<string, never>>;
/** Links the agent to playit.gg through the browser, without copying a key: tegrad gets a self-managed agent. */
export declare const tunnelPlayitClaimBeginCommand: import("..").CommandDefinition<"tunnel.playit.claim.begin", Record<string, never>>;
export declare const tunnelPlayitClaimStatusCommand: import("..").CommandDefinition<"tunnel.playit.claim.status", Record<string, never>>;
export declare const tunnelPlayitClaimCancelCommand: import("..").CommandDefinition<"tunnel.playit.claim.cancel", Record<string, never>>;
export declare const serverTunnelBodySchema: z.ZodObject<{
    server_id: z.ZodString;
}, z.core.$strict>;
export declare const serverTunnelCreateBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    replace: z.ZodOptional<z.ZodBoolean>;
}, z.core.$strict>;
/** The server's playit tunnel and its public address, when the agent manages its own tunnels. */
export declare const serverTunnelGetCommand: import("..").CommandDefinition<"server.tunnel.get", {
    server_id: string;
}>;
/** Creates the server's Minecraft Java tunnel on playit (or points it at the server's current port). */
export declare const serverTunnelCreateCommand: import("..").CommandDefinition<"server.tunnel.create", {
    server_id: string;
    replace?: boolean | undefined;
}>;
export declare const TUNNEL_COMMANDS: readonly [import("..").CommandDefinition<"tunnel.playit.set_key", {
    secret_key: string;
}>, import("..").CommandDefinition<"tunnel.playit.start", Record<string, never>>, import("..").CommandDefinition<"tunnel.playit.stop", Record<string, never>>, import("..").CommandDefinition<"tunnel.playit.status", Record<string, never>>, import("..").CommandDefinition<"tunnel.playit.claim.begin", Record<string, never>>, import("..").CommandDefinition<"tunnel.playit.claim.status", Record<string, never>>, import("..").CommandDefinition<"tunnel.playit.claim.cancel", Record<string, never>>, import("..").CommandDefinition<"server.tunnel.get", {
    server_id: string;
}>, import("..").CommandDefinition<"server.tunnel.create", {
    server_id: string;
    replace?: boolean | undefined;
}>];
export declare function registerTunnelCommands(registry: CommandRegistry): CommandRegistry;
