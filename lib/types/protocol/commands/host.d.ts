import { z } from "zod";
import { type CommandRegistry } from "../registry";
export declare const hostInfoBodySchema: z.ZodObject<{}, z.core.$strict>;
export type HostInfoBody = z.infer<typeof hostInfoBodySchema>;
/** Capabilities this agent build announces in `host.info`, so clients can adapt. */
export declare const AGENT_FEATURES: readonly ["grant_commands", "status_players", "audit", "sleep_mode", "agent_update"];
export declare const hostInfoResultSchema: z.ZodObject<{
    memory_total_mb: z.ZodNumber;
    memory_available_mb: z.ZodNumber;
    cpu_count: z.ZodNumber;
    reserved_memory_mb: z.ZodNumber;
    addresses: z.ZodOptional<z.ZodArray<z.ZodString>>;
    features: z.ZodOptional<z.ZodArray<z.ZodString>>;
}, z.core.$strip>;
export type HostInfoResult = z.infer<typeof hostInfoResultSchema>;
export declare const hostInfoCommand: import("..").CommandDefinition<"host.info", Record<string, never>>;
export declare const HOST_COMMANDS: readonly [import("..").CommandDefinition<"host.info", Record<string, never>>];
export declare function registerHostCommands(registry: CommandRegistry): CommandRegistry;
