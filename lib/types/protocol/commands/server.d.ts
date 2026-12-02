import { z } from "zod";
import { type CommandRegistry } from "../registry";
export declare const SERVER_ID_REGEX: RegExp;
export declare const DEFAULT_SERVER_PORT = 25565;
export declare const MAX_CONSOLE_LINE_LENGTH = 1024;
export declare const MIN_SERVER_MEMORY_MB = 512;
export declare const MAX_SERVER_MEMORY_MB = 1048576;
export declare const MAX_JVM_ARGS = 64;
export declare const serverIdSchema: z.ZodString;
export declare const serverLoaderSchema: z.ZodEnum<{
    fabric: "fabric";
    forge: "forge";
    neoforge: "neoforge";
    quilt: "quilt";
    vanilla: "vanilla";
}>;
export type ServerLoader = z.infer<typeof serverLoaderSchema>;
export declare const serverPortSchema: z.ZodNumber;
/**
 * What a server does when the machine boots: always start, stay off, or come back the way
 * it was (running if it was running when the machine went down).
 */
export declare const serverStartOnBootSchema: z.ZodEnum<{
    off: "off";
    on: "on";
    previous: "previous";
}>;
export type ServerStartOnBoot = z.infer<typeof serverStartOnBootSchema>;
export declare const DEFAULT_START_ON_BOOT: ServerStartOnBoot;
export declare const serverMemoryMbSchema: z.ZodNumber;
export declare const consoleLineSchema: z.ZodString;
/** Longest text a sleep setting may carry, in UTF-16 code units. */
export declare const SLEEP_TEXT_MAX_LENGTH = 256;
/** Longest idle timeout a server may be given, in minutes (one day). */
export declare const SLEEP_AUTO_STOP_MAX_MINUTES = 1440;
export declare const WAKE_ON_JOIN_MODES: readonly ["off", "anyone", "whitelist"];
export declare const wakeOnJoinSchema: z.ZodEnum<{
    anyone: "anyone";
    off: "off";
    whitelist: "whitelist";
}>;
export type WakeOnJoin = z.infer<typeof wakeOnJoinSchema>;
/**
 * Sleep mode of one server: when it turns itself off and how it reacts to someone
 * trying to join while it is off. Absent means sleep mode is not configured.
 */
export declare const serverSleepSettingsSchema: z.ZodObject<{
    auto_stop_minutes: z.ZodNullable<z.ZodNumber>;
    wake_on_join: z.ZodEnum<{
        anyone: "anyone";
        off: "off";
        whitelist: "whitelist";
    }>;
    sleeping_motd: z.ZodString;
    wake_kick_message: z.ZodPipe<z.ZodString, z.ZodString>;
    wake_denied_message: z.ZodPipe<z.ZodString, z.ZodString>;
    wake_blocked_message: z.ZodPipe<z.ZodString, z.ZodString>;
}, z.core.$strict>;
export type ServerSleepSettings = z.infer<typeof serverSleepSettingsSchema>;
export declare const SLEEP_ERROR_CODES: readonly ["port_in_use", "port_shared", "start_failed", "wake_limited"];
export declare const sleepErrorCodeSchema: z.ZodEnum<{
    port_in_use: "port_in_use";
    port_shared: "port_shared";
    start_failed: "start_failed";
    wake_limited: "wake_limited";
}>;
export type SleepErrorCode = z.infer<typeof sleepErrorCodeSchema>;
export declare const minecraftVersionSchema: z.ZodString;
export declare const loaderVersionSchema: z.ZodString;
export declare const serverCreateBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    name: z.ZodString;
    minecraft_version: z.ZodString;
    loader: z.ZodEnum<{
        fabric: "fabric";
        forge: "forge";
        neoforge: "neoforge";
        quilt: "quilt";
        vanilla: "vanilla";
    }>;
    loader_version: z.ZodOptional<z.ZodString>;
    memory_mb: z.ZodNumber;
    jvm_args: z.ZodOptional<z.ZodArray<z.ZodString>>;
    port: z.ZodOptional<z.ZodNumber>;
    eula_accepted: z.ZodBoolean;
}, z.core.$strict>;
export declare const serverChangeRuntimeBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    minecraft_version: z.ZodString;
    loader: z.ZodEnum<{
        fabric: "fabric";
        forge: "forge";
        neoforge: "neoforge";
        quilt: "quilt";
        vanilla: "vanilla";
    }>;
    loader_version: z.ZodOptional<z.ZodString>;
    backup_before: z.ZodOptional<z.ZodBoolean>;
}, z.core.$strict>;
export declare const serverUpdateSettingsBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    memory_mb: z.ZodOptional<z.ZodNumber>;
    jvm_args: z.ZodOptional<z.ZodArray<z.ZodString>>;
    port: z.ZodOptional<z.ZodNumber>;
    start_on_boot: z.ZodOptional<z.ZodEnum<{
        off: "off";
        on: "on";
        previous: "previous";
    }>>;
    eula_accepted: z.ZodOptional<z.ZodBoolean>;
    sleep: z.ZodOptional<z.ZodObject<{
        auto_stop_minutes: z.ZodNullable<z.ZodNumber>;
        wake_on_join: z.ZodEnum<{
            anyone: "anyone";
            off: "off";
            whitelist: "whitelist";
        }>;
        sleeping_motd: z.ZodString;
        wake_kick_message: z.ZodPipe<z.ZodString, z.ZodString>;
        wake_denied_message: z.ZodPipe<z.ZodString, z.ZodString>;
        wake_blocked_message: z.ZodPipe<z.ZodString, z.ZodString>;
    }, z.core.$strict>>;
}, z.core.$strict>;
export declare const serverConsoleSendBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    line: z.ZodString;
}, z.core.$strict>;
export declare const serverConsoleSubscribeBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    from_offset: z.ZodOptional<z.ZodNumber>;
    tail_lines: z.ZodOptional<z.ZodNumber>;
}, z.core.$strict>;
export declare const serverConsoleHistoryBodySchema: z.ZodObject<{
    server_id: z.ZodString;
    before_offset: z.ZodNumber;
    max_lines: z.ZodNumber;
}, z.core.$strict>;
export declare const serverStatsBodySchema: z.ZodObject<{
    server_id: z.ZodString;
}, z.core.$strict>;
export declare const serverStatsResultSchema: z.ZodObject<{
    server_id: z.ZodString;
    running: z.ZodBoolean;
    memory_used_mb: z.ZodNumber;
    memory_limit_mb: z.ZodNumber;
    cpu_percent: z.ZodNumber;
    cpu_count: z.ZodNumber;
    uptime_seconds: z.ZodNumber;
}, z.core.$strict>;
export type ServerCreateBody = z.infer<typeof serverCreateBodySchema>;
export type ServerChangeRuntimeBody = z.infer<typeof serverChangeRuntimeBodySchema>;
export type ServerUpdateSettingsBody = z.infer<typeof serverUpdateSettingsBodySchema>;
export type ServerConsoleSendBody = z.infer<typeof serverConsoleSendBodySchema>;
export type ServerConsoleSubscribeBody = z.infer<typeof serverConsoleSubscribeBodySchema>;
export type ServerStatsBody = z.infer<typeof serverStatsBodySchema>;
export type ServerStatsResult = z.infer<typeof serverStatsResultSchema>;
export declare const serverCreateCommand: import("..").CommandDefinition<"server.create", {
    server_id: string;
    name: string;
    minecraft_version: string;
    loader: "fabric" | "forge" | "neoforge" | "quilt" | "vanilla";
    loader_version?: string | undefined;
    memory_mb: number;
    jvm_args?: string[] | undefined;
    port?: number | undefined;
    eula_accepted: boolean;
}>;
export declare const serverChangeRuntimeCommand: import("..").CommandDefinition<"server.change_runtime", {
    server_id: string;
    minecraft_version: string;
    loader: "fabric" | "forge" | "neoforge" | "quilt" | "vanilla";
    loader_version?: string | undefined;
    backup_before?: boolean | undefined;
}>;
export declare const serverRestartCommand: import("..").CommandDefinition<"server.restart", {
    server_id: string;
}>;
export declare const serverStatusCommand: import("..").CommandDefinition<"server.status", {
    server_id: string;
}>;
export declare const serverStatsCommand: import("..").CommandDefinition<"server.stats", {
    server_id: string;
}>;
export declare const serverListCommand: import("..").CommandDefinition<"server.list", Record<string, never>>;
export declare const serverUpdateSettingsCommand: import("..").CommandDefinition<"server.update_settings", {
    server_id: string;
    memory_mb?: number | undefined;
    jvm_args?: string[] | undefined;
    port?: number | undefined;
    start_on_boot?: "off" | "on" | "previous" | undefined;
    eula_accepted?: boolean | undefined;
    sleep?: {
        auto_stop_minutes: number | null;
        wake_on_join: "anyone" | "off" | "whitelist";
        sleeping_motd: string;
        wake_kick_message: string;
        wake_denied_message: string;
        wake_blocked_message: string;
    } | undefined;
}>;
export declare const serverConsoleSendCommand: import("..").CommandDefinition<"server.console.send", {
    server_id: string;
    line: string;
}>;
export declare const serverConsoleSubscribeCommand: import("..").CommandDefinition<"server.console.subscribe", {
    server_id: string;
    from_offset?: number | undefined;
    tail_lines?: number | undefined;
}>;
/** Lines that come before an offset, so the console can load older output while scrolling up. */
export declare const serverConsoleHistoryCommand: import("..").CommandDefinition<"server.console.history", {
    server_id: string;
    before_offset: number;
    max_lines: number;
}>;
export declare const serverConsoleUnsubscribeCommand: import("..").CommandDefinition<"server.console.unsubscribe", {
    server_id: string;
}>;
export declare const SERVER_COMMANDS: readonly [import("..").CommandDefinition<"server.create", {
    server_id: string;
    name: string;
    minecraft_version: string;
    loader: "fabric" | "forge" | "neoforge" | "quilt" | "vanilla";
    loader_version?: string | undefined;
    memory_mb: number;
    jvm_args?: string[] | undefined;
    port?: number | undefined;
    eula_accepted: boolean;
}>, import("..").CommandDefinition<"server.change_runtime", {
    server_id: string;
    minecraft_version: string;
    loader: "fabric" | "forge" | "neoforge" | "quilt" | "vanilla";
    loader_version?: string | undefined;
    backup_before?: boolean | undefined;
}>, import("..").CommandDefinition<"server.restart", {
    server_id: string;
}>, import("..").CommandDefinition<"server.status", {
    server_id: string;
}>, import("..").CommandDefinition<"server.stats", {
    server_id: string;
}>, import("..").CommandDefinition<"server.list", Record<string, never>>, import("..").CommandDefinition<"server.update_settings", {
    server_id: string;
    memory_mb?: number | undefined;
    jvm_args?: string[] | undefined;
    port?: number | undefined;
    start_on_boot?: "off" | "on" | "previous" | undefined;
    eula_accepted?: boolean | undefined;
    sleep?: {
        auto_stop_minutes: number | null;
        wake_on_join: "anyone" | "off" | "whitelist";
        sleeping_motd: string;
        wake_kick_message: string;
        wake_denied_message: string;
        wake_blocked_message: string;
    } | undefined;
}>, import("..").CommandDefinition<"server.console.send", {
    server_id: string;
    line: string;
}>, import("..").CommandDefinition<"server.console.subscribe", {
    server_id: string;
    from_offset?: number | undefined;
    tail_lines?: number | undefined;
}>, import("..").CommandDefinition<"server.console.unsubscribe", {
    server_id: string;
}>, import("..").CommandDefinition<"server.console.history", {
    server_id: string;
    before_offset: number;
    max_lines: number;
}>];
export declare function registerServerCommands(registry: CommandRegistry): CommandRegistry;
