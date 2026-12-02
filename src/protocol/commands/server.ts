// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { z } from "zod";
import { type CommandRegistry, defineCommand } from "../registry";

export const SERVER_ID_REGEX = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const DEFAULT_SERVER_PORT = 25565;
export const MAX_CONSOLE_LINE_LENGTH = 1024;
export const MIN_SERVER_MEMORY_MB = 512;
export const MAX_SERVER_MEMORY_MB = 1_048_576;
export const MAX_JVM_ARGS = 64;

export const serverIdSchema = z
  .string()
  .regex(SERVER_ID_REGEX, "server_id must match ^[a-z0-9][a-z0-9-]{0,62}$");

export const serverLoaderSchema = z.enum(["vanilla", "fabric", "forge", "neoforge", "quilt"]);
export type ServerLoader = z.infer<typeof serverLoaderSchema>;

export const serverPortSchema = z.number().int().min(1024).max(65535);

/**
 * What a server does when the machine boots: always start, stay off, or come back the way
 * it was (running if it was running when the machine went down).
 */
export const serverStartOnBootSchema = z.enum(["on", "off", "previous"]);
export type ServerStartOnBoot = z.infer<typeof serverStartOnBootSchema>;
export const DEFAULT_START_ON_BOOT: ServerStartOnBoot = "previous";
export const serverMemoryMbSchema = z
  .number()
  .int()
  .min(MIN_SERVER_MEMORY_MB)
  .max(MAX_SERVER_MEMORY_MB);

export const consoleLineSchema = z
  .string()
  .min(1)
  .max(MAX_CONSOLE_LINE_LENGTH)
  .refine((value) => !/[\r\n\0]/.test(value), {
    message: "Console line must not contain newline, carriage return, or NUL characters",
  });

/** Longest text a sleep setting may carry, in UTF-16 code units. */
export const SLEEP_TEXT_MAX_LENGTH = 256;
/** Longest idle timeout a server may be given, in minutes (one day). */
export const SLEEP_AUTO_STOP_MAX_MINUTES = 1440;
export const WAKE_ON_JOIN_MODES = ["off", "anyone", "whitelist"] as const;
export const wakeOnJoinSchema = z.enum(WAKE_ON_JOIN_MODES);
export type WakeOnJoin = z.infer<typeof wakeOnJoinSchema>;

const sleepTextSchema = z
  .string()
  .max(SLEEP_TEXT_MAX_LENGTH)
  .refine((value) => !value.includes("\0"), { message: "Text must not contain NUL" });

const requiredSleepTextSchema = sleepTextSchema.pipe(z.string().min(1));

/**
 * Sleep mode of one server: when it turns itself off and how it reacts to someone
 * trying to join while it is off. Absent means sleep mode is not configured.
 */
export const serverSleepSettingsSchema = z
  .object({
    /** Minutes without players before the server stops; null turns the idle stop off. */
    auto_stop_minutes: z.number().int().min(1).max(SLEEP_AUTO_STOP_MAX_MINUTES).nullable(),
    wake_on_join: wakeOnJoinSchema,
    /** What the status list shows while the server sleeps; may be empty. */
    sleeping_motd: sleepTextSchema,
    wake_kick_message: requiredSleepTextSchema,
    wake_denied_message: requiredSleepTextSchema,
    wake_blocked_message: requiredSleepTextSchema,
  })
  .strict();
export type ServerSleepSettings = z.infer<typeof serverSleepSettingsSchema>;

export const SLEEP_ERROR_CODES = [
  "port_in_use",
  "port_shared",
  "start_failed",
  "wake_limited",
] as const;
export const sleepErrorCodeSchema = z.enum(SLEEP_ERROR_CODES);
export type SleepErrorCode = z.infer<typeof sleepErrorCodeSchema>;

const strictServerIdBodySchema = z
  .object({
    server_id: serverIdSchema,
  })
  .strict();

export const minecraftVersionSchema = z.string().min(1).max(64);
export const loaderVersionSchema = z.string().min(1).max(64);

export const serverCreateBodySchema = z
  .object({
    server_id: serverIdSchema,
    name: z.string().trim().min(1).max(128),
    minecraft_version: minecraftVersionSchema,
    loader: serverLoaderSchema,
    loader_version: loaderVersionSchema.optional(),
    memory_mb: serverMemoryMbSchema,
    jvm_args: z.array(z.string()).max(MAX_JVM_ARGS).optional(),
    port: serverPortSchema.optional(),
    eula_accepted: z.boolean(),
  })
  .strict();

export const serverChangeRuntimeBodySchema = z
  .object({
    server_id: serverIdSchema,
    minecraft_version: minecraftVersionSchema,
    loader: serverLoaderSchema,
    loader_version: loaderVersionSchema.optional(),
    backup_before: z.boolean().optional(),
  })
  .strict();

export const serverUpdateSettingsBodySchema = z
  .object({
    server_id: serverIdSchema,
    memory_mb: serverMemoryMbSchema.optional(),
    jvm_args: z.array(z.string()).max(MAX_JVM_ARGS).optional(),
    port: serverPortSchema.optional(),
    start_on_boot: serverStartOnBootSchema.optional(),
    eula_accepted: z.boolean().optional(),
    sleep: serverSleepSettingsSchema.optional(),
  })
  .strict();

export const serverConsoleSendBodySchema = z
  .object({
    server_id: serverIdSchema,
    line: consoleLineSchema,
  })
  .strict();

export const serverConsoleSubscribeBodySchema = z
  .object({
    server_id: serverIdSchema,
    from_offset: z.number().int().nonnegative().optional(),
    /** Without from_offset: start this many lines before the end, not at the top of the log. */
    tail_lines: z.number().int().min(1).max(5000).optional(),
  })
  .strict();

export const serverConsoleHistoryBodySchema = z
  .object({
    server_id: serverIdSchema,
    before_offset: z.number().int().nonnegative(),
    max_lines: z.number().int().min(1).max(1000),
  })
  .strict();

export const serverStatsBodySchema = strictServerIdBodySchema;

export const serverStatsResultSchema = z
  .object({
    server_id: serverIdSchema,
    running: z.boolean(),
    memory_used_mb: z.number().int().nonnegative(),
    memory_limit_mb: z.number().int().nonnegative(),
    cpu_percent: z.number().finite().nonnegative(),
    cpu_count: z.number().int().positive(),
    uptime_seconds: z.number().int().nonnegative(),
  })
  .strict();

export type ServerCreateBody = z.infer<typeof serverCreateBodySchema>;
export type ServerChangeRuntimeBody = z.infer<typeof serverChangeRuntimeBodySchema>;
export type ServerUpdateSettingsBody = z.infer<typeof serverUpdateSettingsBodySchema>;
export type ServerConsoleSendBody = z.infer<typeof serverConsoleSendBodySchema>;
export type ServerConsoleSubscribeBody = z.infer<typeof serverConsoleSubscribeBodySchema>;
export type ServerStatsBody = z.infer<typeof serverStatsBodySchema>;
export type ServerStatsResult = z.infer<typeof serverStatsResultSchema>;

export const serverCreateCommand = defineCommand({
  type: "server.create",
  level: "session",
  minRole: "admin",
  body: serverCreateBodySchema,
});

// Reinstalling the server runtime/loader modifies the server installation at the same level as server.create.
export const serverChangeRuntimeCommand = defineCommand({
  type: "server.change_runtime",
  level: "session",
  minRole: "admin",
  body: serverChangeRuntimeBodySchema,
});

export const serverRestartCommand = defineCommand({
  type: "server.restart",
  level: "session",
  minRole: "operator",
  body: strictServerIdBodySchema,
});

export const serverStatusCommand = defineCommand({
  type: "server.status",
  level: "session",
  minRole: "viewer",
  body: strictServerIdBodySchema,
});

export const serverStatsCommand = defineCommand({
  type: "server.stats",
  level: "session",
  minRole: "viewer",
  body: serverStatsBodySchema,
});

export const serverListCommand = defineCommand({
  type: "server.list",
  level: "session",
  minRole: "viewer",
  body: z.object({}).strict(),
});

export const serverUpdateSettingsCommand = defineCommand({
  type: "server.update_settings",
  level: "session",
  minRole: "editor",
  body: serverUpdateSettingsBodySchema,
});

export const serverConsoleSendCommand = defineCommand({
  type: "server.console.send",
  level: "session",
  minRole: "operator",
  body: serverConsoleSendBodySchema,
});

export const serverConsoleSubscribeCommand = defineCommand({
  type: "server.console.subscribe",
  level: "session",
  minRole: "viewer",
  body: serverConsoleSubscribeBodySchema,
});

/** Lines that come before an offset, so the console can load older output while scrolling up. */
export const serverConsoleHistoryCommand = defineCommand({
  type: "server.console.history",
  level: "session",
  minRole: "viewer",
  body: serverConsoleHistoryBodySchema,
});

export const serverConsoleUnsubscribeCommand = defineCommand({
  type: "server.console.unsubscribe",
  level: "session",
  minRole: "viewer",
  body: strictServerIdBodySchema,
});

export const SERVER_COMMANDS = [
  serverCreateCommand,
  serverChangeRuntimeCommand,
  serverRestartCommand,
  serverStatusCommand,
  serverStatsCommand,
  serverListCommand,
  serverUpdateSettingsCommand,
  serverConsoleSendCommand,
  serverConsoleSubscribeCommand,
  serverConsoleUnsubscribeCommand,
  serverConsoleHistoryCommand,
] as const;

export function registerServerCommands(registry: CommandRegistry): CommandRegistry {
  return registry.registerAll(SERVER_COMMANDS);
}
