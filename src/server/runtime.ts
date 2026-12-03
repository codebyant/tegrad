// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createFlapLimiter, type FlapLimiter } from "../agent/flap-limit";
import type { CommandQueue } from "../agent/jobs";
import type { Logger } from "../agent/logger";
import {
  type KeyId,
  ProtocolError,
  roleAtLeast,
  type ServerChangeRuntimeBody,
  type ServerConsoleSendBody,
  type ServerConsoleSubscribeBody,
  type ServerCreateBody,
  type ServerSleepSettings,
  type ServerState,
  type ServerStatsBody,
  type ServerStatsResult,
  type ServerUpdateSettingsBody,
  type SleepErrorCode,
  serverCreateBodySchema,
  serverUpdateSettingsBodySchema,
} from "../protocol";
import { readWhitelistNames } from "../sleep/server-files";
import type { SleepStore } from "../sleep/store";
import { changeServerRuntime } from "./change-runtime";
import {
  type ConsoleEventEmitter,
  type ConsoleHistory,
  type ConsoleSubscriptionManager,
  type ConsoleTimerProvider,
  createConsoleSubscriptionManager,
  type FifoWriter,
  readConsoleHistory,
  sendConsoleLine,
} from "./console";
import { ensureConsoleLog } from "./console-log";
import type { FetchLike } from "./download";
import {
  assertValidServerId,
  DEFAULT_RUN_DIR,
  DEFAULT_SERVERS_DIR,
  resolveServerDir,
  resolveServerSubpath,
} from "./id";
import { ensureJavaRuntime, getJavaBinPath, type RunFixedLike, selectJavaMajor } from "./java";
import { installServerLoader } from "./loaders";
import {
  checkMemoryForServer,
  DEFAULT_MEMINFO_PATH,
  type Meminfo,
  RESERVED_SYSTEM_MEMORY_MB,
  readMeminfo,
} from "./memory";
import {
  assertServerPathsUsable,
  createServerPermissionContext,
  type PermissionContext,
  SERVER_DIR_MODE,
  SERVER_TREE_PLAN,
  secureDirectory,
  secureTree,
} from "./permissions";
import { type ListeningPorts, nextFreeServerPort } from "./ports";
import {
  getEffectiveLaunchTarget,
  isEulaAccepted,
  listServerMetadata,
  readServerMetadata,
  SERVER_PROPERTIES_FILE,
  type ServerMetadata,
  writeEulaFile,
  writeServerMetadata,
  writeServerProperties,
} from "./registry";
import { pingLocalServer, stripFormatting } from "./slp";
import { validateJvmArgs, writeStartScript } from "./start-script";
import { createServerStatsCollector } from "./stats";
import { mapUnitState } from "./status-watcher";
import {
  getUnitStatus,
  isUnitActive,
  isUnitStopped,
  type SystemdUnitStatus,
  startServerUnit,
  stopServerUnit,
} from "./systemd";

export interface ServerStatusReport {
  readonly server: ServerMetadata;
  readonly eula_accepted: boolean;
  readonly players: { readonly online: number; readonly max: number } | null;
  readonly motd: string | null;
  readonly systemd: {
    readonly active_state: string;
    readonly sub_state: string;
    readonly main_pid: number;
    readonly memory_current_bytes: number | null;
  };
  readonly sleep: ServerSleepSettings | null;
  readonly sleeping: boolean;
  readonly sleep_error: SleepErrorCode | null;
  readonly last_boot_ms: number | null;
  readonly whitelist_count: number | null;
}

function readMotdFromProperties(serverDir: string): string | null {
  let content: string;
  try {
    content = readFileSync(resolveServerSubpath(serverDir, SERVER_PROPERTIES_FILE), "utf8");
  } catch {
    return null;
  }
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      continue;
    }
    const match = /^motd\s*[=:]\s*(.*)$/.exec(trimmed);
    if (match === null) {
      continue;
    }
    const motd = stripFormatting(match[1] ?? "");
    return motd.length > 0 ? motd : null;
  }
  return null;
}

export interface ServerManagerOptions {
  readonly serversDir?: string;
  readonly runDir?: string;
  readonly meminfoPath?: string;
  readonly reservedSystemMb?: number;
  readonly readMeminfoImpl?: () => Meminfo;
  readonly runFixedImpl?: RunFixedLike;
  readonly fetchImpl?: FetchLike;
  readonly writeFifoImpl?: FifoWriter;
  readonly consoleTimers?: ConsoleTimerProvider;
  readonly consolePollIntervalMs?: number;
  readonly stopPollIntervalMs?: number;
  readonly stopTimeoutMs?: number;
  readonly sleepImpl?: (ms: number) => Promise<void>;
  readonly now?: () => number;
  readonly availableParallelismImpl?: () => number;
  readonly platform?: NodeJS.Platform;
  readonly logger?: Logger;
  /** Group id of the server user's group; resolved from /etc/group when omitted, null to skip. */
  readonly serverGroupId?: number | null;
  readonly backupBeforeChange?: (serverId: string) => Promise<void>;
  /** Ports already listened on by this machine; tests replace it. */
  readonly listeningPorts?: ListeningPorts;
  readonly sleepStore?: SleepStore;
  /** Live sleep state of a server; without it every server reads as awake and without errors. */
  readonly sleepInfo?: (serverId: string) => {
    sleeping: boolean;
    sleep_error: SleepErrorCode | null;
  };
  /** Runs right before systemd is asked to start a server (frees the port the sleep listener holds). */
  readonly beforeStart?: (serverId: string) => Promise<void>;
}

export interface PortMove {
  readonly server_id: string;
  readonly from: number;
  readonly to: number;
}

export interface ServerManager {
  createServer(params: ServerCreateBody): Promise<ServerMetadata>;
  changeServerRuntime(params: ServerChangeRuntimeBody): Promise<ServerMetadata>;
  startServer(serverId: string): Promise<void>;
  stopServer(serverId: string): Promise<SystemdUnitStatus>;
  restartServer(serverId: string): Promise<void>;
  deleteServer(serverId: string): Promise<void>;
  getServerStatus(serverId: string): Promise<ServerStatusReport>;
  getServerStats(serverId: string): Promise<ServerStatsResult>;
  /** Current state of a server's unit as clients see it, or null when unknown. */
  getServerState(serverId: string): Promise<ServerState | null>;
  /** Folder of a server, with its id checked to be a valid one. */
  serverDirOf(serverId: string): string;
  listServers(): ServerMetadata[];
  updateServerSettings(params: ServerUpdateSettingsBody): ServerMetadata;
  /**
   * Gives a server a port no other server of this agent uses. A stopped server moves to the next
   * free port; a running one keeps its port and the stopped servers sharing it move instead.
   * Returns the servers whose port changed.
   */
  ensureUniquePort(serverId: string): Promise<PortMove[]>;
  sendConsole(serverId: string, line: string): void;
  subscribeConsole(
    serverId: string,
    fromOffset: number | undefined,
    sendEvent: ConsoleEventEmitter,
    tailLines?: number,
  ): void;
  consoleHistory(serverId: string, beforeOffset: number, maxLines: number): ConsoleHistory;
  unsubscribeConsole(serverId: string): void;
  readonly consoleManager: ConsoleSubscriptionManager;
  close(): void;
}

export function createServerManager(options: ServerManagerOptions = {}): ServerManager {
  const serversDir = options.serversDir ?? DEFAULT_SERVERS_DIR;
  const runDir = options.runDir ?? DEFAULT_RUN_DIR;
  const meminfoPath = options.meminfoPath ?? DEFAULT_MEMINFO_PATH;
  const now = options.now ?? (() => Date.now());
  const platform = options.platform ?? process.platform;
  const permissionContext: PermissionContext = createServerPermissionContext({
    serversRoot: serversDir,
    platform,
    ...(options.serverGroupId !== undefined ? { serverGroupId: options.serverGroupId } : {}),
    ...(options.logger !== undefined ? { logger: options.logger } : {}),
  });

  const consoleManager = createConsoleSubscriptionManager({
    serversDir,
    ...(options.consolePollIntervalMs !== undefined
      ? { pollIntervalMs: options.consolePollIntervalMs }
      : {}),
    ...(options.consoleTimers !== undefined ? { timers: options.consoleTimers } : {}),
    now,
  });

  const statsCollector = createServerStatsCollector({
    serversDir,
    ...(options.runFixedImpl !== undefined ? { runFixedImpl: options.runFixedImpl } : {}),
    ...(options.availableParallelismImpl !== undefined
      ? { availableParallelismImpl: options.availableParallelismImpl }
      : {}),
    now,
  });

  function readHostMeminfo(): Meminfo {
    if (options.readMeminfoImpl !== undefined) {
      return options.readMeminfoImpl();
    }
    return readMeminfo(meminfoPath);
  }

  async function computeRunningServersMemoryMb(excludeServerId: string): Promise<number> {
    const servers = listServerMetadata(serversDir);
    let totalMb = 0;

    for (const server of servers) {
      if (server.id === excludeServerId) {
        continue;
      }
      const status = await getUnitStatus(server.id, options.runFixedImpl);
      if (isUnitActive(status)) {
        totalMb += server.memory_mb;
      }
    }

    return totalMb;
  }

  async function createServer(params: ServerCreateBody): Promise<ServerMetadata> {
    const validId = assertValidServerId(params.server_id);
    const jvmArgs = validateJvmArgs(params.jvm_args ?? []);
    const parsedParams = serverCreateBodySchema.safeParse(params);
    if (!parsedParams.success) {
      throw new ProtocolError("invalid_body", "Invalid server.create parameters");
    }
    // Without a port, take the next one no other server uses, so servers can run together.
    const port =
      parsedParams.data.port ??
      nextFreeServerPort(
        new Set(listServerMetadata(serversDir).map((server) => server.port)),
        options.listeningPorts,
      );
    const serverDir = resolveServerDir(serversDir, validId);

    if (existsSync(serverDir)) {
      throw new ProtocolError("server_already_exists", `Server already exists: ${validId}`);
    }

    mkdirSync(serverDir, { recursive: true, mode: SERVER_DIR_MODE });
    const logsDir = join(serverDir, "logs");
    mkdirSync(logsDir, { recursive: true, mode: SERVER_DIR_MODE });
    secureDirectory(serverDir, SERVER_DIR_MODE, permissionContext);
    secureDirectory(logsDir, SERVER_DIR_MODE, permissionContext);
    ensureConsoleLog(serverDir, permissionContext);

    try {
      const javaRuntime = await ensureJavaRuntime({
        serversDir,
        minecraftVersion: parsedParams.data.minecraft_version,
        platform,
        ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
        ...(options.runFixedImpl !== undefined ? { runFixedImpl: options.runFixedImpl } : {}),
        permissions: permissionContext,
      });

      const loaderResult = await installServerLoader({
        serverDir,
        minecraftVersion: parsedParams.data.minecraft_version,
        loader: parsedParams.data.loader,
        javaBin: javaRuntime.javaBin,
        ...(parsedParams.data.loader_version !== undefined
          ? { loaderVersion: parsedParams.data.loader_version }
          : {}),
        ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
        ...(options.runFixedImpl !== undefined ? { runFixedImpl: options.runFixedImpl } : {}),
      });

      writeEulaFile(serverDir, parsedParams.data.eula_accepted, permissionContext);
      writeServerProperties(serverDir, {
        port,
        forceOnlineMode: true,
        permissions: permissionContext,
      });
      const startScriptPath = writeStartScript(serverDir, {
        javaBin: javaRuntime.javaBin,
        memoryMb: parsedParams.data.memory_mb,
        jvmArgs,
        launchTarget: loaderResult.launchTarget,
        permissions: permissionContext,
      });

      const metadata: ServerMetadata = {
        v: 1,
        id: validId,
        name: parsedParams.data.name.trim(),
        minecraft_version: loaderResult.minecraftVersion,
        loader: loaderResult.loader,
        loader_version: loaderResult.loaderVersion,
        memory_mb: parsedParams.data.memory_mb,
        jvm_args: [...jvmArgs],
        port,
        created_at: now(),
        launch_target: loaderResult.launchTarget,
      };
      writeServerMetadata(serversDir, metadata, permissionContext);
      secureTree(serverDir, SERVER_TREE_PLAN, permissionContext);

      const targetRelPath =
        loaderResult.launchTarget.kind === "jar"
          ? loaderResult.launchTarget.jar_relative_path
          : loaderResult.launchTarget.args_file_relative_path;
      assertServerPathsUsable(
        [
          { path: startScriptPath, executable: true },
          { path: join(serverDir, targetRelPath), executable: false },
          { path: javaRuntime.javaBin, executable: true },
        ],
        permissionContext,
      );

      options.logger?.info("Created Minecraft server", {
        serverId: validId,
        loader: metadata.loader,
        minecraftVersion: metadata.minecraft_version,
      });

      return metadata;
    } catch (err) {
      if (existsSync(serverDir)) {
        rmSync(serverDir, { recursive: true, force: true });
      }
      throw err;
    }
  }

  async function startServer(serverId: string): Promise<void> {
    const validId = assertValidServerId(serverId);
    const meta = readServerMetadata(serversDir, validId);
    const serverDir = resolveServerDir(serversDir, validId);

    if (!isEulaAccepted(serverDir)) {
      throw new ProtocolError(
        "eula_not_accepted",
        `Minecraft EULA has not been accepted for server: ${validId}`,
      );
    }

    ensureConsoleLog(serverDir, permissionContext);

    const currentStatus = await getUnitStatus(validId, options.runFixedImpl);
    if (isUnitActive(currentStatus)) {
      throw new ProtocolError("server_running", `Server is already running: ${validId}`);
    }

    // Minecraft cannot bind a port another running server holds; say which one instead of crashing.
    for (const other of listServerMetadata(serversDir)) {
      if (other.id === validId || other.port !== meta.port) continue;
      if (isUnitActive(await getUnitStatus(other.id, options.runFixedImpl))) {
        throw new ProtocolError(
          "port_in_use",
          `Port ${meta.port} is used by the running server ${other.name} (${other.id})`,
        );
      }
    }

    const runningServersMemoryMb = await computeRunningServersMemoryMb(validId);
    const meminfo = readHostMeminfo();
    checkMemoryForServer({
      requestedMemoryMb: meta.memory_mb,
      runningServersMemoryMb,
      meminfo,
      reservedSystemMb: options.reservedSystemMb ?? RESERVED_SYSTEM_MEMORY_MB,
    });

    await options.beforeStart?.(validId);

    await startServerUnit(validId, meta.memory_mb, {
      ...(options.runFixedImpl !== undefined ? { runFixedImpl: options.runFixedImpl } : {}),
      ...(options.logger !== undefined ? { logger: options.logger } : {}),
    });
    rememberRunning(validId, true);
  }

  /** Kept for start_on_boot "previous"; a failure here never fails the start or stop itself. */
  function rememberRunning(serverId: string, running: boolean): void {
    try {
      const current = readServerMetadata(serversDir, serverId);
      if (current.last_running === running) return;
      writeServerMetadata(serversDir, { ...current, last_running: running }, permissionContext);
    } catch (error) {
      options.logger?.warn("Could not record the server's running state", {
        serverId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  async function stopServer(serverId: string): Promise<SystemdUnitStatus> {
    const validId = assertValidServerId(serverId);
    readServerMetadata(serversDir, validId);

    const status = await stopServerUnit(validId, {
      runDir,
      now,
      ...(options.runFixedImpl !== undefined ? { runFixedImpl: options.runFixedImpl } : {}),
      ...(options.writeFifoImpl !== undefined ? { writeFifoImpl: options.writeFifoImpl } : {}),
      ...(options.stopPollIntervalMs !== undefined
        ? { pollIntervalMs: options.stopPollIntervalMs }
        : {}),
      ...(options.stopTimeoutMs !== undefined ? { stopTimeoutMs: options.stopTimeoutMs } : {}),
      ...(options.sleepImpl !== undefined ? { sleepImpl: options.sleepImpl } : {}),
    });
    rememberRunning(validId, false);
    return status;
  }

  async function restartServer(serverId: string): Promise<void> {
    const validId = assertValidServerId(serverId);
    readServerMetadata(serversDir, validId);
    const serverDir = resolveServerDir(serversDir, validId);

    if (!isEulaAccepted(serverDir)) {
      throw new ProtocolError(
        "eula_not_accepted",
        `Minecraft EULA has not been accepted for server: ${validId}`,
      );
    }

    ensureConsoleLog(serverDir, permissionContext);

    const currentStatus = await getUnitStatus(validId, options.runFixedImpl);
    if (!isUnitStopped(currentStatus)) {
      await stopServer(validId);
    }

    await startServer(validId);
  }

  async function deleteServer(serverId: string): Promise<void> {
    const validId = assertValidServerId(serverId);
    readServerMetadata(serversDir, validId);

    consoleManager.unsubscribe(validId);
    statsCollector.forget(validId);

    const status = await getUnitStatus(validId, options.runFixedImpl);
    if (!isUnitStopped(status)) {
      await stopServer(validId);
      const afterStop = await getUnitStatus(validId, options.runFixedImpl);
      if (!isUnitStopped(afterStop)) {
        throw new ProtocolError(
          "server_running",
          `Refusing to delete server ${validId}: unit is still ${afterStop.activeState}`,
        );
      }
    }

    const serverDir = resolveServerDir(serversDir, validId);
    rmSync(serverDir, { recursive: true, force: true });
    options.sleepStore?.remove(validId);
    options.logger?.info("Deleted Minecraft server", { serverId: validId });
  }

  async function getServerStatus(serverId: string): Promise<ServerStatusReport> {
    const validId = assertValidServerId(serverId);
    const server = readServerMetadata(serversDir, validId);
    const serverDir = resolveServerDir(serversDir, validId);
    const status = await getUnitStatus(validId, options.runFixedImpl);
    const slp =
      mapUnitState(status.activeState) === "running" ? await pingLocalServer(server.port) : null;
    const sleepRecord = options.sleepStore?.read(validId) ?? null;
    const sleepStatus = options.sleepInfo?.(validId);

    return {
      server,
      eula_accepted: isEulaAccepted(serverDir),
      players: slp === null ? null : { online: slp.online, max: slp.max },
      motd: slp?.motd ?? readMotdFromProperties(serverDir),
      systemd: {
        active_state: status.activeState,
        sub_state: status.subState,
        main_pid: status.mainPid,
        memory_current_bytes: status.memoryCurrentBytes,
      },
      sleep: sleepRecord?.settings ?? null,
      sleeping: sleepStatus?.sleeping ?? false,
      sleep_error: sleepStatus?.sleep_error ?? null,
      last_boot_ms: sleepRecord?.last_boot_ms ?? null,
      whitelist_count: readWhitelistNames(serverDir)?.length ?? null,
    };
  }

  async function getServerState(serverId: string): Promise<ServerState | null> {
    const validId = assertValidServerId(serverId);
    const status = await getUnitStatus(validId, options.runFixedImpl);
    return mapUnitState(status.activeState);
  }

  function serverDirOf(serverId: string): string {
    return resolveServerDir(serversDir, assertValidServerId(serverId));
  }

  function listServers(): ServerMetadata[] {
    return listServerMetadata(serversDir);
  }

  function updateServerSettings(params: ServerUpdateSettingsBody): ServerMetadata {
    const validId = assertValidServerId(params.server_id);
    const nextJvmArgsValidated =
      params.jvm_args !== undefined ? [...validateJvmArgs(params.jvm_args)] : undefined;
    const parsedParams = serverUpdateSettingsBodySchema.safeParse(params);
    if (!parsedParams.success) {
      throw new ProtocolError("invalid_body", "Invalid server.update_settings parameters");
    }

    const existing = readServerMetadata(serversDir, validId);
    const serverDir = resolveServerDir(serversDir, validId);

    const nextMemoryMb = parsedParams.data.memory_mb ?? existing.memory_mb;
    const nextJvmArgs = nextJvmArgsValidated ?? [...existing.jvm_args];
    const nextPort = parsedParams.data.port ?? existing.port;

    const updated: ServerMetadata = {
      ...existing,
      memory_mb: nextMemoryMb,
      jvm_args: nextJvmArgs,
      port: nextPort,
      ...(parsedParams.data.start_on_boot !== undefined
        ? { start_on_boot: parsedParams.data.start_on_boot }
        : {}),
    };

    const javaMajor = selectJavaMajor(updated.minecraft_version);
    const javaBin = getJavaBinPath(serversDir, javaMajor, platform);
    const startScriptPath = writeStartScript(serverDir, {
      javaBin,
      memoryMb: updated.memory_mb,
      jvmArgs: updated.jvm_args,
      launchTarget: getEffectiveLaunchTarget(updated),
      permissions: permissionContext,
    });

    // online-mode is the owner's choice once the server exists: a new server starts
    // with it on, and saving other settings keeps whatever the owner set.
    writeServerProperties(serverDir, {
      port: nextPort,
      forceOnlineMode: false,
      permissions: permissionContext,
    });

    if (parsedParams.data.eula_accepted !== undefined) {
      writeEulaFile(serverDir, parsedParams.data.eula_accepted, permissionContext);
    }

    writeServerMetadata(serversDir, updated, permissionContext);
    secureTree(serverDir, SERVER_TREE_PLAN, permissionContext);
    assertServerPathsUsable([{ path: startScriptPath, executable: true }], permissionContext);

    return updated;
  }

  async function ensureUniquePort(serverId: string): Promise<PortMove[]> {
    const validId = assertValidServerId(serverId);
    const servers = listServerMetadata(serversDir);
    const target = servers.find((server) => server.id === validId);
    if (target === undefined) return [];
    const sharing = servers.filter(
      (server) => server.id !== validId && server.port === target.port,
    );
    if (sharing.length === 0) return [];

    const taken = new Set(servers.map((server) => server.port));
    const moveOne = (server: ServerMetadata): PortMove => {
      const to = nextFreeServerPort(taken, options.listeningPorts);
      taken.add(to);
      updateServerSettings({ server_id: server.id, port: to });
      options.logger?.info("Moved server to a port of its own", {
        serverId: server.id,
        from: server.port,
        to,
      });
      return { server_id: server.id, from: server.port, to };
    };

    if (!isUnitActive(await getUnitStatus(validId, options.runFixedImpl))) {
      return [moveOne(target)];
    }
    // Only one server binds a port at a time, so the others sharing it are stopped.
    const moves: PortMove[] = [];
    for (const other of sharing) {
      if (isUnitActive(await getUnitStatus(other.id, options.runFixedImpl))) continue;
      moves.push(moveOne(other));
    }
    return moves;
  }

  function sendConsole(serverId: string, line: string): void {
    const validId = assertValidServerId(serverId);
    sendConsoleLine({
      runDir,
      serverId: validId,
      line,
      ...(options.writeFifoImpl !== undefined ? { writeFifoImpl: options.writeFifoImpl } : {}),
    });
  }

  function subscribeConsole(
    serverId: string,
    fromOffset: number | undefined,
    sendEvent: ConsoleEventEmitter,
    tailLines?: number,
  ): void {
    consoleManager.subscribe({
      serverId,
      sendEvent,
      ...(fromOffset !== undefined ? { fromOffset } : {}),
      ...(tailLines !== undefined ? { tailLines } : {}),
    });
  }

  function consoleHistory(
    serverId: string,
    beforeOffset: number,
    maxLines: number,
  ): ConsoleHistory {
    const serverDir = resolveServerDir(serversDir, assertValidServerId(serverId));
    if (!existsSync(serverDir)) {
      throw new ProtocolError("server_not_found", `Server not found: ${serverId}`);
    }
    return readConsoleHistory(
      resolveServerSubpath(serverDir, "logs/console.log"),
      beforeOffset,
      maxLines,
    );
  }

  function unsubscribeConsole(serverId: string): void {
    consoleManager.unsubscribe(serverId);
  }

  return {
    createServer,
    changeServerRuntime: (params: ServerChangeRuntimeBody) =>
      changeServerRuntime(params, {
        serversDir,
        platform,
        permissionContext,
        ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
        ...(options.runFixedImpl !== undefined ? { runFixedImpl: options.runFixedImpl } : {}),
        ...(options.backupBeforeChange !== undefined
          ? { backupBeforeChange: options.backupBeforeChange }
          : {}),
        ...(options.logger !== undefined ? { logger: options.logger } : {}),
      }),
    startServer,
    stopServer,
    restartServer,
    deleteServer,
    getServerStatus,
    getServerStats: (serverId: string) => statsCollector.readStats(serverId),
    getServerState,
    serverDirOf,
    listServers,
    updateServerSettings,
    ensureUniquePort,
    sendConsole,
    subscribeConsole,
    consoleHistory,
    unsubscribeConsole,
    consoleManager,
    close(): void {
      consoleManager.closeAll();
    },
  };
}

export interface ServerHandlerHooks {
  /** Called after a command changed a server's state (start, stop, restart). */
  readonly onStateChanged?: (serverId: string) => void;
  /** Called after a server was deleted. */
  readonly onDeleted?: (serverId: string) => void;
  /** Called after a server's settings were saved (port or sleep settings may have changed). */
  readonly onSettingsUpdated?: (serverId: string) => void;
  /** Shared limiter for state changes made by restricted keys. */
  readonly flapLimiter?: FlapLimiter;
  /** Whether an account may only run the commands its grant lists. */
  readonly isRestricted?: (accountId: KeyId) => boolean;
  /** Where a server's sleep settings are kept; without it they cannot be saved. */
  readonly sleepStore?: SleepStore;
}

export function registerServerHandlers(
  queue: CommandQueue,
  manager: ServerManager,
  hooks: ServerHandlerHooks = {},
): void {
  const flapLimiter = hooks.flapLimiter ?? createFlapLimiter();

  function assertNotFlapping(
    opened: { readonly accountId: KeyId },
    now: number,
    serverId: string,
  ): void {
    if (!hooks.isRestricted?.(opened.accountId)) {
      return;
    }
    if (!flapLimiter.take(opened.accountId, serverId, now)) {
      throw new ProtocolError("rate_limited", "Too many state changes for this server");
    }
  }

  queue.registerHandler("server.create", async (opened, ctx) => {
    const body = opened.body as ServerCreateBody;
    const server = await manager.createServer(body);
    ctx.sendEvent("server.created", { server });
  });

  queue.registerHandler("server.change_runtime", async (opened, ctx) => {
    const body = opened.body as ServerChangeRuntimeBody;
    const server = await manager.changeServerRuntime(body);
    ctx.sendEvent("server.change_runtime.result", { server });
  });

  queue.registerHandler("server.start", async (opened, ctx) => {
    const body = opened.body as { readonly server_id: string };
    assertNotFlapping(opened, ctx.now(), body.server_id);
    await manager.startServer(body.server_id);
    ctx.sendEvent("server.started", { server_id: body.server_id });
    hooks.onStateChanged?.(body.server_id);
  });

  queue.registerHandler("server.stop", async (opened, ctx) => {
    const body = opened.body as { readonly server_id: string };
    assertNotFlapping(opened, ctx.now(), body.server_id);
    await manager.stopServer(body.server_id);
    ctx.sendEvent("server.stopped", { server_id: body.server_id });
    hooks.onStateChanged?.(body.server_id);
  });

  queue.registerHandler("server.restart", async (opened, ctx) => {
    const body = opened.body as { readonly server_id: string };
    assertNotFlapping(opened, ctx.now(), body.server_id);
    await manager.restartServer(body.server_id);
    ctx.sendEvent("server.restarted", { server_id: body.server_id });
    hooks.onStateChanged?.(body.server_id);
  });

  queue.registerHandler("server.delete", async (opened, ctx) => {
    const body = opened.body as { readonly server_id: string };
    await manager.deleteServer(body.server_id);
    ctx.sendEvent("server.deleted", { server_id: body.server_id });
    hooks.onDeleted?.(body.server_id);
  });

  queue.registerHandler("server.status", async (opened, ctx) => {
    const body = opened.body as { readonly server_id: string };
    const status = await manager.getServerStatus(body.server_id);
    ctx.sendEvent("server.status.result", status);
  });

  queue.registerHandler("server.stats", async (opened, ctx) => {
    const body = opened.body as ServerStatsBody;
    const stats = await manager.getServerStats(body.server_id);
    ctx.sendEvent("server.stats.result", stats);
  });

  queue.registerHandler("server.list", (_opened, ctx) => {
    const servers = manager
      .listServers()
      .filter((server) => roleAtLeast(ctx.roleFor(server.id), "viewer"));
    ctx.sendEvent("server.list.result", { servers });
  });

  queue.registerHandler("server.update_settings", (opened, ctx) => {
    const body = opened.body as ServerUpdateSettingsBody;
    const server = manager.updateServerSettings(body);
    if (body.sleep !== undefined) {
      hooks.sleepStore?.writeSettings(body.server_id, body.sleep);
    }
    hooks.onSettingsUpdated?.(body.server_id);
    const sleep = hooks.sleepStore?.read(body.server_id)?.settings ?? null;
    ctx.sendEvent("server.settings.updated", { server, sleep });
  });

  queue.registerHandler("server.console.send", (opened) => {
    const body = opened.body as ServerConsoleSendBody;
    manager.sendConsole(body.server_id, body.line);
  });

  queue.registerHandler("server.console.subscribe", (opened, ctx) => {
    const body = opened.body as ServerConsoleSubscribeBody;
    manager.subscribeConsole(
      body.server_id,
      body.from_offset,
      (type, eventBody) => {
        ctx.sendEvent(type, eventBody);
      },
      body.tail_lines,
    );
  });

  queue.registerHandler("server.console.history", (opened, ctx) => {
    const body = opened.body as { server_id: string; before_offset: number; max_lines: number };
    ctx.sendEvent("server.console.history.result", {
      server_id: body.server_id,
      ...manager.consoleHistory(body.server_id, body.before_offset, body.max_lines),
    });
  });

  queue.registerHandler("server.console.unsubscribe", (opened) => {
    const body = opened.body as { readonly server_id: string };
    manager.unsubscribeConsole(body.server_id);
  });
}
