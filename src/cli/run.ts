// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { z } from "zod";
import {
  type AgentConnection,
  type CommandQueue,
  createAgentApiClient,
  createAgentConnection,
  createCommandQueue,
  createFileTrustContext,
  createLogger,
  type FetchLike,
  type FileTrustContext,
  getStatePaths,
  isInsecureAllowed,
  type Logger,
  loadConfig,
  loadOrCreateIdentity,
  loadTrust,
  type TimerProvider,
  type WebSocketFactory,
} from "../agent";
import { type AuditEntry, createFileAuditLog } from "../agent/audit";
import { createFlapLimiter } from "../agent/flap-limit";
import { type BackupManager, createBackupManager, registerBackupHandlers } from "../backup";
import { fingerprint } from "../crypto";
import { FileManager, registerFileCommandHandlers } from "../files";
import {
  type CommandRegistry,
  createCoreRegistry,
  ProtocolError,
  signAgentAuth,
  type TransportFrame,
} from "../protocol";
import {
  applyStartOnBoot,
  createServerManager,
  createServerStatusWatcher,
  DEFAULT_SERVERS_DIR,
  readServerMetadata,
  registerServerHandlers,
  type ServerManager,
  type ServerStatusWatcher,
} from "../server";
import { pingLocalServer, pingLocalServerDetailed } from "../server/slp";
import {
  createSleepManager,
  createSleepMonitor,
  createSleepStore,
  type SleepManager,
  type SleepMonitor,
} from "../sleep";
import {
  createModpackInstaller,
  createStateManager,
  type ModpackInstaller,
  registerModpackHandlers,
  registerStateHandlers,
  type StateManager,
} from "../state";
import {
  createPlayitAccount,
  createPlayitApi,
  createPlayitTunnelManager,
  type PlayitTunnelManager,
  registerTunnelHandlers,
} from "../tunnel";
import { type AutoUpdater, createAutoUpdater, registerUpdateHandlers } from "../update";

export const SHUTDOWN_DRAIN_TIMEOUT_MS = 10_000;

const rootEnvSchema = z.object({
  TEGRAD_ALLOW_ROOT: z.string().optional(),
});

export function assertNotRoot(
  env: Readonly<Record<string, string | undefined>> = process.env,
  geteuid: () => number = () => process.geteuid?.() ?? -1,
): void {
  const parsed = rootEnvSchema.parse({ TEGRAD_ALLOW_ROOT: env.TEGRAD_ALLOW_ROOT });
  if (geteuid() === 0 && parsed.TEGRAD_ALLOW_ROOT !== "1") {
    throw new Error(
      'Refusing to start tegrad as root (euid 0). Run as the dedicated "tegrad" user (or set TEGRAD_ALLOW_ROOT=1 for local development only).',
    );
  }
}

export interface AgentRuntime {
  readonly agentId: string;
  readonly connection: AgentConnection;
  readonly queue: CommandQueue;
  readonly trust: FileTrustContext;
  readonly updater: AutoUpdater;
  readonly logger: Logger;
  readonly serverManager?: ServerManager;
  readonly fileManager: FileManager;
  readonly stateManager: StateManager;
  readonly modpackInstaller: ModpackInstaller;
  readonly backupManager: BackupManager;
  readonly tunnelManager: PlayitTunnelManager;
  readonly sleepManager: SleepManager;
  readonly sleepMonitor: SleepMonitor;
  start(): void;
  shutdown(drainTimeoutMs?: number): Promise<void>;
}

export interface CreateAgentRuntimeOptions {
  readonly stateDir: string;
  readonly serversDir?: string;
  readonly backupsDir?: string;
  readonly runDir?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly logger?: Logger;
  readonly registry?: CommandRegistry;
  readonly webSocketFactory?: WebSocketFactory;
  readonly fetch?: FetchLike;
  readonly timers?: TimerProvider;
  readonly now?: () => number;
  readonly geteuid?: () => number;
}

export async function createAgentRuntime(
  options: CreateAgentRuntimeOptions,
): Promise<AgentRuntime> {
  const env = options.env ?? process.env;
  assertNotRoot(env, options.geteuid);
  const logger = options.logger ?? createLogger({ env });
  const config = loadConfig(options.stateDir, { env });
  const agentKeyPair = await loadOrCreateIdentity(options.stateDir);
  const trustedAccountKeys = await loadTrust(options.stateDir);
  const agentId = fingerprint(agentKeyPair.publicKey);
  const registry = options.registry ?? createCoreRegistry();

  const trust = createFileTrustContext({
    stateDir: options.stateDir,
    agentKeyPair,
    trustedAccountKeys,
    ...(options.now !== undefined ? { now: options.now } : {}),
  });

  let connectionRef: AgentConnection | null = null;
  const auditLog = createFileAuditLog(getStatePaths(options.stateDir).auditPath);
  const queue = createCommandQueue({
    trust,
    registry,
    logger,
    audit: auditLog,
    sendFrame: (frame: TransportFrame) => {
      connectionRef?.send(frame);
    },
  });

  const configuredServersDir = options.serversDir ?? env.TEGRAD_SERVERS_DIR?.trim();
  const configuredRunDir = options.runDir ?? env.TEGRAD_RUN_DIR?.trim();
  const now = options.now ?? Date.now;
  const sleepStore = createSleepStore(getStatePaths(options.stateDir).sleepDir);
  let backupManagerRef: BackupManager | null = null;
  let sleepManagerRef: SleepManager | null = null;
  let sleepMonitorRef: SleepMonitor | null = null;
  const sleepTimers =
    options.timers !== undefined
      ? {
          setInterval: (fn: () => void, ms: number) => options.timers?.setInterval(fn, ms),
          clearInterval: (handle: unknown) => options.timers?.clearInterval(handle),
        }
      : undefined;
  const serverManager = createServerManager({
    logger,
    ...(configuredServersDir && configuredServersDir.length > 0
      ? { serversDir: configuredServersDir }
      : {}),
    ...(configuredRunDir && configuredRunDir.length > 0 ? { runDir: configuredRunDir } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    sleepStore,
    sleepInfo: (serverId: string) =>
      sleepManagerRef?.info(serverId) ?? { sleeping: false, sleep_error: null },
    beforeStart: async (serverId: string) => {
      await sleepManagerRef?.beforeStart(serverId);
      sleepMonitorRef?.noteStartRequested(serverId, now());
    },
    backupBeforeChange: async (serverId: string) => {
      if (backupManagerRef === null) {
        throw new ProtocolError("backup_failed", "Backup manager is not ready");
      }
      await backupManagerRef.createLocalBackup({
        server_id: serverId,
        trigger: "before_change",
        note: "Backup before changing server runtime",
      });
    },
  });
  function audit(entry: AuditEntry): void {
    try {
      auditLog.record(entry);
    } catch (error) {
      logger.warn("Failed to write audit entry", {
        type: entry.type,
        serverId: entry.server_id,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  async function publishSleep(serverId: string): Promise<void> {
    try {
      const state = await serverManager.getServerState(serverId);
      if (state === null) {
        return;
      }
      const info = sleepManagerRef?.info(serverId) ?? { sleeping: false, sleep_error: null };
      queue.publish(
        "server.status",
        "server.status.changed",
        {
          server_id: serverId,
          state,
          at: now(),
          sleeping: info.sleeping,
          sleep_error: info.sleep_error,
        },
        { serverId },
      );
    } catch (error) {
      logger.warn("Failed to publish a sleep change", {
        serverId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  const statusWatcher: ServerStatusWatcher = createServerStatusWatcher({
    listServerIds: () => serverManager.listServers().map((server) => server.id),
    getState: (serverId) => serverManager.getServerState(serverId),
    readPlayers: async (serverId) => {
      const server = serverManager.listServers().find((entry) => entry.id === serverId);
      if (server === undefined) {
        return null;
      }
      const slp = await pingLocalServer(server.port);
      return slp === null ? null : { online: slp.online, max: slp.max };
    },
    emit: (change) => {
      queue.publish(
        "server.status",
        "server.status.changed",
        {
          ...change,
          ...(sleepManagerRef?.info(change.server_id) ?? { sleeping: false, sleep_error: null }),
        },
        {
          serverId: change.server_id,
        },
      );
    },
    shouldPoll: () => queue.subscriberCount() > 0,
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(sleepTimers !== undefined ? { timers: sleepTimers } : {}),
  });
  const sleepMonitor = createSleepMonitor({
    store: sleepStore,
    listServers: () =>
      serverManager.listServers().map((server) => ({ id: server.id, port: server.port })),
    getState: (serverId) => serverManager.getServerState(serverId),
    ping: (port) => pingLocalServerDetailed(port),
    stopServer: async (serverId) => {
      await serverManager.stopServer(serverId);
      void statusWatcher.refresh(serverId);
      void sleepManagerRef?.reconcile(serverId);
    },
    onIdleStop: (serverId) =>
      audit({
        at: now(),
        type: "server.stop",
        server_id: serverId,
        account: agentId,
        ok: true,
        trigger: "idle_stop",
      }),
    logger,
    now,
    ...(sleepTimers !== undefined ? { timers: sleepTimers } : {}),
  });
  sleepMonitorRef = sleepMonitor;
  const sleepManager = createSleepManager({
    store: sleepStore,
    listServers: () => serverManager.listServers(),
    getState: (serverId) => serverManager.getServerState(serverId),
    startServer: async (serverId) => {
      await serverManager.startServer(serverId);
      void statusWatcher.refresh(serverId);
    },
    serverDir: (serverId) => serverManager.serverDirOf(serverId),
    onChange: (serverId) => void publishSleep(serverId),
    onWake: (serverId, player) =>
      audit({
        at: now(),
        type: "server.start",
        server_id: serverId,
        account: agentId,
        ok: true,
        trigger: "wake_on_join",
        player,
      }),
    onWakeLimited: (serverId, player) =>
      audit({
        at: now(),
        type: "server.start",
        server_id: serverId,
        account: agentId,
        ok: false,
        error_code: "wake_limited",
        trigger: "wake_limited",
        player,
      }),
    logger,
    now,
    ...(sleepTimers !== undefined ? { timers: sleepTimers } : {}),
  });
  sleepManagerRef = sleepManager;
  registerServerHandlers(queue, serverManager, {
    onStateChanged: (serverId) => {
      void statusWatcher.refresh(serverId);
      void sleepManagerRef?.reconcile(serverId);
    },
    onDeleted: (serverId) => {
      statusWatcher.forget(serverId);
      sleepManagerRef?.forget(serverId);
      sleepMonitorRef?.forget(serverId);
    },
    onSettingsUpdated: (serverId) => {
      sleepMonitorRef?.forget(serverId);
      void sleepManagerRef?.reconcile(serverId);
    },
    flapLimiter: createFlapLimiter(),
    isRestricted: (accountId) => trust.isRestricted(accountId),
    sleepStore,
  });

  const apiClient = createAgentApiClient({
    apiUrl: config.apiUrl,
    agentKeyPair,
    allowInsecure: isInsecureAllowed(env),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  });

  const fileManager = new FileManager({
    logger,
    ...(configuredServersDir && configuredServersDir.length > 0
      ? { serversBaseDir: configuredServersDir }
      : {}),
  });
  registerFileCommandHandlers(queue, fileManager);

  const configuredBackupsDir = options.backupsDir ?? env.TEGRAD_BACKUPS_DIR?.trim();
  const backupManager = createBackupManager({
    stateDir: options.stateDir,
    logger,
    ...(configuredServersDir && configuredServersDir.length > 0
      ? { serversBaseDir: configuredServersDir }
      : {}),
    ...(configuredBackupsDir && configuredBackupsDir.length > 0
      ? { localBackupsDir: configuredBackupsDir }
      : {}),
    runtime: {
      isRunning: async (serverId: string): Promise<boolean> => {
        try {
          const status = await serverManager.getServerStatus(serverId);
          return (
            status.systemd.active_state === "active" || status.systemd.active_state === "activating"
          );
        } catch {
          return false;
        }
      },
      sendConsole: (serverId: string, line: string): void => {
        serverManager.sendConsole(serverId, line);
      },
    },
    ...(options.fetch !== undefined ? { cloudFetchImpl: options.fetch } : {}),
    cloudUploadUrlProvider: (request) => apiClient.requestBackupUploadUrl(request),
    cloudUploadConfirmer: async (cloudBackupId: string) => {
      await apiClient.confirmBackupUpload(cloudBackupId);
    },
    onUploadProgress: (event) => {
      queue.publish("server.backup", "server.backup.upload", event, {
        serverId: event.server_id,
      });
    },
    ...(options.timers !== undefined
      ? {
          timers: {
            setInterval: (fn: () => void, ms: number) => ({
              id: options.timers?.setInterval(fn, ms),
            }),
            clearInterval: (handle: { readonly id?: unknown }) => {
              options.timers?.clearInterval(handle.id);
            },
          },
        }
      : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  });
  backupManagerRef = backupManager;
  registerBackupHandlers(queue, backupManager);

  const configuredCdnHost = config.tegraCdnHost ?? config.cdnHost;
  const isServerActive = async (serverId: string): Promise<boolean> => {
    try {
      const state = await serverManager.getServerState(serverId);
      return state !== "stopped" && state !== "crashed";
    } catch {
      return true;
    }
  };
  const stateManager = createStateManager({
    logger,
    ...(configuredServersDir && configuredServersDir.length > 0
      ? { serversDir: configuredServersDir }
      : {}),
    ...(configuredCdnHost !== undefined ? { cdnHost: configuredCdnHost } : {}),
    backupHook: backupManager.createBackupHook(),
    isServerActive,
    ...(options.fetch !== undefined ? { fetchImpl: options.fetch } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  });
  registerStateHandlers(queue, stateManager);

  const modpackInstaller = createModpackInstaller({
    stateDir: options.stateDir,
    logger,
    ...(configuredServersDir && configuredServersDir.length > 0
      ? { serversDir: configuredServersDir }
      : {}),
    ...(configuredCdnHost !== undefined ? { cdnHost: configuredCdnHost } : {}),
    isServerActive,
    resolveModpack: (req, signal) => apiClient.resolveModpack(req, signal),
    onProgress: (event) => {
      queue.publish("server.modpack", "server.install_modpack.progress", event, {
        serverId: event.server_id,
      });
    },
    onResult: (event) => {
      queue.publish("server.modpack", "server.install_modpack.result", event, {
        serverId: event.server_id,
      });
    },
    ...(options.fetch !== undefined ? { fetchImpl: options.fetch } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  });
  registerModpackHandlers(queue, modpackInstaller);

  const tunnelManager = createPlayitTunnelManager({
    stateDir: options.stateDir,
    logger,
    ...(options.fetch !== undefined ? { fetchImpl: options.fetch } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  });
  const tunnelServersDir =
    configuredServersDir && configuredServersDir.length > 0
      ? configuredServersDir
      : DEFAULT_SERVERS_DIR;
  const playitAccount = createPlayitAccount({
    stateDir: options.stateDir,
    api: createPlayitApi(options.fetch !== undefined ? { fetchImpl: options.fetch } : {}),
    tunnel: tunnelManager,
    resolveServer: (serverId) => {
      const meta = readServerMetadata(tunnelServersDir, serverId);
      return { name: meta.name, port: meta.port };
    },
    ensureUniquePort: (serverId) => serverManager.ensureUniquePort(serverId),
    logger,
    ...(options.now !== undefined ? { now: options.now } : {}),
  });
  registerTunnelHandlers(queue, tunnelManager, playitAccount);

  const connection = createAgentConnection({
    apiUrl: config.relayUrl,
    agentId,
    logger,
    answerHello: (hello) => signAgentAuth({ agentKeyPair, hello, ts: (options.now ?? Date.now)() }),
    onFrame: (frame) => {
      if (frame.kind === "command") {
        void queue.enqueue(frame);
      }
    },
    ...(options.webSocketFactory !== undefined
      ? { webSocketFactory: options.webSocketFactory }
      : {}),
    ...(options.timers !== undefined ? { timers: options.timers } : {}),
  });
  connectionRef = connection;

  const updater = createAutoUpdater({
    stateDir: options.stateDir,
    env,
    logger,
    ...(config.update?.channel !== undefined ? { channel: config.update.channel } : {}),
    ...(config.update?.auto !== undefined ? { auto: config.update.auto } : {}),
    ...(config.update?.manifestBaseUrl !== undefined
      ? { manifestBaseUrl: config.update.manifestBaseUrl }
      : {}),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    ...(options.timers !== undefined ? { timers: options.timers } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  });

  registerUpdateHandlers(queue, updater);

  let shutdownPromise: Promise<void> | null = null;

  return {
    agentId,
    connection,
    queue,
    trust,
    updater,
    logger,
    ...(serverManager !== undefined ? { serverManager } : {}),
    fileManager,
    stateManager,
    modpackInstaller,
    backupManager,
    tunnelManager,
    sleepManager,
    sleepMonitor,

    start(): void {
      logger.info("Starting tegrad", { agentId });
      connection.start();
      statusWatcher.start();
      sleepMonitor.start();
      sleepManager.start();
      updater.start();
      backupManager.start();
      modpackInstaller.start();
      void tunnelManager.resume();
      if (serverManager !== undefined) {
        const manager = serverManager;
        void applyStartOnBoot({
          stateDir: options.stateDir,
          listServers: () => manager.listServers(),
          startServer: (serverId) => manager.startServer(serverId),
          logger,
        }).catch((error: unknown) => {
          logger.warn("Starting servers with the machine failed", {
            error: error instanceof Error ? error.message : String(error),
          });
        });
      }
    },

    shutdown(drainTimeoutMs: number = SHUTDOWN_DRAIN_TIMEOUT_MS): Promise<void> {
      if (shutdownPromise !== null) {
        return shutdownPromise;
      }
      shutdownPromise = (async () => {
        logger.info("Shutting down tegrad");
        updater.stop();
        statusWatcher.stop();
        sleepMonitor.stop();
        sleepManager.stop();
        backupManager.close();
        await modpackInstaller.close();
        await tunnelManager.close();
        serverManager?.close();
        connection.stop();
        const drained = await queue.drain(drainTimeoutMs);
        if (!drained) {
          logger.warn("Shutdown drain timeout elapsed before active command finished", {
            drainTimeoutMs,
          });
        }
        fileManager.dispose();
        trust.flush();
        logger.info("Shutdown complete");
      })();
      return shutdownPromise;
    },
  };
}

export interface RunAgentLoopOptions extends CreateAgentRuntimeOptions {
  readonly signalTarget?: Pick<NodeJS.Process, "on" | "off">;
  readonly drainTimeoutMs?: number;
}

export async function runAgentLoop(options: RunAgentLoopOptions): Promise<number> {
  const runtime = await createAgentRuntime(options);
  const signalTarget = options.signalTarget ?? process;
  const drainTimeoutMs = options.drainTimeoutMs ?? SHUTDOWN_DRAIN_TIMEOUT_MS;

  return await new Promise<number>((resolve) => {
    let stopping = false;

    const handleSignal = (): void => {
      if (stopping) {
        return;
      }
      stopping = true;
      signalTarget.off("SIGINT", handleSignal);
      signalTarget.off("SIGTERM", handleSignal);
      void runtime.shutdown(drainTimeoutMs).then(() => resolve(0));
    };

    signalTarget.on("SIGINT", handleSignal);
    signalTarget.on("SIGTERM", handleSignal);
    runtime.start();
  });
}
