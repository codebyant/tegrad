// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

export {
  type ChangeServerRuntimeDeps,
  changeServerRuntime,
} from "./change-runtime";
export {
  type ConsoleEventEmitter,
  type ConsoleLinesEvent,
  type ConsoleSubscriptionManager,
  type ConsoleSubscriptionManagerOptions,
  type ConsoleTimerHandle,
  type ConsoleTimerProvider,
  createConsoleSubscriptionManager,
  DEFAULT_CONSOLE_POLL_MS,
  defaultConsoleTimers,
  defaultWriteFifo,
  type FifoWriter,
  MAX_BYTES_PER_EVENT,
  MAX_LINES_PER_EVENT,
  MAX_LINES_PER_SECOND,
  type SendConsoleLineOptions,
  sendConsoleLine,
} from "./console";
export {
  compareHexDigests,
  DEFAULT_DOWNLOAD_TIMEOUT_MS,
  DEFAULT_MAX_BINARY_BYTES,
  DEFAULT_MAX_JSON_BYTES,
  DEFAULT_MAX_REDIRECTS,
  DEFAULT_MAX_TEXT_BYTES,
  type DownloadVerifiedFileOptions,
  downloadVerifiedFile,
  type FetchAllowlistOptions,
  type FetchLike,
  fetchJsonWithAllowlist,
  fetchSidecarHash,
  fetchTextWithAllowlist,
  fetchWithAllowlist,
  type HashAlgorithm,
  normalizeExpectedHash,
  validateDownloadUrl,
} from "./download";
export {
  assertValidServerId,
  DEFAULT_RUN_DIR,
  DEFAULT_SERVERS_DIR,
  formatPermsUnit,
  formatServiceUnit,
  formatSocketUnit,
  resolveFifoPath,
  resolveServerDir,
  resolveServerSubpath,
  SERVER_ID_REGEX,
  serverIdSchema,
} from "./id";
export {
  ADOPTIUM_ALLOWED_HOSTS,
  type EnsureJavaRuntimeOptions,
  ensureJavaRuntime,
  getJavaBinPath,
  getRuntimeJavaDir,
  type JavaMajor,
  type ManagedJavaRuntime,
  type RunFixedLike,
  resolveAdoptiumArch,
  selectJavaMajor,
} from "./java";
export {
  type InstallLoaderOptions,
  installServerLoader,
  LOADER_ALLOWED_HOSTS,
  type LoaderInstallResult,
} from "./loaders";
export {
  checkMemoryForServer,
  DEFAULT_MEMINFO_PATH,
  type Meminfo,
  type MemoryCheckParams,
  parseMeminfo,
  RESERVED_SYSTEM_MEMORY_MB,
  readMeminfo,
} from "./memory";
export {
  type ListeningPorts,
  nextFreeServerPort,
  PORT_SEARCH_LIMIT,
  readListeningTcpPorts,
} from "./ports";
export {
  DEFAULT_PERMS_TIMEOUT_MS,
  DEFAULT_PERMS_UNIT_PATHS,
  type MakeServerReadableLike,
  type MakeServerReadableOptions,
  makeServerReadable,
} from "./readable";
export {
  EULA_FILE,
  getEffectiveLaunchTarget,
  isEulaAccepted,
  listServerMetadata,
  readServerMetadata,
  SERVER_METADATA_FILE,
  SERVER_PROPERTIES_FILE,
  type ServerMetadata,
  serverLaunchTargetSchema,
  serverMetadataSchema,
  type UpdateServerPropertiesOptions,
  writeEulaFile,
  writeServerMetadata,
  writeServerProperties,
} from "./registry";
export {
  createServerManager,
  type PortMove,
  registerServerHandlers,
  type ServerHandlerHooks,
  type ServerManager,
  type ServerManagerOptions,
  type ServerStatusReport,
} from "./runtime";
export {
  applyStartOnBoot,
  readLinuxBootId,
  START_ON_BOOT_FILENAME,
  type StartOnBootOptions,
  shouldStartOnBoot,
} from "./start-on-boot";
export {
  ALLOWED_XX_BOOLEAN_FLAGS,
  ALLOWED_XX_VALUE_KEYS,
  MAX_JVM_ARG_LENGTH,
  posixSingleQuote,
  type RenderStartScriptParams,
  renderStartScript,
  type ServerLaunchTarget,
  validateJvmArgs,
  validateLaunchTarget,
  validateSingleJvmArg,
  writeStartScript,
} from "./start-script";
export {
  createServerStatsCollector,
  getUnitStats,
  parseActiveEnterTimestampMs,
  parseSystemdStatsOutput,
  type ServerStatsCollector,
  type ServerStatsCollectorOptions,
  type SystemdUnitStats,
} from "./stats";
export {
  createServerStatusWatcher,
  DEFAULT_STATUS_POLL_INTERVAL_MS,
  mapUnitState,
  type ServerStatusWatcher,
  type StatusWatcherOptions,
  type StatusWatcherTimers,
} from "./status-watcher";
export {
  computeMemoryMaxMb,
  DEFAULT_STOP_POLL_INTERVAL_MS,
  DEFAULT_STOP_TIMEOUT_MS,
  getUnitStatus,
  isUnitActive,
  isUnitStopped,
  MEMORY_MAX_MULTIPLIER,
  parseSystemdShowOutput,
  type StartServerUnitOptions,
  type StopServerUnitOptions,
  type SystemdUnitStatus,
  startServerUnit,
  stopServerUnit,
} from "./systemd";
