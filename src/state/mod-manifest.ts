// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { z } from "zod";
import type { Logger } from "../agent/logger";
import { resolveConfinedPath, writeConfinedFileAtomic } from "../files";
import type { ServerModEntry } from "../protocol";
import type { PermissionContext } from "../server/permissions";
import type { ServerMetadata } from "../server/registry";
import { openJar } from "./jar-reader";

/** The Tegra mods manifest of a server, kept next to the other Tegra files. */
export const MODS_MANIFEST_PATH = ".tegra/mods-manifest.json";
export const DISABLED_SUFFIX = ".disabled";
const MODS_DIR = "mods";
const MANIFEST_SCHEMA_VERSION = 1;
/** Jars bigger than this keep their file details but are not opened to read metadata. */
const MAX_METADATA_JAR_BYTES = 256 * 1024 * 1024;

export type ModLoaderKind = "fabric" | "quilt" | "forge" | "neoforge";

export interface JarMetadata {
  readonly mod_id?: string;
  readonly name?: string;
  readonly version?: string;
  readonly authors?: string[];
  readonly description?: string;
  readonly loader?: ModLoaderKind;
}

const manifestEntrySchema = z.object({
  disk_file: z.string().min(1).max(300),
  size_bytes: z.number().int().nonnegative(),
  mtime_ms: z.number().nonnegative(),
  sha1: z.string().regex(/^[0-9a-f]{40}$/),
  cf_fingerprint: z.number().int().nonnegative().max(0xffffffff).optional(),
  mod_id: z.string().max(128).optional(),
  name: z.string().max(256).optional(),
  version: z.string().max(128).optional(),
  authors: z.array(z.string().max(128)).max(16).optional(),
  description: z.string().max(512).optional(),
  loader: z.enum(["fabric", "quilt", "forge", "neoforge"]).optional(),
});

const manifestSchema = z.object({
  schema_version: z.literal(MANIFEST_SCHEMA_VERSION),
  updated_at: z.number(),
  mods: z.array(manifestEntrySchema).max(4000),
});

type ManifestEntry = z.infer<typeof manifestEntrySchema>;

/** A mod as the panel shows it: what Tegra recorded plus what is in the mods folder. */
export interface ServerModView extends ServerModEntry {
  /** False when the jar is renamed to `.disabled`, so the loader skips it. */
  readonly enabled: boolean;
  /** False when Tegra recorded the mod but the file is no longer in the mods folder. */
  readonly present: boolean;
  /** False for a jar someone put in the folder by hand. */
  readonly tracked: boolean;
  readonly size_bytes?: number;
  /** CurseForge fingerprint of the jar, used to find mods that have no project recorded. */
  readonly cf_fingerprint?: number;
  readonly mod_id?: string;
  readonly name?: string;
  readonly version?: string;
  readonly authors?: string[];
  readonly description?: string;
  readonly loader?: ModLoaderKind;
}

function clip(value: unknown, max: number): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  let clean = "";
  for (const ch of value.trim()) {
    const code = ch.charCodeAt(0);
    clean += code < 0x20 || code === 0x7f ? " " : ch;
  }
  clean = clean.replace(/\s+/g, " ").trim();
  if (clean.length === 0) {
    return undefined;
  }
  return clean.length > max ? clean.slice(0, max) : clean;
}

function clipAuthors(values: readonly unknown[]): string[] | undefined {
  const out: string[] = [];
  for (const value of values) {
    const name =
      typeof value === "string"
        ? clip(value, 128)
        : value !== null && typeof value === "object"
          ? clip((value as { name?: unknown }).name, 128)
          : undefined;
    if (name !== undefined && !out.includes(name)) {
      out.push(name);
    }
    if (out.length >= 16) {
      break;
    }
  }
  return out.length > 0 ? out : undefined;
}

function compact(meta: Record<string, unknown>): JarMetadata {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(meta)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out as JarMetadata;
}

function parseJson(bytes: Uint8Array | null): unknown {
  if (bytes === null) {
    return undefined;
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return undefined;
  }
}

/** Reads the first `[[mods]]` table of a Forge or NeoForge `mods.toml`, plus top-level keys. */
export function parseModsToml(text: string): Record<string, string> {
  const top: Record<string, string> = {};
  const mod: Record<string, string> = {};
  let section: "top" | "mod" | "other" = "top";
  let seenMod = false;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] ?? "").trim();
    if (line.length === 0 || line.startsWith("#")) {
      continue;
    }
    if (line.startsWith("[")) {
      const header = line.replace(/\s*#.*$/, "").replace(/\s+/g, "");
      if (header === "[[mods]]" && !seenMod) {
        section = "mod";
        seenMod = true;
      } else {
        section = "other";
      }
      continue;
    }
    const match = /^([A-Za-z0-9_]+)\s*=\s*(.*)$/.exec(line);
    if (match === null) {
      continue;
    }
    const key = match[1] ?? "";
    let raw = (match[2] ?? "").trim();
    let value: string | undefined;
    const triple = raw.startsWith("'''") ? "'''" : raw.startsWith('"""') ? '"""' : null;
    if (triple !== null) {
      raw = raw.slice(3);
      const parts: string[] = [];
      let end = raw.indexOf(triple);
      while (end < 0 && i + 1 < lines.length) {
        parts.push(raw);
        i++;
        raw = lines[i] ?? "";
        end = raw.indexOf(triple);
      }
      parts.push(end >= 0 ? raw.slice(0, end) : raw);
      value = parts.join("\n");
    } else if (raw.startsWith('"')) {
      const end = raw.indexOf('"', 1);
      value = end > 0 ? raw.slice(1, end) : undefined;
    } else if (raw.startsWith("'")) {
      const end = raw.indexOf("'", 1);
      value = end > 0 ? raw.slice(1, end) : undefined;
    }
    if (value === undefined) {
      continue;
    }
    if (section === "mod" && !(key in mod)) {
      mod[key] = value;
    } else if (section === "top" && !(key in top)) {
      top[key] = value;
    }
  }
  return { ...top, ...mod };
}

function manifestVersion(bytes: Uint8Array | null): string | undefined {
  if (bytes === null) {
    return undefined;
  }
  const text = new TextDecoder().decode(bytes);
  const match = /^Implementation-Version:\s*(.+)$/im.exec(text);
  return match ? clip(match[1], 128) : undefined;
}

/** Name, version and authors a mod declares inside its jar, for every loader Tegra supports. */
export function readJarMetadata(buffer: Uint8Array): JarMetadata {
  const jar = openJar(buffer);
  if (jar === null) {
    return {};
  }
  const read = (entryName: string): Uint8Array | null => jar.read(entryName);

  const fabric = parseJson(read("fabric.mod.json")) as Record<string, unknown> | undefined;
  if (fabric && typeof fabric === "object") {
    return compact({
      mod_id: clip(fabric.id, 128),
      name: clip(fabric.name, 256),
      version: clip(fabric.version, 128),
      authors: Array.isArray(fabric.authors) ? clipAuthors(fabric.authors) : undefined,
      description: clip(fabric.description, 512),
      loader: "fabric",
    });
  }

  const quilt = parseJson(read("quilt.mod.json")) as
    | { quilt_loader?: Record<string, unknown> }
    | undefined;
  if (quilt?.quilt_loader && typeof quilt.quilt_loader === "object") {
    const loader = quilt.quilt_loader;
    const metadata = (loader.metadata ?? {}) as Record<string, unknown>;
    const contributors =
      metadata.contributors && typeof metadata.contributors === "object"
        ? Object.keys(metadata.contributors as object)
        : [];
    return compact({
      mod_id: clip(loader.id, 128),
      name: clip(metadata.name, 256),
      version: clip(loader.version, 128),
      authors: clipAuthors(contributors),
      description: clip(metadata.description, 512),
      loader: "quilt",
    });
  }

  for (const [entry, loader] of [
    ["META-INF/neoforge.mods.toml", "neoforge"],
    ["META-INF/mods.toml", "forge"],
  ] as const) {
    const bytes = read(entry);
    if (bytes === null) {
      continue;
    }
    const toml = parseModsToml(new TextDecoder().decode(bytes));
    let version = toml.version;
    if (version === undefined || version.includes("${")) {
      version = manifestVersion(read("META-INF/MANIFEST.MF"));
    }
    return compact({
      mod_id: clip(toml.modId, 128),
      name: clip(toml.displayName, 256),
      version: clip(version, 128),
      authors: toml.authors !== undefined ? clipAuthors(toml.authors.split(/,\s*/)) : undefined,
      description: clip(toml.description, 512),
      loader,
    });
  }

  const legacy = parseJson(read("mcmod.info"));
  const first = (
    Array.isArray(legacy)
      ? legacy[0]
      : (legacy as { modList?: unknown[] } | undefined)?.modList?.[0]
  ) as Record<string, unknown> | undefined;
  if (first && typeof first === "object") {
    return compact({
      mod_id: clip(first.modid, 128),
      name: clip(first.name, 256),
      version: clip(first.version, 128),
      authors: Array.isArray(first.authorList) ? clipAuthors(first.authorList) : undefined,
      description: clip(first.description, 512),
      loader: "forge",
    });
  }
  return {};
}

/**
 * The fingerprint CurseForge indexes files by: 32-bit MurmurHash2 with seed 1 over the
 * file's bytes, leaving out tabs, line feeds, carriage returns and spaces.
 */
export function curseforgeFingerprint(data: Uint8Array): number {
  const kept = new Uint8Array(data.byteLength);
  let length = 0;
  for (const byte of data) {
    if (byte !== 9 && byte !== 10 && byte !== 13 && byte !== 32) {
      kept[length++] = byte;
    }
  }
  const m = 0x5bd1e995;
  let h = (1 ^ length) >>> 0;
  let i = 0;
  while (length - i >= 4) {
    let k =
      (kept[i] ?? 0) |
      ((kept[i + 1] ?? 0) << 8) |
      ((kept[i + 2] ?? 0) << 16) |
      ((kept[i + 3] ?? 0) << 24);
    k = Math.imul(k, m);
    k ^= k >>> 24;
    k = Math.imul(k, m);
    h = Math.imul(h, m) ^ k;
    i += 4;
  }
  const rest = length - i;
  if (rest === 3) h ^= (kept[i + 2] ?? 0) << 16;
  if (rest >= 2) h ^= (kept[i + 1] ?? 0) << 8;
  if (rest >= 1) {
    h ^= kept[i] ?? 0;
    h = Math.imul(h, m);
  }
  h ^= h >>> 13;
  h = Math.imul(h, m);
  h ^= h >>> 15;
  return h >>> 0;
}

/** The name Tegra records for a jar, without the `.disabled` suffix. */
export function baseModFileName(diskName: string): string {
  return diskName.toLowerCase().endsWith(DISABLED_SUFFIX)
    ? diskName.slice(0, -DISABLED_SUFFIX.length)
    : diskName;
}

function isModFile(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith(".jar") || lower.endsWith(`.jar${DISABLED_SUFFIX}`);
}

function readManifest(serversDir: string, serverId: string): Map<string, ManifestEntry> {
  try {
    const resolved = resolveConfinedPath({
      serversBaseDir: serversDir,
      serverId,
      relPath: MODS_MANIFEST_PATH,
    });
    if (!existsSync(resolved.fullPath)) {
      return new Map();
    }
    const parsed = manifestSchema.safeParse(JSON.parse(readFileSync(resolved.fullPath, "utf8")));
    if (!parsed.success) {
      return new Map();
    }
    return new Map(parsed.data.mods.map((entry) => [entry.disk_file, entry]));
  } catch {
    return new Map();
  }
}

function writeManifest(
  serversDir: string,
  serverId: string,
  entries: readonly ManifestEntry[],
  now: number,
  permissions: PermissionContext | undefined,
): void {
  const resolved = resolveConfinedPath({
    serversBaseDir: serversDir,
    serverId,
    relPath: MODS_MANIFEST_PATH,
  });
  const body = {
    schema_version: MANIFEST_SCHEMA_VERSION,
    updated_at: now,
    mods: [...entries].sort((a, b) => a.disk_file.localeCompare(b.disk_file)),
  };
  writeConfinedFileAtomic(
    resolved,
    new TextEncoder().encode(`${JSON.stringify(body, null, 2)}\n`),
    {
      createParents: true,
      ...(permissions !== undefined ? { permissions } : {}),
    },
  );
}

function yieldToEventLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

export interface ScanServerModsOptions {
  readonly serversDir: string;
  readonly serverId: string;
  readonly meta: ServerMetadata;
  readonly permissions?: PermissionContext;
  readonly logger?: Logger;
  readonly now?: () => number;
}

/**
 * Lists the mods folder against what Tegra recorded and refreshes the mods manifest. Jars are
 * opened only when they are new or changed since the last scan, one at a time with a pause in
 * between, so a big modpack does not hold the agent while it is read.
 */
export async function scanServerMods(options: ScanServerModsOptions): Promise<ServerModView[]> {
  const { serversDir, serverId, meta } = options;
  const recorded = meta.mods ?? [];
  const modsDir = resolveConfinedPath({
    serversBaseDir: serversDir,
    serverId,
    relPath: MODS_DIR,
  });

  const diskNames: string[] = [];
  if (existsSync(modsDir.fullPath)) {
    for (const entry of readdirSync(modsDir.fullPath, { withFileTypes: true })) {
      if (entry.isFile() && isModFile(entry.name)) {
        diskNames.push(entry.name);
      }
    }
  }
  diskNames.sort((a, b) => a.localeCompare(b));

  const cached = readManifest(serversDir, serverId);
  const fresh: ManifestEntry[] = [];
  let changed = cached.size !== diskNames.length;

  for (const diskName of diskNames) {
    const fullPath = `${modsDir.fullPath}/${diskName}`;
    let stats: ReturnType<typeof lstatSync>;
    try {
      stats = lstatSync(fullPath);
    } catch {
      continue;
    }
    if (!stats.isFile() || stats.isSymbolicLink()) {
      continue;
    }
    const previous = cached.get(diskName);
    if (
      previous !== undefined &&
      previous.size_bytes === stats.size &&
      previous.mtime_ms === Math.floor(stats.mtimeMs) &&
      previous.cf_fingerprint !== undefined
    ) {
      fresh.push(previous);
      continue;
    }
    changed = true;
    await yieldToEventLoop();
    let entry: ManifestEntry;
    try {
      const data = new Uint8Array(await Bun.file(fullPath).arrayBuffer());
      const metadata = stats.size <= MAX_METADATA_JAR_BYTES ? readJarMetadata(data) : {};
      entry = {
        disk_file: diskName,
        size_bytes: stats.size,
        mtime_ms: Math.floor(stats.mtimeMs),
        sha1: createHash("sha1").update(data).digest("hex"),
        cf_fingerprint: curseforgeFingerprint(data),
        ...metadata,
      };
    } catch (err) {
      options.logger?.warn("Could not read a server mod", {
        serverId,
        file: diskName,
        error: err instanceof Error ? err.message : String(err),
      });
      continue;
    }
    fresh.push(entry);
  }

  if (changed) {
    try {
      writeManifest(serversDir, serverId, fresh, (options.now ?? Date.now)(), options.permissions);
    } catch (err) {
      options.logger?.warn("Could not save the server mods manifest", {
        serverId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const byBase = new Map<string, ManifestEntry>();
  for (const entry of fresh) {
    const base = baseModFileName(entry.disk_file);
    const existing = byBase.get(base);
    // When both `x.jar` and `x.jar.disabled` exist, the enabled one is what the loader reads.
    if (existing === undefined || existing.disk_file.endsWith(DISABLED_SUFFIX)) {
      byBase.set(base, entry);
    }
  }

  const describe = (entry: ManifestEntry | undefined) => {
    if (entry === undefined) {
      return {};
    }
    const { disk_file: _disk, mtime_ms: _mtime, sha1: _sha1, ...rest } = entry;
    return rest;
  };

  const views: ServerModView[] = [];
  const seen = new Set<string>();
  for (const mod of recorded) {
    const disk = byBase.get(mod.file);
    seen.add(mod.file);
    views.push({
      ...mod,
      ...describe(disk),
      ...(mod.sha1 === undefined && disk !== undefined ? { sha1: disk.sha1 } : {}),
      enabled: disk === undefined || !disk.disk_file.endsWith(DISABLED_SUFFIX),
      present: disk !== undefined,
      tracked: true,
    });
  }
  for (const [base, disk] of byBase) {
    if (seen.has(base)) {
      continue;
    }
    views.push({
      file: base,
      source: "local",
      layer: "user",
      sha1: disk.sha1,
      ...describe(disk),
      enabled: !disk.disk_file.endsWith(DISABLED_SUFFIX),
      present: true,
      tracked: false,
    });
  }
  return views.sort((a, b) => a.file.localeCompare(b.file));
}
