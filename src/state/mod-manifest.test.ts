// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createZipBuffer } from "../files";
import type { FetchLike } from "../server/download";
import { type ServerMetadata, writeServerMetadata } from "../server/registry";
import { createStateManager } from "./manager";
import {
  curseforgeFingerprint,
  MODS_MANIFEST_PATH,
  parseModsToml,
  readJarMetadata,
} from "./mod-manifest";

const tempDirs: string[] = [];
const encode = (text: string) => new TextEncoder().encode(text);

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeServer(overrides: Partial<ServerMetadata> = {}): string {
  const serversDir = mkdtempSync(join(tmpdir(), "tegrad-mods-"));
  tempDirs.push(serversDir);
  mkdirSync(join(serversDir, "srv", "mods"), { recursive: true });
  writeServerMetadata(serversDir, {
    v: 1,
    id: "srv",
    name: "Test",
    minecraft_version: "1.21.1",
    loader: "neoforge",
    loader_version: "21.1.0",
    memory_mb: 2048,
    jvm_args: [],
    port: 25565,
    created_at: 1_700_000_000_000,
    ...overrides,
  });
  return serversDir;
}

function fabricJar(id: string, version: string): Uint8Array {
  return createZipBuffer([
    {
      name: "fabric.mod.json",
      data: encode(
        JSON.stringify({ id, name: `${id} mod`, version, authors: ["Ana", { name: "Bia" }] }),
      ),
    },
  ]);
}

const sha1 = (data: Uint8Array) => createHash("sha1").update(data).digest("hex");
const sha256 = (data: Uint8Array) => createHash("sha256").update(data).digest("hex");

describe("jar metadata", () => {
  test("reads fabric.mod.json", () => {
    expect(readJarMetadata(fabricJar("sodium", "0.6.0"))).toEqual({
      mod_id: "sodium",
      name: "sodium mod",
      version: "0.6.0",
      authors: ["Ana", "Bia"],
      loader: "fabric",
    });
  });

  test("reads neoforge.mods.toml and takes a jarVersion placeholder from the manifest", () => {
    const jar = createZipBuffer([
      {
        name: "META-INF/neoforge.mods.toml",
        data: encode(
          [
            'modLoader="javafml"',
            "[[mods]]",
            'modId="create"',
            'version="$' + '{file.jarVersion}"',
            'displayName="Create"',
            'authors="simibubi, Tropheus Jay"',
            "description='''",
            "Building tools",
            "and contraptions'''",
            "[[dependencies.create]]",
            'modId="neoforge"',
          ].join("\n"),
        ),
      },
      {
        name: "META-INF/MANIFEST.MF",
        data: encode("Manifest-Version: 1.0\r\nImplementation-Version: 6.0.4\r\n"),
      },
    ]);
    expect(readJarMetadata(jar)).toEqual({
      mod_id: "create",
      name: "Create",
      version: "6.0.4",
      authors: ["simibubi", "Tropheus Jay"],
      description: "Building tools and contraptions",
      loader: "neoforge",
    });
  });

  test("reads a [[mods]] header followed by a comment", () => {
    const toml = [
      'modLoader="javafml" #mandatory',
      "[[mods]] #mandatory",
      'modId="cleanswing" #mandatory',
    ];
    expect(parseModsToml(toml.join("\n")).modId).toBe("cleanswing");
  });

  test("reads a real jar with directory entries that have a size", () => {
    const jar = createZipBuffer([
      { name: "META-INF/", data: new Uint8Array() },
      {
        name: "META-INF/neoforge.mods.toml",
        data: encode(["[[mods]]", 'modId="clumps"', 'version="19.0.0.1"'].join("\n")),
      },
    ]);
    // Same quirk as jars built by Gradle: the directory entry claims two compressed bytes.
    const view = new DataView(jar.buffer, jar.byteOffset, jar.byteLength);
    for (let at = jar.byteLength - 22; at >= 0; at--) {
      if (
        view.getUint32(at, true) === 0x02014b50 &&
        view.getUint16(at + 28, true) === 9 &&
        new TextDecoder().decode(jar.subarray(at + 46, at + 46 + 9)) === "META-INF/"
      ) {
        view.setUint32(at + 20, 2, true);
        break;
      }
    }
    expect(readJarMetadata(jar)).toMatchObject({ mod_id: "clumps", version: "19.0.0.1" });
  });

  test("keeps the first [[mods]] table only", () => {
    expect(parseModsToml('[[mods]]\nmodId="a"\n[[mods]]\nmodId="b"\n').modId).toBe("a");
  });

  test("a file that is not a zip has no metadata", () => {
    expect(readJarMetadata(encode("not a jar"))).toEqual({});
  });
});

describe("server mods list", () => {
  test("shows recorded, hand-placed, disabled and missing mods and writes the manifest", async () => {
    const serversDir = makeServer({
      mods: [
        {
          file: "tracked.jar",
          source: "modrinth",
          project_id: "p1",
          version_id: "v1",
          layer: "origin",
        },
        { file: "gone.jar", source: "curseforge", project_id: "2", layer: "user" },
      ],
    });
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "tracked.jar"), fabricJar("tracked", "1.0"));
    writeFileSync(join(mods, "manual.jar.disabled"), fabricJar("manual", "2.0"));
    writeFileSync(join(mods, "notes.txt"), "ignored");

    const mgr = createStateManager({ serversDir });
    const list = await mgr.listMods("srv");
    const byFile = new Map(list.mods.map((m) => [m.file, m]));

    expect([...byFile.keys()]).toEqual(["gone.jar", "manual.jar", "tracked.jar"]);
    expect(byFile.get("tracked.jar")).toMatchObject({
      layer: "origin",
      project_id: "p1",
      name: "tracked mod",
      version: "1.0",
      enabled: true,
      present: true,
      tracked: true,
    });
    expect(byFile.get("manual.jar")).toMatchObject({
      source: "local",
      layer: "user",
      name: "manual mod",
      enabled: false,
      present: true,
      tracked: false,
    });
    expect(byFile.get("gone.jar")).toMatchObject({ present: false, tracked: true });

    const manifest = JSON.parse(readFileSync(join(serversDir, "srv", MODS_MANIFEST_PATH), "utf8"));
    expect(manifest.schema_version).toBe(1);
    expect(manifest.mods.map((m: { disk_file: string }) => m.disk_file)).toEqual([
      "manual.jar.disabled",
      "tracked.jar",
    ]);
  });

  test("reuses the manifest for jars that did not change", async () => {
    const serversDir = makeServer();
    const jarPath = join(serversDir, "srv", "mods", "a.jar");
    writeFileSync(jarPath, fabricJar("a", "1.0"));
    const mgr = createStateManager({ serversDir });
    await mgr.listMods("srv");

    // Same size and time, different content: the cached details stay.
    const stamp = new Date(1_700_000_000_000);
    utimesSync(jarPath, stamp, stamp);
    await mgr.listMods("srv");
    writeFileSync(jarPath, fabricJar("b", "1.0"));
    utimesSync(jarPath, stamp, stamp);
    expect((await mgr.listMods("srv")).mods[0]?.mod_id).toBe("a");

    utimesSync(jarPath, new Date(), new Date());
    expect((await mgr.listMods("srv")).mods[0]?.mod_id).toBe("b");
  });
});

describe("server mods toggle and replace", () => {
  function fetchFor(url: string, data: Uint8Array): FetchLike {
    return async (input) =>
      (typeof input === "string" ? input : input.toString()) === url
        ? new Response(data, { status: 200 })
        : new Response("Not Found", { status: 404 });
  }

  test("disables and enables a mod by renaming it", async () => {
    const serversDir = makeServer();
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "a.jar"), fabricJar("a", "1.0"));
    const mgr = createStateManager({ serversDir });

    expect(mgr.toggleMod({ server_id: "srv", file: "a.jar", enabled: false }).enabled).toBe(false);
    expect(existsSync(join(mods, "a.jar"))).toBe(false);
    expect(existsSync(join(mods, "a.jar.disabled"))).toBe(true);

    mgr.toggleMod({ server_id: "srv", file: "a.jar", enabled: true });
    expect(existsSync(join(mods, "a.jar"))).toBe(true);

    expect(() => mgr.toggleMod({ server_id: "srv", file: "missing.jar", enabled: true })).toThrow(
      expect.objectContaining({ code: "mod_not_found" }),
    );
  });

  test("refuses to toggle when both copies exist", () => {
    const serversDir = makeServer();
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "a.jar"), "x");
    writeFileSync(join(mods, "a.jar.disabled"), "y");
    const mgr = createStateManager({ serversDir });
    expect(() => mgr.toggleMod({ server_id: "srv", file: "a.jar", enabled: false })).toThrow(
      expect.objectContaining({ code: "mod_conflict" }),
    );
  });

  test("changes the version of a modpack mod, keeping its layer and its disabled state", async () => {
    const serversDir = makeServer({
      origin: { kind: "modpack", source: "modrinth", modpack_id: "pack", version_id: "1" },
      mods: [
        {
          file: "a-1.0.jar",
          source: "modrinth",
          project_id: "pa",
          version_id: "v1",
          layer: "origin",
        },
      ],
    });
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "a-1.0.jar.disabled"), fabricJar("a", "1.0"));
    const next = fabricJar("a", "2.0");
    const url = "https://cdn.modrinth.com/a-2.0.jar";
    const mgr = createStateManager({ serversDir, fetchImpl: fetchFor(url, next) });

    const result = await mgr.replaceMod({
      server_id: "srv",
      old_file: "a-1.0.jar",
      file: "a-2.0.jar",
      url,
      source: "modrinth",
      project_id: "pa",
      version_id: "v2",
      sha256: sha256(next),
    });

    expect(result.mod).toMatchObject({
      file: "a-2.0.jar",
      version_id: "v2",
      layer: "origin",
      sha1: sha1(next),
    });
    expect(result.enabled).toBe(false);
    expect(existsSync(join(mods, "a-1.0.jar.disabled"))).toBe(false);
    expect(existsSync(join(mods, "a-2.0.jar.disabled"))).toBe(true);

    const list = await mgr.listMods("srv");
    expect(list.mods).toHaveLength(1);
    expect(list.mods[0]).toMatchObject({ file: "a-2.0.jar", version: "2.0", enabled: false });
  });

  test("keeps the old file when the new download fails", async () => {
    const serversDir = makeServer();
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "a.jar"), "old");
    const mgr = createStateManager({
      serversDir,
      fetchImpl: fetchFor("https://x.invalid/", encode("")),
    });

    await expect(
      mgr.replaceMod({
        server_id: "srv",
        old_file: "a.jar",
        file: "b.jar",
        url: "https://cdn.modrinth.com/b.jar",
        source: "modrinth",
        sha256: "0".repeat(64),
      }),
    ).rejects.toBeDefined();
    expect(readFileSync(join(mods, "a.jar"), "utf8")).toBe("old");
    expect(existsSync(join(mods, "b.jar"))).toBe(false);
  });

  test("removing a disabled mod deletes its disabled copy", async () => {
    const serversDir = makeServer({
      mods: [{ file: "a.jar", source: "local", layer: "user" }],
    });
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "a.jar.disabled"), "x");
    const mgr = createStateManager({ serversDir });
    expect(mgr.removeMod({ server_id: "srv", file: "a.jar" }).removed).toBe(true);
    expect(existsSync(join(mods, "a.jar.disabled"))).toBe(false);
    expect((await mgr.listMods("srv")).mods).toEqual([]);
  });
});

describe("curseforge fingerprint", () => {
  test("leaves whitespace bytes out", () => {
    expect(curseforgeFingerprint(encode("a b\tc\r\nd"))).toBe(
      curseforgeFingerprint(encode("abcd")),
    );
  });

  test("covers every tail length", () => {
    const seen = new Set(
      ["", "a", "ab", "abc", "abcd", "abcde"].map((s) => curseforgeFingerprint(encode(s))),
    );
    expect(seen.size).toBe(6);
  });
});

describe("server mods identify", () => {
  test("links mods with no project and keeps projects already recorded", async () => {
    const serversDir = makeServer({
      mods: [
        { file: "pack.jar", source: "curseforge", layer: "origin" },
        { file: "known.jar", source: "modrinth", project_id: "keep", layer: "user" },
      ],
    });
    const mods = join(serversDir, "srv", "mods");
    writeFileSync(join(mods, "pack.jar"), "a");
    writeFileSync(join(mods, "known.jar"), "b");
    writeFileSync(join(mods, "hand.jar.disabled"), "c");
    const mgr = createStateManager({ serversDir });

    const result = mgr.identifyMods({
      server_id: "srv",
      mods: [
        { file: "pack.jar", source: "curseforge", project_id: "238222", version_id: "5101366" },
        { file: "known.jar", source: "modrinth", project_id: "other" },
        { file: "hand.jar", source: "modrinth", project_id: "P7dR8mSH", version_id: "v9" },
        { file: "ghost.jar", source: "modrinth", project_id: "x" },
      ],
    });
    expect(result.updated).toBe(2);

    const byFile = new Map((await mgr.listMods("srv")).mods.map((m) => [m.file, m]));
    expect(byFile.get("pack.jar")).toMatchObject({
      project_id: "238222",
      version_id: "5101366",
      layer: "origin",
    });
    expect(byFile.get("known.jar")?.project_id).toBe("keep");
    expect(byFile.get("hand.jar")).toMatchObject({
      project_id: "P7dR8mSH",
      tracked: true,
      enabled: false,
    });
    expect(byFile.has("ghost.jar")).toBe(false);
    expect(byFile.get("pack.jar")?.cf_fingerprint).toBe(curseforgeFingerprint(encode("a")));
  });
});
