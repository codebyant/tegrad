// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readSleepProperties, readWhitelistNames } from "./server-files";

const tempDirs: string[] = [];

function makeServerDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-sleep-files-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("whitelist.json", () => {
  test("returns the player names, skipping entries without a name", () => {
    const dir = makeServerDir();
    writeFileSync(
      join(dir, "whitelist.json"),
      JSON.stringify([
        { uuid: "0".repeat(32), name: "Ana" },
        { uuid: "1".repeat(32), name: "Bob_2" },
        { uuid: "2".repeat(32) },
        { uuid: "3".repeat(32), name: 7 },
        "not an entry",
      ]),
    );

    expect(readWhitelistNames(dir)).toEqual(["Ana", "Bob_2"]);
  });

  test("a missing file reads as null", () => {
    expect(readWhitelistNames(makeServerDir())).toBeNull();
  });

  test("an invalid file reads as null", () => {
    const dir = makeServerDir();
    writeFileSync(join(dir, "whitelist.json"), "{not json");
    expect(readWhitelistNames(dir)).toBeNull();

    writeFileSync(join(dir, "whitelist.json"), JSON.stringify({ names: ["Ana"] }));
    expect(readWhitelistNames(dir)).toBeNull();
  });

  test.skipIf(process.platform !== "linux")(
    "a symbolic link outside the server reads as null",
    () => {
      const dir = makeServerDir();
      const outside = makeServerDir();
      const target = join(outside, "whitelist.json");
      writeFileSync(target, JSON.stringify([{ name: "Ana" }]));
      symlinkSync(target, join(dir, "whitelist.json"));

      expect(readWhitelistNames(dir)).toBeNull();
    },
  );
});

describe("server.properties", () => {
  test("reads the values the listener needs", () => {
    const dir = makeServerDir();
    writeFileSync(
      join(dir, "server.properties"),
      [
        "#Minecraft server properties",
        "server-port=25565",
        "server-ip=10.0.0.5",
        "motd=Hello   world",
        "max-players=30",
        "",
      ].join("\n"),
    );

    expect(readSleepProperties(dir)).toEqual({
      server_ip: "10.0.0.5",
      max_players: 30,
      motd: "Hello   world",
    });
  });

  test("an invalid max-players and an unset server-ip fall back to the defaults", () => {
    const dir = makeServerDir();
    writeFileSync(join(dir, "server.properties"), "max-players=many\nmotd=Hi\n");

    expect(readSleepProperties(dir)).toEqual({
      server_ip: "",
      max_players: 20,
      motd: "Hi",
    });

    writeFileSync(join(dir, "server.properties"), "max-players=100001\n");
    expect(readSleepProperties(dir).max_players).toBe(20);

    writeFileSync(join(dir, "server.properties"), "max-players=0\n");
    expect(readSleepProperties(dir).max_players).toBe(0);
  });

  test("escapes are undone and a repeated key keeps the last value, like the game", () => {
    const dir = makeServerDir();
    writeFileSync(
      join(dir, "server.properties"),
      [
        "motd=first",
        "max-players=5",
        "motd=Servidor do Jo\\u00e3o \\",
        "    na casa",
        "max-players=8",
        "",
      ].join("\n"),
    );

    expect(readSleepProperties(dir)).toEqual({
      server_ip: "",
      max_players: 8,
      motd: "Servidor do João na casa",
    });
  });

  test("a missing file reads as the defaults", () => {
    expect(readSleepProperties(makeServerDir())).toEqual({
      server_ip: "",
      max_players: 20,
      motd: null,
    });
  });
});
