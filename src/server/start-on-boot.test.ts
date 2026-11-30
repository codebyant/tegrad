// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProtocolError } from "../protocol";
import type { ServerMetadata } from "./registry";
import { applyStartOnBoot, shouldStartOnBoot } from "./start-on-boot";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function stateDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-start-on-boot-"));
  dirs.push(dir);
  return dir;
}

function server(id: string, patch: Partial<ServerMetadata> = {}): ServerMetadata {
  return {
    v: 1,
    id,
    name: id,
    minecraft_version: "1.21.1",
    loader: "fabric",
    loader_version: null,
    memory_mb: 2048,
    jvm_args: [],
    port: 25565,
    created_at: 0,
    ...patch,
  };
}

describe("start on boot", () => {
  test("on always starts, off never, previous follows the last start or stop", () => {
    expect(shouldStartOnBoot(server("a", { start_on_boot: "on" }))).toBe(true);
    expect(shouldStartOnBoot(server("a", { start_on_boot: "off", last_running: true }))).toBe(
      false,
    );
    expect(shouldStartOnBoot(server("a", { start_on_boot: "previous", last_running: true }))).toBe(
      true,
    );
    expect(shouldStartOnBoot(server("a", { last_running: true }))).toBe(true);
    expect(shouldStartOnBoot(server("a"))).toBe(false);
  });

  test("starts the chosen servers once per boot and keeps going past failures", async () => {
    const dir = stateDir();
    const started: string[] = [];
    const servers = [
      server("on", { start_on_boot: "on" }),
      server("off", { start_on_boot: "off", last_running: true }),
      server("was-running", { last_running: true }),
      server("clash", { start_on_boot: "on" }),
      server("already", { start_on_boot: "on" }),
    ];
    let bootId = "boot-1";
    const run = () =>
      applyStartOnBoot({
        stateDir: dir,
        listServers: () => servers,
        readBootId: () => bootId,
        startServer: async (id) => {
          if (id === "clash") throw new ProtocolError("port_in_use", "taken");
          if (id === "already") throw new ProtocolError("server_running", "running");
          started.push(id);
        },
      });

    expect(await run()).toEqual(["on", "was-running"]);
    // tegrad restarted on the same boot: nothing starts again.
    expect(await run()).toEqual([]);
    bootId = "boot-2";
    expect(await run()).toEqual(["on", "was-running"]);
    expect(started).toEqual(["on", "was-running", "on", "was-running"]);
  });

  test("does nothing when the boot cannot be told", async () => {
    const started: string[] = [];
    await applyStartOnBoot({
      stateDir: stateDir(),
      listServers: () => [server("on", { start_on_boot: "on" })],
      readBootId: () => null,
      startServer: async (id) => {
        started.push(id);
      },
    });
    expect(started).toEqual([]);
  });
});
