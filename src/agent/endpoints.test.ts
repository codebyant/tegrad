// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildConnectUrl } from "./connection";
import { loadConfig, StateError, validateRelayUrl } from "./state";

const dirs: string[] = [];

afterEach(() => {
  while (dirs.length > 0) {
    const d = dirs.pop();
    if (d) rmSync(d, { recursive: true, force: true });
  }
});

function stateDir(config?: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-endpoints-test-"));
  dirs.push(dir);
  if (config !== undefined) {
    writeFileSync(join(dir, "config.json"), JSON.stringify(config));
  }
  return dir;
}

describe("api_url / relay_url defaults and overrides", () => {
  test("a missing config.json means production defaults", () => {
    const config = loadConfig(stateDir(), { env: {} });
    expect(config.apiUrl).toBe("https://api.tegramc.com/");
    expect(config.relayUrl).toBe("wss://relay.tegramc.com/");
  });

  test("keys are optional and independent", () => {
    const onlyApi = loadConfig(stateDir({ api_url: "https://api.other.example" }), { env: {} });
    expect(onlyApi.apiUrl).toBe("https://api.other.example/");
    expect(onlyApi.relayUrl).toBe("wss://relay.tegramc.com/");
    const onlyRelay = loadConfig(stateDir({ relay_url: "wss://relay.other.example" }), { env: {} });
    expect(onlyRelay.apiUrl).toBe("https://api.tegramc.com/");
    expect(onlyRelay.relayUrl).toBe("wss://relay.other.example/");
    expect(loadConfig(stateDir({}), { env: {} }).relayUrl).toBe("wss://relay.tegramc.com/");
  });

  test("invalid JSON still errors", () => {
    const dir = stateDir();
    writeFileSync(join(dir, "config.json"), "{nope");
    expect(() => loadConfig(dir, { env: {} })).toThrow(StateError);
  });

  test("insecure urls need TEGRAD_ALLOW_INSECURE=1 and localhost", () => {
    const dev = { api_url: "http://localhost:3000", relay_url: "ws://localhost:3200" };
    expect(() => loadConfig(stateDir(dev), { env: {} })).toThrow(StateError);
    const config = loadConfig(stateDir(dev), { env: { TEGRAD_ALLOW_INSECURE: "1" } });
    expect(config.apiUrl).toBe("http://localhost:3000/");
    expect(config.relayUrl).toBe("ws://localhost:3200/");
    expect(() =>
      loadConfig(stateDir({ relay_url: "ws://relay.example.com" }), {
        env: { TEGRAD_ALLOW_INSECURE: "1" },
      }),
    ).toThrow(StateError);
  });

  test("relay_url rejects credentials and other schemes", () => {
    expect(() => validateRelayUrl("wss://user:pw@relay.example.com", false)).toThrow(StateError);
    expect(() => validateRelayUrl("ftp://relay.example.com", true)).toThrow(StateError);
    expect(() => validateRelayUrl("https://relay.example.com", true)).toThrow(StateError);
    expect(() => validateRelayUrl("http://localhost:3200", true)).toThrow(StateError);
    expect(() => validateRelayUrl("not a url", false)).toThrow(StateError);
  });

  test("buildConnectUrl accepts ws and wss", () => {
    const id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    expect(buildConnectUrl("wss://relay.tegramc.com", id)).toBe(
      `wss://relay.tegramc.com/v1/agents/connect?agent=${id}`,
    );
    expect(buildConnectUrl("ws://127.0.0.1:3200", id)).toBe(
      `ws://127.0.0.1:3200/v1/agents/connect?agent=${id}`,
    );
  });
});
