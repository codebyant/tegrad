// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type CommandHandler,
  type CommandHandlerContext,
  getStatePaths,
  type TimerProvider,
} from "../agent";
import { ready, signingKeyPairFromSeed } from "../crypto";
import {
  AGENT_FEATURES,
  agentUpdateApplyBodySchema,
  agentUpdateCheckBodySchema,
  agentUpdateStatusSchema,
  type OpenedCommand,
} from "../protocol";
import {
  APPLY_GRACE_MS,
  type AutoUpdater,
  buildManifestUrl,
  computeBytesSha256,
  createAutoUpdater,
  defaultManifestBaseUrl,
  FAILED_UPDATE_RETRY_MS,
  READY_FILE_NAME,
  registerUpdateHandlers,
  signManifest,
} from "./index";
import { setEmbeddedReleaseKeyForTests, TEST_RELEASE_PUBLIC_KEY_BASE64URL } from "./release-key";

const SEED = new Uint8Array(32).fill(0x42);
const BINARY = new TextEncoder().encode("new agent binary");
const tempDirs: string[] = [];

beforeAll(async () => {
  await ready();
  setEmbeddedReleaseKeyForTests(TEST_RELEASE_PUBLIC_KEY_BASE64URL);
});

afterAll(() => {
  setEmbeddedReleaseKeyForTests(null);
});

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface World {
  readonly stateDir: string;
  clock: number;
  release: string;
  manifestStatus: number;
  binary: Uint8Array;
  /** Resolves the binary download; null answers right away. */
  hold: Promise<void> | null;
  readonly fetched: string[];
  readonly timers: { fn: () => void; ms: number }[];
  start(version: string): AutoUpdater;
}

function makeWorld(): World {
  const stateDir = mkdtempSync(join(tmpdir(), "tegrad-update-cmd-"));
  tempDirs.push(stateDir);
  const world: World = {
    stateDir,
    clock: 1_800_000_000_000,
    release: "1.2.2",
    manifestStatus: 200,
    binary: BINARY,
    hold: null,
    fetched: [],
    timers: [],
    start(version) {
      const timers: TimerProvider = {
        setTimeout(fn, ms) {
          const entry = { fn, ms };
          world.timers.push(entry);
          return entry;
        },
        clearTimeout() {},
        setInterval: () => 0,
        clearInterval() {},
        now: () => world.clock,
      };
      return createAutoUpdater({
        stateDir,
        currentVersion: version,
        arch: "linux-x64",
        env: { TEGRAD_ALLOW_TEST_RELEASE_KEY: "1" },
        now: () => world.clock,
        timers,
        fetch: async (input) => {
          const url = String(input);
          world.fetched.push(url);
          if (!url.endsWith("/stable.json")) {
            await world.hold;
            return new Response(world.binary);
          }
          if (world.manifestStatus !== 200) {
            return new Response("", { status: world.manifestStatus });
          }
          const asset = {
            url: "https://github.com/codebyant/tegrad/releases/download/x/tegrad-linux-x64",
            sha256: computeBytesSha256(BINARY),
            size: BINARY.byteLength,
          };
          const manifest = signManifest(
            {
              v: 1,
              channel: "stable",
              version: world.release,
              tag: `v${world.release}`,
              published_at: 1,
              assets: { "linux-x64": asset, "linux-arm64": asset },
            },
            signingKeyPairFromSeed(SEED).secretKey,
          );
          return new Response(JSON.stringify(manifest));
        },
      });
    },
  };
  return world;
}

function readyPath(world: World): string {
  return join(getStatePaths(world.stateDir).updateDir, READY_FILE_NAME);
}

async function until(condition: () => boolean): Promise<void> {
  for (let i = 0; i < 200 && !condition(); i++) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  expect(condition()).toBe(true);
}

/** What the root-owned applicator does first: it takes the trigger file away. */
function applicatorTakesOver(world: World): void {
  rmSync(readyPath(world));
}

describe("agent.update.check", () => {
  test("reports a newer release without downloading or staging it", async () => {
    const world = makeWorld();
    const updater = world.start("1.2.1-alpha.1");
    expect(updater.status()).toMatchObject({ latest_version: null, update_available: false });

    const status = await updater.refresh();
    expect(agentUpdateStatusSchema.parse(status)).toEqual({
      current_version: "1.2.1-alpha.1",
      latest_version: "1.2.2",
      update_available: true,
      channel: "stable",
      auto: true,
      state: "idle",
      target_version: null,
      last_check_at: world.clock,
      last_error: null,
    });
    expect(world.fetched).toHaveLength(1);
    expect(existsSync(readyPath(world))).toBe(false);
  });

  test("keeps the last known release and says why a check failed", async () => {
    const world = makeWorld();
    const updater = world.start("1.2.1");
    await updater.refresh();
    world.manifestStatus = 404;

    // Right after a check it answers from memory.
    expect((await updater.refresh()).last_error).toBeNull();
    world.clock += 60_000;
    expect(await updater.refresh()).toMatchObject({
      latest_version: "1.2.2",
      update_available: true,
      state: "idle",
      last_error: { code: "download_failed", at: world.clock },
    });
  });
});

describe("agent.update.apply", () => {
  test("answers when the download starts, then stages and waits for the restart", async () => {
    const world = makeWorld();
    let release = (): void => {};
    world.hold = new Promise((resolve) => {
      release = resolve;
    });
    const updater = world.start("1.2.1");

    expect(await updater.apply()).toMatchObject({
      state: "downloading",
      target_version: "1.2.2",
    });
    // A second request joins the first instead of downloading again.
    expect((await updater.apply()).state).toBe("downloading");
    release();
    await until(() => updater.status().state === "applying");
    expect(existsSync(readyPath(world))).toBe(true);
    expect((await updater.apply()).state).toBe("applying");
    expect(world.fetched).toHaveLength(2);
  });

  test("does nothing when the agent already runs the newest release", async () => {
    const world = makeWorld();
    const updater = world.start("1.2.2");
    expect(await updater.apply()).toMatchObject({ state: "idle", update_available: false });
    expect(existsSync(readyPath(world))).toBe(false);
  });

  test("a release list that cannot be read is an error, not a failed install", async () => {
    const world = makeWorld();
    world.manifestStatus = 500;
    expect(await world.start("1.2.1").apply()).toMatchObject({
      state: "idle",
      last_error: { code: "download_failed" },
    });
  });

  test("a binary that does not match the signed manifest fails and can be tried again", async () => {
    const world = makeWorld();
    world.binary = new TextEncoder().encode("bad agent binary");
    const updater = world.start("1.2.1");
    await updater.apply();
    await until(() => updater.status().state === "failed");
    expect(updater.status()).toMatchObject({
      target_version: "1.2.2",
      last_error: { code: "hash_mismatch" },
    });
    expect(existsSync(readyPath(world))).toBe(false);

    world.binary = BINARY;
    await updater.apply();
    await until(() => updater.status().state === "applying");
  });
});

describe("after the restart", () => {
  async function staged(world: World): Promise<AutoUpdater> {
    const updater = world.start("1.2.1");
    await updater.checkNow();
    expect(updater.status().state).toBe("applying");
    return updater;
  }

  test("the new version reports itself and forgets the attempt", async () => {
    const world = makeWorld();
    await staged(world);
    applicatorTakesOver(world);
    world.clock += 5_000;
    expect(world.start("1.2.2").status()).toMatchObject({
      current_version: "1.2.2",
      state: "idle",
      last_error: null,
    });
  });

  test("the old version coming back reports the rollback", async () => {
    const world = makeWorld();
    await staged(world);
    applicatorTakesOver(world);
    world.clock += 20_000;
    expect(world.start("1.2.1").status()).toMatchObject({
      state: "failed",
      target_version: "1.2.2",
      last_error: { code: "rolled_back" },
    });
  });

  test("an applicator that never ran, or gave up before the restart, is a failure", async () => {
    const world = makeWorld();
    const updater = await staged(world);
    world.clock += APPLY_GRACE_MS + 1;
    expect(updater.status()).toMatchObject({
      state: "failed",
      last_error: { code: "apply_not_started" },
    });
    applicatorTakesOver(world);
    expect(updater.status().last_error?.code).toBe("apply_failed");
  });

  test("automatic checks do not reinstall a rolled back version, but take a newer one", async () => {
    const world = makeWorld();
    await staged(world);
    applicatorTakesOver(world);
    world.clock += 20_000;

    const runTimer = async (): Promise<void> => {
      const before = world.timers.length;
      world.timers[before - 1]?.fn();
      await until(() => world.timers.length > before);
    };
    const back = world.start("1.2.1");
    back.start();
    await runTimer();
    expect(existsSync(readyPath(world))).toBe(false);
    expect(back.status().state).toBe("failed");

    world.release = "1.2.3";
    world.clock += 60_000;
    await runTimer();
    expect(existsSync(readyPath(world))).toBe(true);
    expect(back.status()).toMatchObject({ state: "applying", target_version: "1.2.3" });
    back.stop();
  });

  test("the same version is tried again a day later, or right away when asked", async () => {
    const world = makeWorld();
    await staged(world);
    applicatorTakesOver(world);
    world.clock += 20_000;
    const asked = world.start("1.2.1");
    await asked.apply();
    await until(() => asked.status().state === "applying");

    applicatorTakesOver(world);
    world.clock += FAILED_UPDATE_RETRY_MS + 1;
    const later = world.start("1.2.1");
    later.start();
    world.timers.at(-1)?.fn();
    await until(() => existsSync(readyPath(world)));
    later.stop();
  });
});

describe("update commands on the wire", () => {
  test("bodies cannot carry a version, a URL or a file", () => {
    for (const extra of [{ version: "1.0.0" }, { url: "https://example.com" }, { path: "/x" }]) {
      expect(agentUpdateApplyBodySchema.safeParse(extra).success).toBe(false);
      expect(agentUpdateCheckBodySchema.safeParse(extra).success).toBe(false);
    }
    expect(AGENT_FEATURES).toContain("agent_update");
  });

  test("check only goes to the network when asked to refresh", async () => {
    const world = makeWorld();
    const updater = world.start("1.2.1");
    const handlers = new Map<string, CommandHandler>();
    registerUpdateHandlers({ registerHandler: (type, fn) => handlers.set(type, fn) }, updater);
    const sent: [string, unknown][] = [];
    const run = async (type: string, body: unknown): Promise<void> => {
      await handlers.get(type)?.(
        { body, accountId: "account" } as unknown as OpenedCommand,
        {
          sendEvent: (event: string, data: unknown) => sent.push([event, data]),
          logger: { info() {} },
        } as unknown as CommandHandlerContext,
      );
    };

    await run("agent.update.check", {});
    expect(world.fetched).toHaveLength(0);
    await run("agent.update.check", { refresh: true });
    expect(world.fetched).toHaveLength(1);
    await run("agent.update.apply", {});
    expect(sent.map(([type]) => type)).toEqual([
      "agent.update.check.result",
      "agent.update.check.result",
      "agent.update.apply.result",
    ]);
    for (const [, data] of sent) agentUpdateStatusSchema.parse(data);
    await until(() => updater.status().state === "applying");
  });

  test("prerelease channels read a fixed release instead of GitHub's latest", () => {
    const base = "https://github.com/codebyant/tegrad/releases";
    expect(buildManifestUrl(defaultManifestBaseUrl("stable"), "stable")).toBe(
      `${base}/latest/download/stable.json`,
    );
    expect(buildManifestUrl(defaultManifestBaseUrl("nightly"), "nightly")).toBe(
      `${base}/download/channel-nightly/nightly.json`,
    );
  });
});
