// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import type { CommandQueue } from "../agent";
import type { AgentUpdateCheckBody } from "../protocol";
import type { AutoUpdater } from "./updater";

/**
 * Neither command carries a version, URL or file: what gets installed is always the newest
 * release of the channel in the agent's own config, verified against the embedded release key.
 */
export function registerUpdateHandlers(
  queue: Pick<CommandQueue, "registerHandler">,
  updater: Pick<AutoUpdater, "status" | "refresh" | "apply">,
): void {
  queue.registerHandler("agent.update.check", async (opened, ctx) => {
    const body = opened.body as AgentUpdateCheckBody;
    const status = body.refresh === true ? await updater.refresh() : updater.status();
    ctx.sendEvent("agent.update.check.result", status);
  });

  queue.registerHandler("agent.update.apply", async (opened, ctx) => {
    ctx.logger.info("Update requested", { account: opened.accountId });
    ctx.sendEvent("agent.update.apply.result", await updater.apply());
  });
}
