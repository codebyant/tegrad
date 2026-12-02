// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

export const DEFAULT_WAKE_MINUTES = 2;

const MINUTE_MS = 60_000;

/** Minutes shown to a player who woke the server, rounded up from the last boot. */
export function wakeMinutes(lastBootMs: number | null): number {
  if (lastBootMs === null || !Number.isFinite(lastBootMs) || lastBootMs <= 0) {
    return DEFAULT_WAKE_MINUTES;
  }
  return Math.max(1, Math.ceil(lastBootMs / MINUTE_MS));
}

/** Replaces every {minutes} in a text. */
export function fillMinutes(text: string, minutes: number): string {
  return text.replaceAll("{minutes}", String(minutes));
}

export interface SleepingStatusInput {
  readonly cache: Record<string, unknown> | null;
  readonly motd: string;
  readonly minecraftVersion: string;
  readonly maxPlayers: number;
  readonly clientProtocol: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** `players.max` of the cached status when it is a sane count, so the list shows the real limit. */
function cachedMaxPlayers(cache: Record<string, unknown>, fallback: number): number {
  const players = cache.players;
  if (!isRecord(players)) {
    return fallback;
  }
  const max = players.max;
  if (typeof max !== "number" || !Number.isInteger(max) || max < 0) {
    return fallback;
  }
  return max;
}

/** The status JSON a sleeping server answers with. */
export function buildSleepingStatus(input: SleepingStatusInput): string {
  if (input.cache !== null) {
    const copy = structuredClone(input.cache);
    copy.description = { text: input.motd };
    // The cached sample names players who already left; only the max survives.
    copy.players = {
      max: cachedMaxPlayers(input.cache, input.maxPlayers),
      online: 0,
    };
    return JSON.stringify(copy);
  }

  return JSON.stringify({
    version: {
      name: input.minecraftVersion,
      protocol: input.clientProtocol,
    },
    players: {
      max: input.maxPlayers,
      online: 0,
    },
    description: {
      text: input.motd,
    },
  });
}
