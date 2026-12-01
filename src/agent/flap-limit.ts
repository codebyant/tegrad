// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import type { KeyId } from "../protocol";

export const FLAP_LIMIT_MAX = 6;
export const FLAP_LIMIT_WINDOW_MS = 10 * 60 * 1000;

export interface FlapLimiter {
  take(account: KeyId, serverId: string, now: number): boolean;
}

/**
 * Sliding window of state changes per account and server, kept in memory only.
 * `take` reports whether another change fits in the window and records it when
 * it does; a rejected change does not consume a slot.
 */
export function createFlapLimiter(
  max: number = FLAP_LIMIT_MAX,
  windowMs: number = FLAP_LIMIT_WINDOW_MS,
): FlapLimiter {
  const entries = new Map<string, number[]>();

  return {
    take(account: KeyId, serverId: string, now: number): boolean {
      const key = `${account}\u0000${serverId}`;
      const cutoff = now - windowMs;
      const recent = (entries.get(key) ?? []).filter((at) => at > cutoff);
      if (recent.length >= max) {
        entries.set(key, recent);
        return false;
      }
      recent.push(now);
      entries.set(key, recent);
      return true;
    },
  };
}
