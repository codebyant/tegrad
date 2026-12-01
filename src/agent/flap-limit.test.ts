// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { describe, expect, test } from "bun:test";
import { createFlapLimiter, FLAP_LIMIT_MAX, FLAP_LIMIT_WINDOW_MS } from "./flap-limit";

const NOW = 1_700_000_000_000;
const ACCOUNT = "a".repeat(32);
const OTHER_ACCOUNT = "b".repeat(32);

describe("flap limiter", () => {
  test("allows six changes in the window and refuses the seventh", () => {
    const limiter = createFlapLimiter();

    for (let i = 0; i < FLAP_LIMIT_MAX; i++) {
      expect(limiter.take(ACCOUNT, "survival", NOW + i)).toBe(true);
    }
    expect(limiter.take(ACCOUNT, "survival", NOW + FLAP_LIMIT_MAX)).toBe(false);
  });

  test("accepts changes again once the window has passed", () => {
    const limiter = createFlapLimiter();

    for (let i = 0; i < FLAP_LIMIT_MAX; i++) {
      expect(limiter.take(ACCOUNT, "survival", NOW)).toBe(true);
    }
    expect(limiter.take(ACCOUNT, "survival", NOW + FLAP_LIMIT_WINDOW_MS - 1)).toBe(false);
    expect(limiter.take(ACCOUNT, "survival", NOW + FLAP_LIMIT_WINDOW_MS)).toBe(true);
  });

  test("a refused change does not consume a slot of the window", () => {
    const limiter = createFlapLimiter();

    for (let i = 0; i < FLAP_LIMIT_MAX; i++) {
      expect(limiter.take(ACCOUNT, "survival", NOW)).toBe(true);
    }
    expect(limiter.take(ACCOUNT, "survival", NOW + 1000)).toBe(false);
    // The six original entries still age out at the same instant.
    expect(limiter.take(ACCOUNT, "survival", NOW + FLAP_LIMIT_WINDOW_MS)).toBe(true);
  });

  test("accounts and servers have separate windows", () => {
    const limiter = createFlapLimiter();

    for (let i = 0; i < FLAP_LIMIT_MAX; i++) {
      expect(limiter.take(ACCOUNT, "survival", NOW)).toBe(true);
    }
    expect(limiter.take(ACCOUNT, "survival", NOW)).toBe(false);
    expect(limiter.take(ACCOUNT, "creative", NOW)).toBe(true);
    expect(limiter.take(OTHER_ACCOUNT, "survival", NOW)).toBe(true);
  });

  test("a custom maximum and window are honoured", () => {
    const limiter = createFlapLimiter(2, 1000);

    expect(limiter.take(ACCOUNT, "survival", NOW)).toBe(true);
    expect(limiter.take(ACCOUNT, "survival", NOW + 1)).toBe(true);
    expect(limiter.take(ACCOUNT, "survival", NOW + 2)).toBe(false);
    expect(limiter.take(ACCOUNT, "survival", NOW + 1000)).toBe(true);
  });
});
