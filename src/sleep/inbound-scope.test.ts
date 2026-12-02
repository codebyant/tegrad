// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { expect, test } from "bun:test";
import { Glob } from "bun";

const INBOUND_PATTERNS: readonly { name: string; regex: RegExp }[] = [
  { name: "Bun.serve", regex: /\bBun\.serve\b/ },
  { name: ".listen(", regex: /\.listen\s*\(/ },
  { name: "Bun.listen", regex: /\bBun\.listen\b/ },
  { name: "new Bun.TCPSocket", regex: /\bnew\s+Bun\.TCPSocket\b/ },
];

/** The one file allowed to listen, because a sleeping server has no process to answer. */
const SLEEP_LISTENER_PATH = "src/sleep/listener.ts";

function matchedPatterns(content: string): string[] {
  return INBOUND_PATTERNS.filter((rule) => rule.regex.test(content)).map((rule) => rule.name);
}

test("only the sleep listener opens an inbound port", async () => {
  const violations: string[] = [];
  let checkedCount = 0;
  let listenerChecked = false;

  for await (const scanned of new Glob("src/**/*.ts").scan(".")) {
    const path = scanned.replaceAll("\\", "/");
    if (path.endsWith(".test.ts")) continue;
    checkedCount++;
    const matched = matchedPatterns(await Bun.file(scanned).text());
    if (path === SLEEP_LISTENER_PATH) {
      listenerChecked = true;
      // The listener is the exception, so it must be the file that actually listens.
      expect(matched.length).toBeGreaterThan(0);
      continue;
    }
    for (const rule of matched) {
      violations.push(`${path}: matched ${rule}`);
    }
  }

  expect(checkedCount).toBeGreaterThan(0);
  expect(listenerChecked).toBe(true);
  expect(violations).toEqual([]);
});
