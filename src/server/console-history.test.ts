// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findLinesStart, readConsoleHistory } from "./console";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function log(lines: number): string {
  const dir = mkdtempSync(join(tmpdir(), "tegrad-console-history-"));
  dirs.push(dir);
  const path = join(dir, "console.log");
  writeFileSync(path, Array.from({ length: lines }, (_, i) => `line ${i + 1}\n`).join(""));
  return path;
}

describe("console tail and history", () => {
  test("finds where the last lines start", () => {
    const path = log(10);
    const start = findLinesStart(path, Number.POSITIVE_INFINITY, 3);
    expect(readConsoleHistory(path, Number.POSITIVE_INFINITY, 3)).toEqual({
      lines: ["line 8", "line 9", "line 10"],
      start_offset: start,
    });
  });

  test("pages back from an offset until the top of the log", () => {
    const path = log(10);
    const first = readConsoleHistory(path, Number.POSITIVE_INFINITY, 4);
    const older = readConsoleHistory(path, first.start_offset, 4);
    expect(older.lines).toEqual(["line 3", "line 4", "line 5", "line 6"]);
    const oldest = readConsoleHistory(path, older.start_offset, 4);
    expect(oldest).toEqual({ lines: ["line 1", "line 2"], start_offset: 0 });
  });

  test("asking for more lines than exist starts at the top", () => {
    const path = log(2);
    expect(findLinesStart(path, Number.POSITIVE_INFINITY, 50)).toBe(0);
  });
});
