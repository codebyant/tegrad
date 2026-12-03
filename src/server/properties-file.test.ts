// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { describe, expect, test } from "bun:test";
import { parsePropertiesText, unescapePropertyValue } from "./properties-file";

describe("unescapePropertyValue", () => {
  test("undoes unicode, control and literal escapes", () => {
    expect(unescapePropertyValue(String.raw`João`)).toBe("João");
    expect(unescapePropertyValue(String.raw`a\tb\nc\\d\:e\=f`)).toBe("a\tb\nc\\d:e=f");
    expect(unescapePropertyValue(String.raw`bad\u00zz`)).toBe("badu00zz");
  });
});

describe("parsePropertiesText", () => {
  test("reads =, : and whitespace separators and skips comments", () => {
    const values = parsePropertiesText("# c\n! c\na=1\nb : 2\nc 3\n  d=  spaced\n");
    expect([...values.entries()]).toEqual([
      ["a", "1"],
      ["b", "2"],
      ["c", "3"],
      ["d", "spaced"],
    ]);
  });

  test("joins continuation lines and keeps the last value of a repeated key", () => {
    const text = ["motd=one\\", "   two", "motd=three", "pvp=true", ""].join("\r\n");
    const values = parsePropertiesText(text);
    expect(values.get("motd")).toBe("three");
    expect(values.get("pvp")).toBe("true");
    expect(parsePropertiesText("motd=one\\\n   two\n").get("motd")).toBe("onetwo");
  });
});
