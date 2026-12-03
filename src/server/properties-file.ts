// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

/**
 * Reads `server.properties` text the way the game does (`java.util.Properties`):
 * `#`/`!` comments, `=`, `:` or whitespace between key and value, a trailing
 * backslash continues the value on the next line, escapes such as `\uXXXX`, and
 * when a key repeats the last one wins.
 */

function isWhitespace(char: string | undefined): boolean {
  return char === " " || char === "\t" || char === "\f";
}

function stripLeading(line: string): string {
  let i = 0;
  while (isWhitespace(line[i])) i += 1;
  return line.slice(i);
}

/** A line continues on the next one when it ends with an odd number of backslashes. */
function continues(line: string): boolean {
  let count = 0;
  for (let i = line.length - 1; i >= 0 && line[i] === "\\"; i -= 1) count += 1;
  return count % 2 === 1;
}

/** Undoes the escapes of a properties key or value (`\uXXXX`, `\t`, `\n`, `\r`, `\f`, `\\`, `\=`...). */
export function unescapePropertyValue(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i] ?? "";
    if (char !== "\\") {
      out += char;
      continue;
    }
    i += 1;
    const next = text[i];
    if (next === undefined) break;
    if (next === "t") out += "\t";
    else if (next === "n") out += "\n";
    else if (next === "r") out += "\r";
    else if (next === "f") out += "\f";
    else if (next === "u") {
      const hex = text.slice(i + 1, i + 5);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 4;
      } else {
        out += "u";
      }
    } else out += next;
  }
  return out;
}

function splitEntry(logical: string): { key: string; value: string } {
  let i = 0;
  while (i < logical.length) {
    const char = logical[i];
    if (char === "\\") {
      i += 2;
      continue;
    }
    if (char === "=" || char === ":" || isWhitespace(char)) break;
    i += 1;
  }
  const rawKey = logical.slice(0, Math.min(i, logical.length));
  while (isWhitespace(logical[i])) i += 1;
  if (logical[i] === "=" || logical[i] === ":") {
    i += 1;
    while (isWhitespace(logical[i])) i += 1;
  }
  return { key: unescapePropertyValue(rawKey), value: unescapePropertyValue(logical.slice(i)) };
}

/** Every key of the text with the value the game reads for it. */
export function parsePropertiesText(text: string): Map<string, string> {
  const values = new Map<string, string>();
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    let logical = stripLeading(lines[i] ?? "");
    if (logical === "" || logical.startsWith("#") || logical.startsWith("!")) continue;
    while (continues(logical) && i + 1 < lines.length) {
      i += 1;
      logical = logical.slice(0, -1) + stripLeading(lines[i] ?? "");
    }
    if (continues(logical)) logical = logical.slice(0, -1);
    const { key, value } = splitEntry(logical);
    if (key !== "") values.set(key, value);
  }
  return values;
}
