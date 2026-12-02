// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { z } from "zod";

/** Protocol sent in the handshake; status replies do not depend on it. */
const HANDSHAKE_PROTOCOL = 765;
/** A status response only carries players, MOTD and version; refuse anything absurd. */
const MAX_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 1_500;
const DEFAULT_HOST = "127.0.0.1";
const CACHE_TTL_MS = 15_000;
const MAX_MOTD_LENGTH = 256;

export interface SlpResult {
  readonly online: number;
  readonly max: number;
  readonly motd: string;
  readonly version: string | null;
}

export interface SlpDetailed {
  readonly result: SlpResult;
  /** The status JSON exactly as the server sent it, parsed to an object. */
  readonly raw: Record<string, unknown>;
}

const chatComponentSchema: z.ZodType<unknown> = z.lazy(() =>
  z
    .object({
      text: z.string().optional(),
      extra: z.array(chatComponentSchema).optional(),
    })
    .passthrough(),
);

const statusResponseSchema = z.object({
  players: z.object({
    online: z.number().int().nonnegative(),
    max: z.number().int().nonnegative(),
  }),
  description: z.union([z.string(), chatComponentSchema]),
  version: z
    .object({
      name: z.string().optional(),
    })
    .passthrough()
    .optional(),
});

const FORMATTING_CODE = /§[0-9a-fk-orx]/gi;

/** Removes Minecraft formatting codes and collapses repeated whitespace. */
export function stripFormatting(text: string): string {
  return text.replace(FORMATTING_CODE, "").replace(/\s+/g, " ").trim().slice(0, MAX_MOTD_LENGTH);
}

/** Flattens a chat component (string, object or array) to plain text. */
export function motdFromDescription(description: unknown): string {
  if (typeof description === "string") {
    return description;
  }
  if (description === null || description === undefined) {
    return "";
  }
  if (Array.isArray(description)) {
    return description.map(motdFromDescription).join("");
  }
  if (typeof description === "object") {
    const node = description as { readonly text?: unknown; readonly extra?: unknown };
    const own = typeof node.text === "string" ? node.text : "";
    const extra = Array.isArray(node.extra) ? node.extra.map(motdFromDescription).join("") : "";
    return own + extra;
  }
  return "";
}

function encodeVarInt(value: number): Buffer {
  const bytes: number[] = [];
  let remaining = value >>> 0;
  do {
    let byte = remaining & 0x7f;
    remaining >>>= 7;
    if (remaining !== 0) {
      byte |= 0x80;
    }
    bytes.push(byte);
  } while (remaining !== 0);
  return Buffer.from(bytes);
}

function decodeVarInt(buffer: Buffer, offset = 0): { value: number; size: number } | null {
  let value = 0;
  for (let i = 0; i < 5; i += 1) {
    const index = offset + i;
    if (index >= buffer.length) {
      return null;
    }
    const byte = buffer[index];
    if (byte === undefined) {
      return null;
    }
    value |= (byte & 0x7f) << (7 * i);
    if ((byte & 0x80) === 0) {
      return { value: value | 0, size: i + 1 };
    }
  }
  throw new Error("VarInt is too long");
}

function encodeString(value: string): Buffer {
  const bytes = Buffer.from(value, "utf8");
  return Buffer.concat([encodeVarInt(bytes.length), bytes]);
}

function framePacket(packetId: number, payload: Buffer): Buffer {
  const body = Buffer.concat([encodeVarInt(packetId), payload]);
  return Buffer.concat([encodeVarInt(body.length), body]);
}

function buildHandshakePacket(host: string, port: number): Buffer {
  const portBytes = Buffer.alloc(2);
  portBytes.writeUInt16BE(port);
  return framePacket(
    0x00,
    Buffer.concat([
      encodeVarInt(HANDSHAKE_PROTOCOL),
      encodeString(host),
      portBytes,
      encodeVarInt(1),
    ]),
  );
}

function readPacket(buffer: Buffer): { id: number; data: Buffer; size: number } | null {
  const length = decodeVarInt(buffer);
  if (length === null) {
    return null;
  }
  if (length.value < 1 || length.value > MAX_RESPONSE_BYTES) {
    throw new Error("Invalid packet length");
  }
  const end = length.size + length.value;
  if (buffer.length < end) {
    return null;
  }
  const id = decodeVarInt(buffer, length.size);
  if (id === null) {
    throw new Error("Truncated packet id");
  }
  const dataStart = length.size + id.size;
  if (dataStart > end) {
    throw new Error("Invalid packet");
  }
  return { id: id.value, data: buffer.subarray(dataStart, end), size: end };
}

function readString(data: Buffer): string | null {
  const length = decodeVarInt(data);
  if (length === null || length.value < 0) {
    return null;
  }
  const start = length.size;
  const end = start + length.value;
  if (end > data.length) {
    return null;
  }
  return data.subarray(start, end).toString("utf8");
}

function parseStatusJson(json: string): SlpDetailed | null {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const parsed = statusResponseSchema.safeParse(raw);
  if (!parsed.success) {
    return null;
  }
  const versionName = parsed.data.version?.name;
  return {
    result: {
      online: parsed.data.players.online,
      max: parsed.data.players.max,
      motd: stripFormatting(motdFromDescription(parsed.data.description)),
      version: versionName !== undefined && versionName.length > 0 ? versionName : null,
    },
    raw: raw as Record<string, unknown>,
  };
}

function pingOnce(host: string, port: number, timeoutMs: number): Promise<SlpDetailed | null> {
  return new Promise((resolve) => {
    let buffer = Buffer.alloc(0);
    let active: { terminate(): void } | null = null;
    let settled = false;

    const finish = (result: SlpDetailed | null): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      active?.terminate();
      resolve(result);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);

    const handleChunk = (chunk: Uint8Array): void => {
      buffer = Buffer.concat([buffer, Buffer.from(chunk)]);
      if (buffer.length > MAX_RESPONSE_BYTES) {
        finish(null);
        return;
      }
      try {
        const packet = readPacket(buffer);
        if (packet === null) {
          return;
        }
        if (packet.id !== 0x00) {
          finish(null);
          return;
        }
        const json = readString(packet.data);
        finish(json === null ? null : parseStatusJson(json));
      } catch {
        finish(null);
      }
    };

    Bun.connect({
      hostname: host,
      port,
      socket: {
        open(socket) {
          if (settled) {
            socket.terminate();
            return;
          }
          active = socket;
          socket.write(
            Buffer.concat([buildHandshakePacket(host, port), framePacket(0x00, Buffer.alloc(0))]),
          );
        },
        data(_socket, chunk) {
          handleChunk(chunk);
        },
        close() {
          finish(null);
        },
        error() {
          finish(null);
        },
        connectError() {
          finish(null);
        },
      },
    }).then(
      (socket) => {
        if (settled) {
          socket.terminate();
        }
      },
      () => finish(null),
    );
  });
}

const cache = new Map<
  string,
  { readonly detailed: SlpDetailed | null; readonly expiresAt: number }
>();

/**
 * Queries a local Minecraft server's status and keeps the raw JSON, or returns null when it
 * cannot answer.
 */
export async function pingLocalServerDetailed(
  port: number,
  options: { timeoutMs?: number; host?: string } = {},
): Promise<SlpDetailed | null> {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  const host = options.host ?? DEFAULT_HOST;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const key = `${host}:${port}`;
  const cached = cache.get(key);
  if (cached !== undefined && cached.expiresAt > Date.now()) {
    return cached.detailed;
  }
  const detailed = await pingOnce(host, port, timeoutMs);
  cache.set(key, { detailed, expiresAt: Date.now() + CACHE_TTL_MS });
  return detailed;
}

/** Queries a local Minecraft server's status, or returns null when it cannot answer. */
export async function pingLocalServer(
  port: number,
  options: { timeoutMs?: number; host?: string } = {},
): Promise<SlpResult | null> {
  const detailed = await pingLocalServerDetailed(port, options);
  return detailed?.result ?? null;
}
