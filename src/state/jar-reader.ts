// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { inflateRawSync } from "node:zlib";

/**
 * Reads a few small files out of a jar held in memory. Nothing is written to disk, so this
 * accepts the quirks real jars have (directory entries with a size, extra data after the
 * archive) that the extraction code rightly refuses. Every read is capped.
 */
export interface JarReader {
  has(name: string): boolean;
  read(name: string): Uint8Array | null;
}

const EOCD_SIGNATURE = 0x06054b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const MAX_COMMENT_BYTES = 0xffff;
const MAX_ENTRIES = 100_000;

interface Entry {
  readonly method: number;
  readonly compressedSize: number;
  readonly uncompressedSize: number;
  readonly localOffset: number;
}

function findEndOfCentralDirectory(view: DataView): number {
  const min = Math.max(0, view.byteLength - 22 - MAX_COMMENT_BYTES);
  for (let at = view.byteLength - 22; at >= min; at--) {
    if (view.getUint32(at, true) === EOCD_SIGNATURE) {
      return at;
    }
  }
  return -1;
}

export function openJar(buffer: Uint8Array, maxEntryBytes = 4 * 1024 * 1024): JarReader | null {
  if (buffer.byteLength < 22) {
    return null;
  }
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const eocd = findEndOfCentralDirectory(view);
  if (eocd < 0) {
    return null;
  }
  const count = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);
  if (count > MAX_ENTRIES || cdOffset + cdSize > buffer.byteLength) {
    return null;
  }

  const decoder = new TextDecoder();
  const entries = new Map<string, Entry>();
  let at = cdOffset;
  for (let i = 0; i < count; i++) {
    if (at + 46 > buffer.byteLength || view.getUint32(at, true) !== CENTRAL_SIGNATURE) {
      break;
    }
    const method = view.getUint16(at + 10, true);
    const compressedSize = view.getUint32(at + 20, true);
    const uncompressedSize = view.getUint32(at + 24, true);
    const nameLength = view.getUint16(at + 28, true);
    const extraLength = view.getUint16(at + 30, true);
    const commentLength = view.getUint16(at + 32, true);
    const localOffset = view.getUint32(at + 42, true);
    const nameEnd = at + 46 + nameLength;
    if (nameEnd > buffer.byteLength) {
      break;
    }
    const name = decoder.decode(buffer.subarray(at + 46, nameEnd));
    if (!name.endsWith("/") && !entries.has(name)) {
      entries.set(name, { method, compressedSize, uncompressedSize, localOffset });
    }
    at = nameEnd + extraLength + commentLength;
  }

  return {
    has: (name) => entries.has(name),
    read(name) {
      const entry = entries.get(name);
      if (entry === undefined || entry.uncompressedSize > maxEntryBytes) {
        return null;
      }
      const local = entry.localOffset;
      if (local + 30 > buffer.byteLength || view.getUint32(local, true) !== LOCAL_SIGNATURE) {
        return null;
      }
      const start =
        local + 30 + view.getUint16(local + 26, true) + view.getUint16(local + 28, true);
      const end = start + entry.compressedSize;
      if (end > buffer.byteLength) {
        return null;
      }
      const raw = buffer.subarray(start, end);
      try {
        if (entry.method === 0) {
          return raw.byteLength <= maxEntryBytes ? raw : null;
        }
        if (entry.method === 8) {
          const out = inflateRawSync(raw, { maxOutputLength: maxEntryBytes });
          return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
        }
      } catch {
        return null;
      }
      return null;
    },
  };
}
