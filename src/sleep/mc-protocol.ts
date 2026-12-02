// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

/**
 * The beginning of the Minecraft Java protocol: only what a sleeping server has to answer.
 * Everything here is pure; every input is untrusted and every limit is explicit.
 */

/** A VarInt never takes more than five bytes. */
export const MAX_VARINT_BYTES = 5;

/** The string in a handshake carries a host name; Forge appends a suffix to it. */
const MAX_ADDRESS_CHARS = 255;
/** A Minecraft player name: 1 to 16 of these characters. */
const MAX_PLAYER_NAME_CHARS = 16;
const PLAYER_NAME_PATTERN = /^[A-Za-z0-9_]{1,16}$/;
/** UTF-8 uses at most three bytes per UTF-16 code unit. */
const MAX_UTF8_BYTES_PER_CHAR = 3;

const PONG_BYTES = 8;

/** Raised when a byte sequence is not a valid packet for this protocol. */
export class ProtocolDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProtocolDecodeError";
  }
}

/** Encodes a VarInt; negative values use the two's complement form clients expect. */
export function encodeVarInt(value: number): Buffer {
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

/** null when more bytes are needed; throws ProtocolDecodeError when it is longer than 5 bytes. */
export function decodeVarInt(buffer: Buffer, offset = 0): { value: number; size: number } | null {
  let value = 0;
  for (let i = 0; i < MAX_VARINT_BYTES; i += 1) {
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
  throw new ProtocolDecodeError("VarInt is longer than 5 bytes");
}

export function encodeString(value: string): Buffer {
  const bytes = Buffer.from(value, "utf8");
  return Buffer.concat([encodeVarInt(bytes.length), bytes]);
}

/** null when more bytes are needed; throws on a bad length or when it passes maxChars. */
export function decodeString(
  buffer: Buffer,
  offset: number,
  maxChars: number,
): { value: string; size: number } | null {
  const length = decodeVarInt(buffer, offset);
  if (length === null) {
    return null;
  }
  if (length.value < 0) {
    throw new ProtocolDecodeError("String length is negative");
  }
  if (length.value > maxChars * MAX_UTF8_BYTES_PER_CHAR) {
    throw new ProtocolDecodeError("String is longer than the limit");
  }
  const start = offset + length.size;
  const end = start + length.value;
  if (end > buffer.length) {
    return null;
  }
  const value = buffer.subarray(start, end).toString("utf8");
  if (value.length > maxChars) {
    throw new ProtocolDecodeError("String is longer than the limit");
  }
  return { value, size: length.size + length.value };
}

export function framePacket(packetId: number, payload: Buffer): Buffer {
  const body = Buffer.concat([encodeVarInt(packetId), payload]);
  return Buffer.concat([encodeVarInt(body.length), body]);
}

export interface Frame {
  readonly id: number;
  readonly data: Buffer;
  readonly size: number;
}

/** Reads one frame from the start of buffer: null when incomplete; throws when length < 1 or > maxPacketBytes. */
export function readFrame(buffer: Buffer, maxPacketBytes: number): Frame | null {
  const length = decodeVarInt(buffer);
  if (length === null) {
    return null;
  }
  if (length.value < 1 || length.value > maxPacketBytes) {
    throw new ProtocolDecodeError("Invalid packet length");
  }
  const end = length.size + length.value;
  if (buffer.length < end) {
    return null;
  }
  const id = decodeVarInt(buffer, length.size);
  if (id === null || id.size > length.value) {
    throw new ProtocolDecodeError("Truncated packet id");
  }
  const dataStart = length.size + id.size;
  return { id: id.value, data: buffer.subarray(dataStart, end), size: end };
}

export interface Handshake {
  readonly protocol: number;
  readonly address: string;
  readonly port: number;
  readonly next_state: "status" | "login";
}

/** Throws ProtocolDecodeError on anything malformed or a next_state other than 1, 2 or 3. */
export function parseHandshake(data: Buffer): Handshake {
  const protocol = decodeVarInt(data);
  if (protocol === null) {
    throw new ProtocolDecodeError("Truncated handshake protocol");
  }
  const address = decodeString(data, protocol.size, MAX_ADDRESS_CHARS);
  if (address === null) {
    throw new ProtocolDecodeError("Truncated handshake address");
  }
  const portOffset = protocol.size + address.size;
  if (portOffset + 2 > data.length) {
    throw new ProtocolDecodeError("Truncated handshake port");
  }
  const nextState = decodeVarInt(data, portOffset + 2);
  if (nextState === null) {
    throw new ProtocolDecodeError("Truncated handshake next_state");
  }
  if (nextState.value !== 1 && nextState.value !== 2 && nextState.value !== 3) {
    throw new ProtocolDecodeError("Invalid handshake next_state");
  }
  return {
    protocol: protocol.value,
    address: address.value,
    port: data.readUInt16BE(portOffset),
    next_state: nextState.value === 1 ? "status" : "login",
  };
}

/** The player name of a Login Start, or null when it is not a valid Minecraft name. */
export function parseLoginStartName(data: Buffer): string | null {
  let name: { value: string; size: number } | null;
  try {
    name = decodeString(data, 0, MAX_PLAYER_NAME_CHARS);
  } catch (error) {
    if (error instanceof ProtocolDecodeError) {
      return null;
    }
    throw error;
  }
  if (name === null || !PLAYER_NAME_PATTERN.test(name.value)) {
    return null;
  }
  return name.value;
}

export function buildStatusResponse(json: string): Buffer {
  return framePacket(0x00, encodeString(json));
}

export function buildPong(payload: Buffer): Buffer {
  if (payload.length !== PONG_BYTES) {
    throw new ProtocolDecodeError("Pong payload must be 8 bytes");
  }
  return framePacket(0x01, payload);
}

export function buildLoginDisconnect(text: string): Buffer {
  return framePacket(0x00, encodeString(JSON.stringify({ text })));
}
