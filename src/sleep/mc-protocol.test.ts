// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { describe, expect, test } from "bun:test";
import {
  buildLoginDisconnect,
  buildPong,
  buildStatusResponse,
  decodeString,
  decodeVarInt,
  encodeString,
  encodeVarInt,
  framePacket,
  ProtocolDecodeError,
  parseHandshake,
  parseLoginStartName,
  readFrame,
} from "./mc-protocol";

function handshakeData(address: string, nextState: number, protocol = 767, port = 25565): Buffer {
  const portBytes = Buffer.alloc(2);
  portBytes.writeUInt16BE(port);
  return Buffer.concat([
    encodeVarInt(protocol),
    encodeString(address),
    portBytes,
    encodeVarInt(nextState),
  ]);
}

function readStringField(data: Buffer, maxChars: number): string {
  const value = decodeString(data, 0, maxChars);
  if (value === null) {
    throw new Error("expected a complete string");
  }
  return value.value;
}

describe("VarInt", () => {
  test("round-trips the values the protocol can carry", () => {
    const values = [0, 1, 127, 128, 255, 25565, 2097151, 2147483647, -1];

    for (const value of values) {
      const encoded = encodeVarInt(value);
      const decoded = decodeVarInt(encoded);

      expect(decoded).toEqual({ value, size: encoded.length });
    }
  });

  test("decodes from an offset", () => {
    const encoded = Buffer.concat([Buffer.from([0xff]), encodeVarInt(300)]);

    expect(decodeVarInt(encoded, 1)).toEqual({ value: 300, size: 2 });
  });

  test("returns null while the VarInt is incomplete", () => {
    expect(decodeVarInt(Buffer.alloc(0))).toBeNull();
    expect(decodeVarInt(Buffer.from([0x80]))).toBeNull();
    expect(decodeVarInt(Buffer.from([0x80, 0x80, 0x80, 0x80]))).toBeNull();
  });

  test("throws when the VarInt is longer than 5 bytes", () => {
    expect(() => decodeVarInt(Buffer.from([0xff, 0xff, 0xff, 0xff, 0xff, 0x01]))).toThrow(
      ProtocolDecodeError,
    );
  });
});

describe("strings", () => {
  test("round-trips UTF-8 text", () => {
    const encoded = encodeString("Herói_1");

    expect(readStringField(encoded, 16)).toBe("Herói_1");
    expect(decodeString(encoded, 0, 16)?.size).toBe(encoded.length);
  });

  test("returns null when the string bytes are incomplete", () => {
    const encoded = Buffer.concat([encodeVarInt(5), Buffer.from("ab", "utf8")]);

    expect(decodeString(encoded, 0, 16)).toBeNull();
  });

  test("throws on a negative length", () => {
    // -1 as a VarInt is five bytes with the continuation bit set.
    expect(() => decodeString(Buffer.from([0xff, 0xff, 0xff, 0xff, 0x0f]), 0, 255)).toThrow(
      ProtocolDecodeError,
    );
  });

  test("throws when the string passes maxChars", () => {
    expect(() => decodeString(encodeString("a".repeat(17)), 0, 16)).toThrow(ProtocolDecodeError);
    expect(() => decodeString(encodeVarInt(900), 0, 255)).toThrow(ProtocolDecodeError);
  });
});

describe("frames", () => {
  test("frames a packet with its id and payload", () => {
    const payload = Buffer.from([0x01, 0x02, 0x03]);
    const frame = framePacket(0x07, payload);

    const read = readFrame(frame, 4096);

    expect(read).not.toBeNull();
    expect(read?.id).toBe(0x07);
    expect(read?.data).toEqual(payload);
    expect(read?.size).toBe(frame.length);
  });

  test("throws when the declared length is zero", () => {
    expect(() => readFrame(Buffer.from([0x00]), 4096)).toThrow(ProtocolDecodeError);
  });

  test("throws when the declared length passes the maximum", () => {
    expect(() => readFrame(encodeVarInt(5000), 4096)).toThrow(ProtocolDecodeError);
  });

  test("returns null when the frame is incomplete", () => {
    const frame = framePacket(0x00, Buffer.from("hello"));

    expect(readFrame(frame.subarray(0, frame.length - 1), 4096)).toBeNull();
    expect(readFrame(frame.subarray(0, 1), 4096)).toBeNull();
  });

  test("throws when the packet id is truncated", () => {
    // Length 1 with an id whose continuation bit is set and no second byte inside the frame.
    expect(() => readFrame(Buffer.from([0x01, 0x80, 0x00]), 4096)).toThrow(ProtocolDecodeError);
  });
});

describe("handshake", () => {
  test("reads protocol, address, port and a status next_state", () => {
    const parsed = parseHandshake(handshakeData("localhost", 1, 767, 25565));

    expect(parsed).toEqual({
      protocol: 767,
      address: "localhost",
      port: 25565,
      next_state: "status",
    });
  });

  test("accepts the Forge suffix in the address", () => {
    const parsed = parseHandshake(handshakeData("localhost\0FML3\0", 2));

    expect(parsed.address).toBe("localhost\0FML3\0");
    expect(parsed.next_state).toBe("login");
  });

  test("reads next_state 2 as login and 3 (transfer) as login", () => {
    expect(parseHandshake(handshakeData("localhost", 2)).next_state).toBe("login");
    expect(parseHandshake(handshakeData("localhost", 3)).next_state).toBe("login");
  });

  test("throws on a next_state other than 1, 2 or 3", () => {
    expect(() => parseHandshake(handshakeData("localhost", 5))).toThrow(ProtocolDecodeError);
    expect(() => parseHandshake(handshakeData("localhost", 0))).toThrow(ProtocolDecodeError);
  });

  test("throws when the address is longer than 255 characters", () => {
    expect(() => parseHandshake(handshakeData("a".repeat(300), 1))).toThrow(ProtocolDecodeError);
  });

  test("throws when the data is truncated", () => {
    const data = handshakeData("localhost", 1);

    expect(() => parseHandshake(data.subarray(0, data.length - 1))).toThrow(ProtocolDecodeError);
    expect(() => parseHandshake(Buffer.alloc(0))).toThrow(ProtocolDecodeError);
  });
});

describe("login start", () => {
  test("reads the name when a UUID follows it (1.20.2+)", () => {
    const data = Buffer.concat([encodeString("Steve"), Buffer.alloc(16)]);

    expect(parseLoginStartName(data)).toBe("Steve");
  });

  test("reads the name when nothing follows it (1.8)", () => {
    expect(parseLoginStartName(encodeString("Steve"))).toBe("Steve");
  });

  test("returns null for a name with 17 characters", () => {
    expect(parseLoginStartName(encodeString("a".repeat(17)))).toBeNull();
  });

  test("returns null for a name with a dash", () => {
    expect(parseLoginStartName(encodeString("bad-name"))).toBeNull();
  });

  test("returns null for an empty or missing name", () => {
    expect(parseLoginStartName(encodeString(""))).toBeNull();
    expect(parseLoginStartName(Buffer.alloc(0))).toBeNull();
  });
});

describe("server packets", () => {
  test("builds a status response frame", () => {
    const json = '{"players":{"online":0,"max":20}}';
    const frame = readFrame(buildStatusResponse(json), 4096);

    expect(frame?.id).toBe(0x00);
    expect(frame === null ? null : readStringField(frame.data, 32767)).toBe(json);
  });

  test("builds a pong from exactly 8 bytes", () => {
    const payload = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
    const frame = readFrame(buildPong(payload), 4096);

    expect(frame?.id).toBe(0x01);
    expect(frame?.data).toEqual(payload);
    expect(() => buildPong(Buffer.alloc(7))).toThrow(ProtocolDecodeError);
  });

  test("builds a login disconnect with a JSON text component", () => {
    const text = 'Say "hi"\nnow';
    const frame = readFrame(buildLoginDisconnect(text), 4096);

    expect(frame?.id).toBe(0x00);
    const json = frame === null ? "" : readStringField(frame.data, 32767);
    const parsed: unknown = JSON.parse(json);
    expect(parsed).toEqual({ text });
    expect(json).toContain("\\n");
  });
});
