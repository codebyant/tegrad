// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import type { Logger } from "../agent/logger";
import {
  buildLoginDisconnect,
  buildPong,
  buildStatusResponse,
  type Frame,
  type Handshake,
  ProtocolDecodeError,
  parseHandshake,
  parseLoginStartName,
  readFrame,
} from "./mc-protocol";

export const SLEEP_LISTENER_DEFAULTS = {
  maxConnections: 32,
  maxConnectionsPerIp: 8,
  timeoutMs: 10_000,
  maxPacketBytes: 4096,
  maxBufferBytes: 16 * 1024,
} as const;

export type SleepListenerLimits = Partial<Record<keyof typeof SLEEP_LISTENER_DEFAULTS, number>>;

export type LoginDecision =
  | { readonly kind: "wake"; readonly message: string }
  | { readonly kind: "refuse"; readonly message: string };

export interface SleepListenerOptions {
  /** Address to bind; "" binds 0.0.0.0. */
  readonly host: string;
  readonly port: number;
  /** The status JSON to answer with, given the protocol the client said it speaks. */
  readonly statusJson: (clientProtocol: number) => string;
  /** Decides what a player trying to join gets. Called once per login. */
  readonly decideLogin: (playerName: string) => LoginDecision;
  /** Called after the disconnect was written, for a "wake" decision only. */
  readonly onWake: (playerName: string) => void;
  readonly limits?: SleepListenerLimits;
  readonly logger?: Logger;
}

export interface SleepListener {
  readonly port: number;
  connectionCount(): number;
  /** Stops listening and drops every open connection. Safe to call twice. */
  close(): void;
}

export class SleepListenError extends Error {
  constructor(
    readonly code: "port_in_use" | "bind_failed",
    message: string,
  ) {
    super(message);
    this.name = "SleepListenError";
  }
}

type Phase = "handshake" | "status" | "login";

interface ConnectionState {
  phase: Phase;
  ended: boolean;
  buffer: Buffer;
  /** Whether any byte arrived yet; the legacy ping check only looks at the very first one. */
  receivedAny: boolean;
  protocol: number;
  statusSent: boolean;
  decided: boolean;
  counted: boolean;
  released: boolean;
  timer: ReturnType<typeof setTimeout> | null;
  remoteAddress: string;
}

type SleepSocket = Bun.Socket<ConnectionState | undefined>;

const LEGACY_PING_FIRST_BYTE = 0xfe;
const LEGACY_LOGIN_FIRST_BYTE = 0x02;
const PONG_BYTES = 8;

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

function toListenError(error: unknown): SleepListenError {
  const message = errorMessage(error);
  const code =
    error instanceof Error && "code" in error
      ? (error as { readonly code?: unknown }).code
      : undefined;
  const inUse = code === "EADDRINUSE" || /EADDRINUSE|in use/i.test(message);
  return new SleepListenError(inUse ? "port_in_use" : "bind_failed", message);
}

/** Starts listening; rejects with SleepListenError when the port cannot be bound. */
export function openSleepListener(options: SleepListenerOptions): Promise<SleepListener> {
  const hostname = options.host === "" ? "0.0.0.0" : options.host;
  const limits = {
    maxConnections: options.limits?.maxConnections ?? SLEEP_LISTENER_DEFAULTS.maxConnections,
    maxConnectionsPerIp:
      options.limits?.maxConnectionsPerIp ?? SLEEP_LISTENER_DEFAULTS.maxConnectionsPerIp,
    timeoutMs: options.limits?.timeoutMs ?? SLEEP_LISTENER_DEFAULTS.timeoutMs,
    maxPacketBytes: options.limits?.maxPacketBytes ?? SLEEP_LISTENER_DEFAULTS.maxPacketBytes,
    maxBufferBytes: options.limits?.maxBufferBytes ?? SLEEP_LISTENER_DEFAULTS.maxBufferBytes,
  };
  const logger = options.logger;

  let listener: Bun.TCPSocketListener<ConnectionState | undefined> | null = null;
  let closed = false;
  let openConnections = 0;
  const perIp = new Map<string, number>();
  const sockets = new Set<SleepSocket>();

  function release(socket: SleepSocket): void {
    const state = socket.data;
    if (state === undefined || state.released) {
      return;
    }
    state.released = true;
    state.ended = true;
    if (state.timer !== null) {
      clearTimeout(state.timer);
      state.timer = null;
    }
    sockets.delete(socket);
    if (state.counted) {
      state.counted = false;
      openConnections = Math.max(0, openConnections - 1);
      const count = perIp.get(state.remoteAddress) ?? 0;
      if (count <= 1) {
        perIp.delete(state.remoteAddress);
      } else {
        perIp.set(state.remoteAddress, count - 1);
      }
    }
  }

  /** Closes a connection and stops reading from it; the close callback releases the counters. */
  function endConnection(socket: SleepSocket, data: Buffer | null, reason: string): void {
    const state = socket.data;
    if (state !== undefined) {
      if (state.timer !== null) {
        clearTimeout(state.timer);
        state.timer = null;
      }
      state.ended = true;
    }
    logger?.debug("Sleep listener closed a connection", { reason });
    if (data === null) {
      socket.end();
    } else {
      socket.end(data);
    }
  }

  function handleFrame(socket: SleepSocket, state: ConnectionState, frame: Frame): void {
    if (state.phase === "handshake") {
      if (frame.id !== 0x00) {
        endConnection(socket, null, "unexpected_packet");
        return;
      }
      let handshake: Handshake;
      try {
        handshake = parseHandshake(frame.data);
      } catch (error) {
        if (error instanceof ProtocolDecodeError) {
          endConnection(socket, null, "bad_handshake");
          return;
        }
        throw error;
      }
      state.protocol = handshake.protocol;
      state.phase = handshake.next_state;
      return;
    }

    if (state.phase === "status") {
      if (frame.id === 0x00) {
        if (state.statusSent) {
          endConnection(socket, null, "duplicate_status_request");
          return;
        }
        state.statusSent = true;
        socket.write(buildStatusResponse(options.statusJson(state.protocol)));
        return;
      }
      if (frame.id === 0x01) {
        if (frame.data.length !== PONG_BYTES) {
          endConnection(socket, null, "bad_ping");
          return;
        }
        endConnection(socket, buildPong(frame.data), "pong");
        return;
      }
      endConnection(socket, null, "unexpected_packet");
      return;
    }

    if (state.phase === "login") {
      if (frame.id !== 0x00) {
        endConnection(socket, null, "unexpected_packet");
        return;
      }
      if (state.decided) {
        endConnection(socket, null, "duplicate_login");
        return;
      }
      state.decided = true;
      const playerName = parseLoginStartName(frame.data);
      if (playerName === null) {
        endConnection(socket, null, "bad_login_name");
        return;
      }
      const decision = options.decideLogin(playerName);
      endConnection(
        socket,
        buildLoginDisconnect(decision.message),
        decision.kind === "wake" ? "wake" : "refuse",
      );
      if (decision.kind === "wake") {
        queueMicrotask(() => {
          try {
            options.onWake(playerName);
          } catch (error) {
            logger?.debug("Sleep listener could not report a wake", {
              message: errorMessage(error),
            });
          }
        });
      }
    }
  }

  function handleData(socket: SleepSocket, chunk: Buffer): void {
    const state = socket.data;
    if (state === undefined || state.ended) {
      return;
    }
    try {
      if (!state.receivedAny && chunk.length > 0) {
        state.receivedAny = true;
        const first = chunk[0];
        if (first === LEGACY_PING_FIRST_BYTE || first === LEGACY_LOGIN_FIRST_BYTE) {
          endConnection(socket, null, "legacy_ping");
          return;
        }
      }
      state.buffer = Buffer.concat([state.buffer, chunk]);
      if (state.buffer.length > limits.maxBufferBytes) {
        endConnection(socket, null, "buffer_limit");
        return;
      }
      while (!state.ended) {
        let frame: Frame | null;
        try {
          frame = readFrame(state.buffer, limits.maxPacketBytes);
        } catch (error) {
          if (error instanceof ProtocolDecodeError) {
            endConnection(socket, null, "protocol_error");
            return;
          }
          throw error;
        }
        if (frame === null) {
          return;
        }
        state.buffer = state.buffer.subarray(frame.size);
        handleFrame(socket, state, frame);
      }
    } catch (error) {
      logger?.debug("Sleep listener dropped a connection", { message: errorMessage(error) });
      endConnection(socket, null, "internal_error");
    }
  }

  function handleOpen(socket: SleepSocket): void {
    const address = socket.remoteAddress;
    const current = perIp.get(address) ?? 0;
    if (openConnections >= limits.maxConnections || current >= limits.maxConnectionsPerIp) {
      logger?.debug("Sleep listener refused a connection", { reason: "connection_limit" });
      socket.end();
      return;
    }
    openConnections += 1;
    perIp.set(address, current + 1);
    const state: ConnectionState = {
      phase: "handshake",
      ended: false,
      buffer: Buffer.alloc(0),
      receivedAny: false,
      protocol: 0,
      statusSent: false,
      decided: false,
      counted: true,
      released: false,
      timer: null,
      remoteAddress: address,
    };
    socket.data = state;
    sockets.add(socket);
    state.timer = setTimeout(() => {
      state.timer = null;
      endConnection(socket, null, "timeout");
    }, limits.timeoutMs);
  }

  function close(): void {
    if (closed) {
      return;
    }
    closed = true;
    for (const socket of [...sockets]) {
      release(socket);
    }
    listener?.stop(true);
  }

  return new Promise<SleepListener>((resolve, reject) => {
    let created: Bun.TCPSocketListener<ConnectionState | undefined>;
    try {
      created = Bun.listen<ConnectionState | undefined>({
        hostname,
        port: options.port,
        socket: {
          open: handleOpen,
          data: handleData,
          close: release,
          error: (socket) => {
            logger?.debug("Sleep listener connection failed", { reason: "socket_error" });
            release(socket);
          },
        },
      });
    } catch (error) {
      reject(toListenError(error));
      return;
    }
    listener = created;
    resolve({
      port: created.port,
      connectionCount(): number {
        return openConnections;
      },
      close,
    });
  });
}
