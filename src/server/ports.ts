// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { readFileSync } from "node:fs";
import { DEFAULT_SERVER_PORT } from "../protocol";

/** How many ports past the default to try before giving up and using the default. */
export const PORT_SEARCH_LIMIT = 200;

/** TCP state "LISTEN" in /proc/net/tcp. */
const TCP_LISTEN = "0A";

export type ListeningPorts = () => ReadonlySet<number>;

/**
 * TCP ports something on this machine listens on, read from /proc/net/tcp{,6}. tegrad never
 * opens a socket to find out (src/server must not listen); off Linux it knows of none.
 */
export const readListeningTcpPorts: ListeningPorts = () => {
  const ports = new Set<number>();
  for (const file of ["/proc/net/tcp", "/proc/net/tcp6"]) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n").slice(1)) {
      const fields = line.trim().split(/\s+/);
      const local = fields[1];
      if (!local || fields[3] !== TCP_LISTEN) continue;
      const port = Number.parseInt(local.slice(local.lastIndexOf(":") + 1), 16);
      if (Number.isInteger(port)) ports.add(port);
    }
  }
  return ports;
};

/**
 * The first port from 25565 up that no other server of this agent is set to, and that
 * nothing else on the machine listens on. Servers can then run at the same time.
 */
export function nextFreeServerPort(
  takenByServers: ReadonlySet<number>,
  listening: ListeningPorts = readListeningTcpPorts,
): number {
  const busy = listening();
  for (let port = DEFAULT_SERVER_PORT; port < DEFAULT_SERVER_PORT + PORT_SEARCH_LIMIT; port++) {
    if (!takenByServers.has(port) && !busy.has(port)) return port;
  }
  return DEFAULT_SERVER_PORT;
}
