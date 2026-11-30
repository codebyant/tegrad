// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { z } from "zod";
import { fromBase64Url, type PublicKey, SIGNING_PUBLIC_KEY_BYTES } from "../crypto";
import { UpdateError } from "./errors";

/**
 * Public key derived from the well-known development seed (32 bytes of 0x42).
 * Never trusted in production builds unless TEGRAD_ALLOW_TEST_RELEASE_KEY=1 is explicitly set.
 */
export const TEST_RELEASE_PUBLIC_KEY_BASE64URL = "IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI";

export const RELEASE_PUBLIC_KEY_BASE64URL: string = "fBWbUN-DBI64nMpknJTyQy5dm9kNxqmuHnTCMZm_M9Q";

const releaseKeyEnvSchema = z.object({
  TEGRAD_ALLOW_TEST_RELEASE_KEY: z.string().optional(),
});

let cachedTestReleasePublicKey: PublicKey | null = null;

function getTestReleasePublicKeyBytes(): PublicKey {
  if (cachedTestReleasePublicKey === null) {
    cachedTestReleasePublicKey = fromBase64Url(TEST_RELEASE_PUBLIC_KEY_BASE64URL);
  }
  return cachedTestReleasePublicKey;
}

export function isPlaceholderReleaseKey(
  publicKey: PublicKey | string = RELEASE_PUBLIC_KEY_BASE64URL,
): boolean {
  if (typeof publicKey === "string") {
    return publicKey.trim() === TEST_RELEASE_PUBLIC_KEY_BASE64URL;
  }
  const testKey = getTestReleasePublicKeyBytes();
  if (publicKey.length !== testKey.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < testKey.length; i++) {
    diff |= (publicKey[i] ?? 0) ^ (testKey[i] ?? 0);
  }
  return diff === 0;
}

export function isTestReleaseKeyAllowed(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const parsed = releaseKeyEnvSchema.parse({
    TEGRAD_ALLOW_TEST_RELEASE_KEY: env.TEGRAD_ALLOW_TEST_RELEASE_KEY,
  });
  return parsed.TEGRAD_ALLOW_TEST_RELEASE_KEY === "1";
}

export interface AssertReleaseKeyOptions {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly allowTestKey?: boolean;
}

export function assertReleaseKeyAllowed(
  publicKey: PublicKey,
  options: AssertReleaseKeyOptions = {},
): void {
  if (!isPlaceholderReleaseKey(publicKey)) {
    return;
  }
  if (options.allowTestKey === true || isTestReleaseKeyAllowed(options.env)) {
    return;
  }
  throw new UpdateError(
    "placeholder_release_key",
    "Refusing update: this build embeds the public test release key; auto-update is disabled (set TEGRAD_ALLOW_TEST_RELEASE_KEY=1 for local development only)",
  );
}

/**
 * Fixed 12-byte ASN.1 DER SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112).
 * Followed directly by the 32-byte raw Ed25519 public key.
 */
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

let embeddedKeyOverride: string | null = null;

/**
 * Tests only: makes getReleasePublicKey() return another key, as if the binary embedded it.
 * Pass null to restore the real embedded key. Not reachable from the environment or config.
 */
export function setEmbeddedReleaseKeyForTests(publicKeyBase64Url: string | null): void {
  embeddedKeyOverride = publicKeyBase64Url;
}

export function getReleasePublicKey(): PublicKey {
  const key = fromBase64Url(embeddedKeyOverride ?? RELEASE_PUBLIC_KEY_BASE64URL);
  if (key.length !== SIGNING_PUBLIC_KEY_BYTES) {
    throw new UpdateError(
      "bad_manifest_signature",
      `Embedded release public key must be ${SIGNING_PUBLIC_KEY_BYTES} bytes`,
    );
  }
  return key;
}

export function ed25519PublicKeyToPem(publicKey: PublicKey): string {
  if (publicKey.length !== SIGNING_PUBLIC_KEY_BYTES) {
    throw new RangeError(`Ed25519 public key must be ${SIGNING_PUBLIC_KEY_BYTES} bytes`);
  }
  const der = new Uint8Array(ED25519_SPKI_PREFIX.length + publicKey.length);
  der.set(ED25519_SPKI_PREFIX, 0);
  der.set(publicKey, ED25519_SPKI_PREFIX.length);
  const b64 = Buffer.from(der).toString("base64");
  return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----\n`;
}

export function ed25519PublicKeyFromPem(pem: string): PublicKey {
  const stripped = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  const der = new Uint8Array(Buffer.from(stripped, "base64"));
  if (der.length !== ED25519_SPKI_PREFIX.length + SIGNING_PUBLIC_KEY_BYTES) {
    throw new UpdateError("bad_manifest_signature", "Invalid Ed25519 SPKI PEM length");
  }
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
    if (der[i] !== ED25519_SPKI_PREFIX[i]) {
      throw new UpdateError("bad_manifest_signature", "Invalid Ed25519 SPKI DER header");
    }
  }
  return der.subarray(ED25519_SPKI_PREFIX.length);
}
