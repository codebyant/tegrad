// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import {
  aeadDecrypt,
  aeadEncrypt,
  assertKdfParams,
  deriveKeyFromPassword,
  fingerprint,
  generateSalt,
  generateSigningKeyPair,
  KDF_KEY_BYTES,
  KDF_MODERATE,
  type KdfParams,
  type KdfPreset,
  memzero,
  type PublicKey,
  SIGNING_SECRET_KEY_BYTES,
  SIGNING_SEED_BYTES,
  type SigningKeyPair,
  signingKeyPairFromSeed,
  toBase64Url,
} from "../crypto";
import type { KeyId } from "../protocol";
import {
  buildPasswordAad,
  buildRecoveryAad,
  type ParsedVaultBlob,
  parseVaultBlob,
  VAULT_VERSION,
  type VaultBlob,
  type VaultKdf,
} from "./blob";
import { VaultError } from "./errors";
import { validatePassword } from "./password";
import {
  deriveRecoveryKey,
  formatRecoveryCode,
  generateRecoveryCodeBytes,
  parseRecoveryCode,
} from "./recovery-code";

export interface UnlockedVault {
  readonly account: KeyId;
  readonly publicKey: PublicKey;
  readonly keyPair: SigningKeyPair;
  lock(): void;
}

export interface CreateVaultParams {
  readonly password: string;
  readonly now?: number;
  readonly kdf?: KdfPreset;
  readonly userInputs?: readonly string[];
}

export interface CreateVaultResult {
  readonly blob: VaultBlob;
  readonly recoveryCode: string;
  readonly unlocked: UnlockedVault;
}

export interface ChangePasswordOptions {
  readonly now?: number;
  readonly kdf?: KdfPreset;
  readonly userInputs?: readonly string[];
}

export interface RotateRecoveryCodeResult {
  readonly blob: VaultBlob;
  readonly recoveryCode: string;
}

/**
 * Derives the password key somewhere else, for example in a worker thread. It must return exactly
 * what `deriveKeyFromPassword(password, params)` returns. The vault zeroes the returned array.
 */
export type DeriveKey = (password: string, params: KdfParams) => Promise<Uint8Array>;

export interface DeriveKeyOptions {
  readonly deriveKey: DeriveKey;
}

class UnlockedVaultHandle implements UnlockedVault {
  readonly #account: KeyId;
  readonly #keyPair: SigningKeyPair;
  #locked = false;

  constructor(account: KeyId, keyPair: SigningKeyPair) {
    this.#account = account;
    this.#keyPair = keyPair;
  }

  #assertOpen(): void {
    if (this.#locked) {
      throw new VaultError("locked", "Vault is locked");
    }
  }

  get account(): KeyId {
    this.#assertOpen();
    return this.#account;
  }

  get publicKey(): PublicKey {
    this.#assertOpen();
    return this.#keyPair.publicKey;
  }

  get keyPair(): SigningKeyPair {
    this.#assertOpen();
    return this.#keyPair;
  }

  lock(): void {
    if (this.#locked) return;
    memzero(this.#keyPair.secretKey);
    this.#locked = true;
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function assertValidTimestamp(now: number): void {
  if (!Number.isSafeInteger(now) || now < 0) {
    throw new RangeError("Timestamp must be a non-negative safe integer");
  }
}

function assertValidPassword(password: string, userInputs?: readonly string[]): void {
  const result = validatePassword(password, userInputs !== undefined ? { userInputs } : undefined);
  if (!result.ok) {
    throw new VaultError("weak_password", "Password does not meet strength requirements");
  }
}

interface VaultMeta {
  readonly v: typeof VAULT_VERSION;
  readonly account: KeyId;
  readonly public_key: string;
}

type PasswordSection = VaultBlob["password"];

interface PasswordWrap {
  readonly kdfParams: KdfParams;
  /** Encrypts the secret key and zeroes `derivedKey`. */
  seal(secretKey: Uint8Array, derivedKey: Uint8Array): PasswordSection;
}

function preparePasswordWrap(meta: VaultMeta, preset: KdfPreset): PasswordWrap {
  const salt = generateSalt();
  const kdfParams = {
    alg: preset.alg,
    opslimit: preset.opslimit,
    memlimit: preset.memlimit,
    salt,
  };
  assertKdfParams(kdfParams);

  const kdf: VaultKdf = {
    alg: kdfParams.alg,
    opslimit: kdfParams.opslimit,
    memlimit: kdfParams.memlimit,
    salt: toBase64Url(salt),
  };

  const aad = buildPasswordAad({
    v: meta.v,
    account: meta.account,
    public_key: meta.public_key,
    kdf,
  });

  return {
    kdfParams,
    seal(secretKey, derivedKey) {
      try {
        const wrapped = aeadEncrypt(secretKey, derivedKey, aad);
        return { kdf, wrapped_secret: toBase64Url(wrapped) };
      } finally {
        memzero(derivedKey);
      }
    },
  };
}

function wrapWithPassword(
  secretKey: Uint8Array,
  password: string,
  meta: VaultMeta,
  preset: KdfPreset,
): PasswordSection {
  const wrap = preparePasswordWrap(meta, preset);
  return wrap.seal(secretKey, deriveKeyFromPassword(password, wrap.kdfParams));
}

async function wrapWithPasswordAsync(
  secretKey: Uint8Array,
  password: string,
  meta: VaultMeta,
  preset: KdfPreset,
  deriveKey: DeriveKey,
): Promise<PasswordSection> {
  const wrap = preparePasswordWrap(meta, preset);
  return wrap.seal(secretKey, await deriveChecked(deriveKey, password, wrap.kdfParams));
}

/** Runs the external derivation and refuses a key that does not have the expected shape. */
async function deriveChecked(
  deriveKey: DeriveKey,
  password: string,
  params: KdfParams,
): Promise<Uint8Array> {
  const derivedKey: unknown = await deriveKey(password, params);
  if (!(derivedKey instanceof Uint8Array)) {
    throw new Error("deriveKey must return a Uint8Array");
  }
  if (derivedKey.length !== KDF_KEY_BYTES) {
    memzero(derivedKey);
    throw new Error(`deriveKey must return ${KDF_KEY_BYTES} bytes`);
  }
  return derivedKey;
}

function wrapWithRecovery(
  secretKey: Uint8Array,
  meta: VaultMeta,
): { readonly wrapped_secret: string; readonly recoveryCode: string } {
  const codeBytes = generateRecoveryCodeBytes();
  try {
    const recoveryCode = formatRecoveryCode(codeBytes);
    const recoveryKey = deriveRecoveryKey(codeBytes);
    try {
      const aad = buildRecoveryAad(meta);
      const wrapped = aeadEncrypt(secretKey, recoveryKey, aad);
      return {
        wrapped_secret: toBase64Url(wrapped),
        recoveryCode,
      };
    } finally {
      memzero(recoveryKey);
    }
  } finally {
    memzero(codeBytes);
  }
}

function verifyDecryptedSecretKey(
  rawSecretKey: Uint8Array,
  expectedPublicKey: Uint8Array,
  expectedAccount: KeyId,
): UnlockedVault {
  if (rawSecretKey.length !== SIGNING_SECRET_KEY_BYTES) {
    memzero(rawSecretKey);
    throw new VaultError("invalid_blob", "Decrypted key has invalid length");
  }

  const seed = rawSecretKey.slice(0, SIGNING_SEED_BYTES);
  let derived: SigningKeyPair;
  try {
    derived = signingKeyPairFromSeed(seed);
  } finally {
    memzero(seed);
  }

  const valid =
    bytesEqual(derived.publicKey, expectedPublicKey) &&
    bytesEqual(derived.secretKey, rawSecretKey) &&
    fingerprint(derived.publicKey) === expectedAccount;

  memzero(rawSecretKey);

  if (!valid) {
    memzero(derived.secretKey);
    throw new VaultError("invalid_blob", "Decrypted key does not match vault metadata");
  }

  return new UnlockedVaultHandle(expectedAccount, derived);
}

interface NewVault {
  readonly now: number;
  readonly keyPair: SigningKeyPair;
  readonly meta: VaultMeta;
}

function prepareNewVault(params: CreateVaultParams): NewVault {
  const now = params.now ?? Date.now();
  assertValidTimestamp(now);
  assertValidPassword(params.password, params.userInputs);

  const keyPair = generateSigningKeyPair();
  const meta = {
    v: VAULT_VERSION,
    account: fingerprint(keyPair.publicKey),
    public_key: toBase64Url(keyPair.publicKey),
  };
  return { now, keyPair, meta };
}

function finishNewVault(
  { now, keyPair, meta }: NewVault,
  passwordSection: PasswordSection,
): CreateVaultResult {
  const { wrapped_secret, recoveryCode } = wrapWithRecovery(keyPair.secretKey, meta);
  const blob: VaultBlob = {
    v: meta.v,
    account: meta.account,
    public_key: meta.public_key,
    created_at: now,
    password: passwordSection,
    recovery: { wrapped_secret },
  };
  return { blob, recoveryCode, unlocked: new UnlockedVaultHandle(meta.account, keyPair) };
}

export function createVault(params: CreateVaultParams): CreateVaultResult {
  const vault = prepareNewVault(params);
  const { secretKey } = vault.keyPair;
  try {
    const preset = params.kdf ?? KDF_MODERATE;
    return finishNewVault(vault, wrapWithPassword(secretKey, params.password, vault.meta, preset));
  } catch (err) {
    memzero(secretKey);
    throw err;
  }
}

/** `createVault` with the password key derived by `deriveKey`. */
export async function createVaultAsync(
  params: CreateVaultParams & DeriveKeyOptions,
): Promise<CreateVaultResult> {
  const vault = prepareNewVault(params);
  const { secretKey } = vault.keyPair;
  try {
    const passwordSection = await wrapWithPasswordAsync(
      secretKey,
      params.password,
      vault.meta,
      params.kdf ?? KDF_MODERATE,
      params.deriveKey,
    );
    return finishNewVault(vault, passwordSection);
  } catch (err) {
    memzero(secretKey);
    throw err;
  }
}

/** Decrypts the secret key with the password key and zeroes `derivedKey`. */
function openWithDerivedKey(parsed: ParsedVaultBlob, derivedKey: Uint8Array): UnlockedVault {
  let rawSecretKey: Uint8Array;
  try {
    const aad = buildPasswordAad({
      v: parsed.blob.v,
      account: parsed.blob.account,
      public_key: parsed.blob.public_key,
      kdf: parsed.blob.password.kdf,
    });
    rawSecretKey = aeadDecrypt(parsed.passwordWrapped, derivedKey, aad);
  } catch {
    throw new VaultError("unlock_failed", "Failed to unlock vault");
  } finally {
    memzero(derivedKey);
  }

  return verifyDecryptedSecretKey(rawSecretKey, parsed.publicKeyBytes, parsed.blob.account);
}

export function unlockVault(blob: unknown, password: string): UnlockedVault {
  const parsed = parseVaultBlob(blob);
  return openWithDerivedKey(parsed, deriveKeyFromPassword(password, parsed.kdfParams));
}

/** `unlockVault` with the password key derived by `deriveKey`. */
export async function unlockVaultAsync(
  blob: unknown,
  password: string,
  { deriveKey }: DeriveKeyOptions,
): Promise<UnlockedVault> {
  const parsed = parseVaultBlob(blob);
  return openWithDerivedKey(parsed, await deriveChecked(deriveKey, password, parsed.kdfParams));
}

export function unlockVaultWithRecovery(blob: unknown, recoveryCode: string): UnlockedVault {
  const parsed = parseVaultBlob(blob);
  const codeBytes = parseRecoveryCode(recoveryCode);

  let recoveryKey: Uint8Array;
  try {
    recoveryKey = deriveRecoveryKey(codeBytes);
  } finally {
    memzero(codeBytes);
  }

  const aad = buildRecoveryAad({
    v: parsed.blob.v,
    account: parsed.blob.account,
    public_key: parsed.blob.public_key,
  });

  let rawSecretKey: Uint8Array;
  try {
    rawSecretKey = aeadDecrypt(parsed.recoveryWrapped, recoveryKey, aad);
  } catch {
    throw new VaultError("unlock_failed", "Failed to unlock vault with recovery code");
  } finally {
    memzero(recoveryKey);
  }

  return verifyDecryptedSecretKey(rawSecretKey, parsed.publicKeyBytes, parsed.blob.account);
}

/** With `options.deriveKey` the password key is derived outside the calling thread. */
export async function withUnlockedVault<T>(
  blob: unknown,
  password: string,
  fn: (unlocked: UnlockedVault) => T | Promise<T>,
  options?: DeriveKeyOptions,
): Promise<T> {
  const unlocked = options
    ? await unlockVaultAsync(blob, password, options)
    : unlockVault(blob, password);
  try {
    return await fn(unlocked);
  } finally {
    unlocked.lock();
  }
}

function assertValidPasswordChange(newPassword: string, options?: ChangePasswordOptions): void {
  if (options?.now !== undefined) {
    assertValidTimestamp(options.now);
  }
  assertValidPassword(newPassword, options?.userInputs);
}

function metaOf({ v, account, public_key }: VaultBlob): VaultMeta {
  return { v, account, public_key };
}

function replacePasswordSection(blob: VaultBlob, password: PasswordSection): VaultBlob {
  return {
    ...metaOf(blob),
    created_at: blob.created_at,
    password,
    recovery: { wrapped_secret: blob.recovery.wrapped_secret },
  };
}

/** Wraps the key of an open vault with a new password, then locks the vault. */
function rewrapPassword(
  blob: VaultBlob,
  unlocked: UnlockedVault,
  newPassword: string,
  options?: ChangePasswordOptions,
): VaultBlob {
  try {
    const { secretKey } = unlocked.keyPair;
    const preset = options?.kdf ?? KDF_MODERATE;
    return replacePasswordSection(
      blob,
      wrapWithPassword(secretKey, newPassword, metaOf(blob), preset),
    );
  } finally {
    unlocked.lock();
  }
}

async function rewrapPasswordAsync(
  blob: VaultBlob,
  unlocked: UnlockedVault,
  newPassword: string,
  options: ChangePasswordOptions & DeriveKeyOptions,
): Promise<VaultBlob> {
  try {
    const passwordSection = await wrapWithPasswordAsync(
      unlocked.keyPair.secretKey,
      newPassword,
      metaOf(blob),
      options.kdf ?? KDF_MODERATE,
      options.deriveKey,
    );
    return replacePasswordSection(blob, passwordSection);
  } finally {
    unlocked.lock();
  }
}

export function changePassword(
  blob: unknown,
  oldPassword: string,
  newPassword: string,
  options?: ChangePasswordOptions,
): VaultBlob {
  assertValidPasswordChange(newPassword, options);
  const parsed = parseVaultBlob(blob);
  return rewrapPassword(parsed.blob, unlockVault(parsed.blob, oldPassword), newPassword, options);
}

/** `changePassword` with both password keys derived by `deriveKey`. */
export async function changePasswordAsync(
  blob: unknown,
  oldPassword: string,
  newPassword: string,
  options: ChangePasswordOptions & DeriveKeyOptions,
): Promise<VaultBlob> {
  assertValidPasswordChange(newPassword, options);
  const parsed = parseVaultBlob(blob);
  const unlocked = await unlockVaultAsync(parsed.blob, oldPassword, options);
  return rewrapPasswordAsync(parsed.blob, unlocked, newPassword, options);
}

/** Issues a new recovery code for an open vault, then locks the vault. */
function rewrapRecovery(blob: VaultBlob, unlocked: UnlockedVault): RotateRecoveryCodeResult {
  try {
    const { wrapped_secret, recoveryCode } = wrapWithRecovery(
      unlocked.keyPair.secretKey,
      metaOf(blob),
    );
    const nextBlob: VaultBlob = {
      ...metaOf(blob),
      created_at: blob.created_at,
      password: {
        kdf: { ...blob.password.kdf },
        wrapped_secret: blob.password.wrapped_secret,
      },
      recovery: { wrapped_secret },
    };
    return { blob: nextBlob, recoveryCode };
  } finally {
    unlocked.lock();
  }
}

export function rotateRecoveryCode(blob: unknown, password: string): RotateRecoveryCodeResult {
  const parsed = parseVaultBlob(blob);
  return rewrapRecovery(parsed.blob, unlockVault(parsed.blob, password));
}

/** `rotateRecoveryCode` with the password key derived by `deriveKey`. */
export async function rotateRecoveryCodeAsync(
  blob: unknown,
  password: string,
  options: DeriveKeyOptions,
): Promise<RotateRecoveryCodeResult> {
  const parsed = parseVaultBlob(blob);
  return rewrapRecovery(parsed.blob, await unlockVaultAsync(parsed.blob, password, options));
}

export function resetPasswordWithRecovery(
  blob: unknown,
  recoveryCode: string,
  newPassword: string,
  options?: ChangePasswordOptions,
): VaultBlob {
  assertValidPasswordChange(newPassword, options);
  const parsed = parseVaultBlob(blob);
  const unlocked = unlockVaultWithRecovery(parsed.blob, recoveryCode);
  return rewrapPassword(parsed.blob, unlocked, newPassword, options);
}

/** `resetPasswordWithRecovery` with the new password key derived by `deriveKey`. */
export async function resetPasswordWithRecoveryAsync(
  blob: unknown,
  recoveryCode: string,
  newPassword: string,
  options: ChangePasswordOptions & DeriveKeyOptions,
): Promise<VaultBlob> {
  assertValidPasswordChange(newPassword, options);
  const parsed = parseVaultBlob(blob);
  const unlocked = unlockVaultWithRecovery(parsed.blob, recoveryCode);
  return rewrapPasswordAsync(parsed.blob, unlocked, newPassword, options);
}
