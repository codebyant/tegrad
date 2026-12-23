// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { beforeAll, describe, expect, test } from "bun:test";
import { deriveKeyFromPassword, KDF_FLOOR, type KdfParams, ready } from "../crypto";
import {
  changePasswordAsync,
  createVault,
  createVaultAsync,
  type DeriveKey,
  resetPasswordWithRecoveryAsync,
  rotateRecoveryCodeAsync,
  unlockVault,
  unlockVaultAsync,
  unlockVaultWithRecovery,
  VaultError,
  withUnlockedVault,
} from "./index";

const PW_1 = "correct-horse-battery-staple-91!";
const PW_2 = "cobalt-lantern-quartz-monolith-73#";

/** Stands in for a worker thread and records what crossed the boundary. */
function recordingDeriver(): {
  deriveKey: DeriveKey;
  calls: KdfParams[];
  keys: Uint8Array[];
} {
  const calls: KdfParams[] = [];
  const keys: Uint8Array[] = [];
  return {
    calls,
    keys,
    deriveKey: async (password, params) => {
      calls.push(params);
      const key = deriveKeyFromPassword(password, params);
      keys.push(key);
      return key;
    },
  };
}

async function errorCode(promise: Promise<unknown>): Promise<string> {
  const err = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(VaultError);
  return (err as VaultError).code;
}

beforeAll(async () => {
  await ready();
});

describe("vault functions with an external key deriver", () => {
  test("vaults are interchangeable between the sync and async functions", async () => {
    const { deriveKey, calls, keys } = recordingDeriver();

    const fromAsync = await createVaultAsync({ password: PW_1, kdf: KDF_FLOOR, deriveKey });
    expect(unlockVault(fromAsync.blob, PW_1).account).toBe(fromAsync.unlocked.account);

    const fromSync = createVault({ password: PW_1, kdf: KDF_FLOOR });
    const opened = await unlockVaultAsync(fromSync.blob, PW_1, { deriveKey });
    expect(opened.account).toBe(fromSync.unlocked.account);

    expect(calls).toHaveLength(2);
    expect(calls[0]).toMatchObject(KDF_FLOOR);
    // Derived keys do not outlive the operation.
    expect(keys.every((key) => key.every((byte) => byte === 0))).toBe(true);
  });

  test("password change, recovery rotation and recovery reset keep the account key", async () => {
    const { deriveKey } = recordingDeriver();
    const created = createVault({ password: PW_1, kdf: KDF_FLOOR });
    const account = created.unlocked.account;

    const changed = await changePasswordAsync(created.blob, PW_1, PW_2, {
      kdf: KDF_FLOOR,
      deriveKey,
    });
    expect(unlockVault(changed, PW_2).account).toBe(account);

    const rotated = await rotateRecoveryCodeAsync(changed, PW_2, { deriveKey });
    expect(unlockVaultWithRecovery(rotated.blob, rotated.recoveryCode).account).toBe(account);
    expect(() => unlockVaultWithRecovery(rotated.blob, created.recoveryCode)).toThrow(VaultError);

    const reset = await resetPasswordWithRecoveryAsync(rotated.blob, rotated.recoveryCode, PW_1, {
      kdf: KDF_FLOOR,
      deriveKey,
    });
    expect(unlockVault(reset, PW_1).account).toBe(account);
  });

  test("withUnlockedVault uses the deriver and locks afterwards", async () => {
    const { deriveKey, calls } = recordingDeriver();
    const { blob, unlocked } = createVault({ password: PW_1, kdf: KDF_FLOOR });
    const handle = await withUnlockedVault(
      blob,
      PW_1,
      (open) => {
        expect(open.account).toBe(unlocked.account);
        return open;
      },
      { deriveKey },
    );
    expect(calls).toHaveLength(1);
    expect(() => handle.keyPair).toThrow(VaultError);
  });

  test("keeps the error codes: wrong password, and weak password before deriving", async () => {
    const { deriveKey, calls } = recordingDeriver();
    const { blob, recoveryCode } = createVault({ password: PW_1, kdf: KDF_FLOOR });

    expect(await errorCode(unlockVaultAsync(blob, PW_2, { deriveKey }))).toBe("unlock_failed");
    calls.length = 0;
    expect(await errorCode(createVaultAsync({ password: "short", deriveKey }))).toBe(
      "weak_password",
    );
    expect(await errorCode(changePasswordAsync(blob, PW_1, "short", { deriveKey }))).toBe(
      "weak_password",
    );
    expect(
      await errorCode(resetPasswordWithRecoveryAsync(blob, recoveryCode, "short", { deriveKey })),
    ).toBe("weak_password");
    expect(calls).toHaveLength(0);
  });

  test("a failing or malformed deriver is not reported as a wrong password", async () => {
    const { blob } = createVault({ password: PW_1, kdf: KDF_FLOOR });
    const crash = unlockVaultAsync(blob, PW_1, {
      deriveKey: () => Promise.reject(new Error("worker died")),
    });
    await expect(crash).rejects.toThrow("worker died");
    const short = unlockVaultAsync(blob, PW_1, { deriveKey: async () => new Uint8Array(16) });
    await expect(short).rejects.toThrow("32 bytes");
  });
});
