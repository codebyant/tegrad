import { type KdfParams, type KdfPreset, type PublicKey, type SigningKeyPair } from "../crypto";
import type { KeyId } from "../protocol";
import { type VaultBlob } from "./blob";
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
export declare function createVault(params: CreateVaultParams): CreateVaultResult;
/** `createVault` with the password key derived by `deriveKey`. */
export declare function createVaultAsync(params: CreateVaultParams & DeriveKeyOptions): Promise<CreateVaultResult>;
export declare function unlockVault(blob: unknown, password: string): UnlockedVault;
/** `unlockVault` with the password key derived by `deriveKey`. */
export declare function unlockVaultAsync(blob: unknown, password: string, { deriveKey }: DeriveKeyOptions): Promise<UnlockedVault>;
export declare function unlockVaultWithRecovery(blob: unknown, recoveryCode: string): UnlockedVault;
/** With `options.deriveKey` the password key is derived outside the calling thread. */
export declare function withUnlockedVault<T>(blob: unknown, password: string, fn: (unlocked: UnlockedVault) => T | Promise<T>, options?: DeriveKeyOptions): Promise<T>;
export declare function changePassword(blob: unknown, oldPassword: string, newPassword: string, options?: ChangePasswordOptions): VaultBlob;
/** `changePassword` with both password keys derived by `deriveKey`. */
export declare function changePasswordAsync(blob: unknown, oldPassword: string, newPassword: string, options: ChangePasswordOptions & DeriveKeyOptions): Promise<VaultBlob>;
export declare function rotateRecoveryCode(blob: unknown, password: string): RotateRecoveryCodeResult;
/** `rotateRecoveryCode` with the password key derived by `deriveKey`. */
export declare function rotateRecoveryCodeAsync(blob: unknown, password: string, options: DeriveKeyOptions): Promise<RotateRecoveryCodeResult>;
export declare function resetPasswordWithRecovery(blob: unknown, recoveryCode: string, newPassword: string, options?: ChangePasswordOptions): VaultBlob;
/** `resetPasswordWithRecovery` with the new password key derived by `deriveKey`. */
export declare function resetPasswordWithRecoveryAsync(blob: unknown, recoveryCode: string, newPassword: string, options: ChangePasswordOptions & DeriveKeyOptions): Promise<VaultBlob>;
