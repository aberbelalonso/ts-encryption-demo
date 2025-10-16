/**
 * Core types for encryption algorithms
 */

export interface EncryptionResult {
  encrypted: string | Uint8Array;
  key?: string | Uint8Array | undefined;
  iv?: string | Uint8Array | undefined;
  metadata?: Record<string, unknown> | undefined;
}

export interface DecryptionResult {
  decrypted: string | Uint8Array;
  metadata?: Record<string, unknown>;
}

export interface KeyPair {
  publicKey: string | Uint8Array;
  privateKey: string | Uint8Array;
}

export interface AlgorithmImplementation {
  name: string;
  type: "symmetric" | "asymmetric";
  encrypt(
    data: string | Uint8Array,
    key?: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult>;
  decrypt(
    encryptedData: string | Uint8Array,
    key: string | Uint8Array | KeyPair
  ): Promise<DecryptionResult>;
  generateKey?(): Promise<string | Uint8Array | KeyPair>;
}
