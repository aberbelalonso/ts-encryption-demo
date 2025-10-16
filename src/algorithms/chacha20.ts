import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  DecryptionResult,
  EncryptionResult,
} from "../types/types";

/**
 * ChaCha20-Poly1305 implementation using Node.js built-in crypto
 * A modern, fast, and secure authenticated encryption algorithm
 */
export class ChaCha20Algorithm implements AlgorithmImplementation {
  public readonly name = "ChaCha20-Poly1305";
  public readonly type = "symmetric" as const;

  /**
   * Encrypts data using ChaCha20-Poly1305
   * @param data - Data to encrypt (string or Uint8Array)
   * @param key - Optional encryption key (32 bytes)
   * @returns Promise resolving to encryption result
   */
  async encrypt(
    data: string | Uint8Array,
    key?: string | Uint8Array
  ): Promise<EncryptionResult> {
    try {
      // Convert input data to Buffer
      const plaintext =
        typeof data === "string"
          ? Buffer.from(data, "utf8")
          : Buffer.from(data);

      // Generate or use provided key (32 bytes for ChaCha20)
      let encryptionKey: Buffer;
      if (key) {
        encryptionKey =
          typeof key === "string"
            ? Buffer.from(key, "base64")
            : Buffer.from(key);
      } else {
        encryptionKey = crypto.randomBytes(32);
      }

      // Generate random nonce (12 bytes for ChaCha20-Poly1305)
      const nonce = crypto.randomBytes(12);

      // Encrypt using ChaCha20-Poly1305
      const cipher = crypto.createCipheriv(
        "chacha20-poly1305",
        encryptionKey,
        nonce
      );

      const encrypted = Buffer.concat([
        cipher.update(plaintext),
        cipher.final(),
      ]);

      // Get authentication tag
      const authTag = cipher.getAuthTag();

      // Combine nonce, auth tag, and encrypted data
      const combined = Buffer.concat([nonce, authTag, encrypted]);

      return {
        encrypted: combined.toString("base64"),
        key: key === undefined ? encryptionKey.toString("base64") : undefined,
        iv: nonce.toString("base64"),
        metadata: {
          algorithm: this.name,
          keySize: 256,
          nonceSize: 96, // 12 bytes = 96 bits for ChaCha20-Poly1305
          authenticated: true,
        },
      };
    } catch (error) {
      throw new Error(
        `ChaCha20 encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Decrypts data using ChaCha20-Poly1305
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param key - Decryption key (32 bytes)
   * @returns Promise resolving to decryption result
   */
  async decrypt(
    encryptedData: string | Uint8Array,
    key: string | Uint8Array
  ): Promise<DecryptionResult> {
    try {
      // Convert key to Buffer
      const decryptionKey =
        typeof key === "string" ? Buffer.from(key, "base64") : Buffer.from(key);

      // Decode encrypted data
      const combined =
        typeof encryptedData === "string"
          ? Buffer.from(encryptedData, "base64")
          : Buffer.from(encryptedData);

      // Extract components: nonce (12 bytes), auth tag (16 bytes), encrypted data
      const nonce = combined.subarray(0, 12);
      const authTag = combined.subarray(12, 28);
      const encrypted = combined.subarray(28);

      // Decrypt using ChaCha20-Poly1305
      const decipher = crypto.createDecipheriv(
        "chacha20-poly1305",
        decryptionKey,
        nonce
      );
      decipher.setAuthTag(authTag);

      const decrypted = Buffer.concat([
        decipher.update(encrypted),
        decipher.final(),
      ]);

      // Convert back to string
      const decryptedText = decrypted.toString("utf8");

      return {
        decrypted: decryptedText,
        metadata: {
          algorithm: this.name,
          keySize: 256,
          nonceSize: 96, // 12 bytes = 96 bits for ChaCha20-Poly1305
          authenticated: true,
        },
      };
    } catch (error) {
      throw new Error(
        `ChaCha20 decryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Generates a random ChaCha20 key
   * @returns Promise resolving to base64-encoded key
   */
  async generateKey(): Promise<string> {
    const key = crypto.randomBytes(32);
    return key.toString("base64");
  }
}
