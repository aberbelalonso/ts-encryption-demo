import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  DecryptionResult,
  EncryptionResult,
} from "../types/types";

/**
 * AES (Advanced Encryption Standard) implementation using Node.js built-in crypto
 * Supports AES-256-GCM mode with built-in authentication
 */
export class AESAlgorithm implements AlgorithmImplementation {
  public readonly name = "AES-256-GCM";
  public readonly type = "symmetric" as const;

  /**
   * Encrypts data using AES-256-GCM
   * @param data - Data to encrypt (string or Uint8Array)
   * @param key - Optional encryption key (32 bytes for AES-256)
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

      // Generate or use provided key (32 bytes for AES-256)
      let encryptionKey: Buffer;
      if (key) {
        encryptionKey =
          typeof key === "string"
            ? Buffer.from(key, "base64")
            : Buffer.from(key);
      } else {
        encryptionKey = crypto.randomBytes(32);
      }

      // Generate random IV (12 bytes for GCM - recommended size)
      const iv = crypto.randomBytes(12);

      // Create GCM cipher
      const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);

      // Encrypt the data
      const encrypted = Buffer.concat([
        cipher.update(plaintext),
        cipher.final(),
      ]);

      // Get the authentication tag
      const authTag = cipher.getAuthTag();

      // Combine IV, encrypted data, and auth tag
      const combined = Buffer.concat([iv, encrypted, authTag]);
      const encryptedBase64 = combined.toString("base64");

      return {
        encrypted: encryptedBase64,
        key:
          typeof key === "undefined"
            ? encryptionKey.toString("base64")
            : undefined,
        iv: iv.toString("base64"),
        metadata: {
          algorithm: this.name,
          keySize: 256,
          ivSize: 96, // 12 bytes = 96 bits
          authenticated: true,
          tagSize: 128, // 16 bytes = 128 bits
        },
      };
    } catch (error) {
      throw new Error(
        `AES-GCM encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Decrypts data using AES-256-GCM
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param key - Decryption key (32 bytes for AES-256)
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

      // Extract IV, auth tag, and encrypted data
      const iv = combined.subarray(0, 12);
      const authTag = combined.subarray(-16);
      const encrypted = combined.subarray(12, -16);

      // Create GCM decipher
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        decryptionKey,
        iv
      );
      decipher.setAuthTag(authTag);

      // Decrypt the data (authentication is verified automatically)
      const decrypted = Buffer.concat([
        decipher.update(encrypted),
        decipher.final(),
      ]);

      return {
        decrypted: decrypted.toString("utf8"),
        metadata: {
          algorithm: this.name,
          keySize: 256,
          ivSize: 96,
          authenticated: true,
          tagSize: 128,
        },
      };
    } catch (error) {
      // Handle Node.js crypto authentication errors
      const errorMessage =
        error instanceof Error ? error.message : String(error);

      if (
        errorMessage.includes("unable to authenticate data") ||
        errorMessage.includes("Unsupported state or unable to authenticate") ||
        errorMessage.includes("authentication")
      ) {
        throw new Error(
          "Authentication verification failed - data may be corrupted or tampered with"
        );
      }

      throw new Error(`AES-GCM decryption failed: ${errorMessage}`);
    }
  }

  /**
   * Generates a random AES-256 key
   * @returns Promise resolving to base64-encoded key
   */
  async generateKey(): Promise<string> {
    return crypto.randomBytes(32).toString("base64");
  }
}
