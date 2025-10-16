import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  DecryptionResult,
  EncryptionResult,
  KeyPair,
} from "../../types/types";

/**
 * Base RSA implementation with common functionality
 * Provides shared key generation, validation, and core crypto operations
 */
export abstract class BaseRSAAlgorithm implements AlgorithmImplementation {
  public abstract readonly name: string;
  public readonly type = "asymmetric" as const;

  protected readonly modulusLength = 2048;
  protected readonly maxPlaintextBytes = 190; // RSA-2048 with OAEP-SHA256

  /**
   * Encrypts data using RSA public key
   * @param data - Data to encrypt (string or Uint8Array)
   * @param keyPair - RSA key pair (uses public key for encryption)
   * @returns Promise resolving to encryption result
   */
  async encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult> {
    try {
      const { publicKey } = this.validateKeyPair(keyPair);
      const plaintext = this.validateAndConvertData(data);

      // Encrypt using RSA-OAEP with SHA-256
      const encrypted = this.performRSAEncryption(plaintext, publicKey);

      return {
        encrypted: encrypted.toString("base64"),
        metadata: this.createMetadata(this.name),
      };
    } catch (error) {
      throw new Error(
        `RSA encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Decrypts data using RSA private key
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param keyPair - RSA key pair (uses private key for decryption)
   * @returns Promise resolving to decryption result
   */
  async decrypt(
    encryptedData: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<DecryptionResult> {
    try {
      const { privateKey } = this.validateKeyPair(keyPair);
      const encrypted = this.convertEncryptedData(encryptedData);

      // Decrypt using RSA-OAEP with SHA-256
      const decrypted = this.performRSADecryption(encrypted, privateKey);

      return {
        decrypted: decrypted.toString("utf8"),
        metadata: this.createMetadata(this.name),
      };
    } catch (error) {
      throw new Error(
        `RSA decryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Validates input and extracts key pair
   * @param keyPair - RSA key pair
   * @returns Validated key pair with string keys
   */
  protected validateKeyPair(keyPair: string | Uint8Array | KeyPair): {
    publicKey: string;
    privateKey: string;
  } {
    if (typeof keyPair === "string" || keyPair instanceof Uint8Array) {
      throw new Error("RSA operations require a KeyPair object");
    }

    const publicKey =
      typeof keyPair.publicKey === "string"
        ? keyPair.publicKey
        : new TextDecoder().decode(keyPair.publicKey);

    const privateKey =
      typeof keyPair.privateKey === "string"
        ? keyPair.privateKey
        : new TextDecoder().decode(keyPair.privateKey);

    return { publicKey, privateKey };
  }

  /**
   * Converts input data to Buffer and validates size
   * @param data - Input data
   * @param maxBytes - Maximum allowed bytes
   * @returns Buffer containing the data
   */
  protected validateAndConvertData(
    data: string | Uint8Array,
    maxBytes: number = this.maxPlaintextBytes
  ): Buffer {
    const buffer =
      typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);

    if (buffer.length > maxBytes) {
      throw new Error(
        `Data too large for RSA encryption. Maximum ${maxBytes} bytes, got ${buffer.length}`
      );
    }

    return buffer;
  }

  /**
   * Performs RSA encryption using OAEP padding
   * @param plaintext - Data to encrypt
   * @param publicKey - PEM-formatted public key
   * @returns Encrypted buffer
   */
  protected performRSAEncryption(plaintext: Buffer, publicKey: string): Buffer {
    return crypto.publicEncrypt(
      {
        key: publicKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      plaintext
    );
  }

  /**
   * Performs RSA decryption using OAEP padding
   * @param ciphertext - Encrypted data
   * @param privateKey - PEM-formatted private key
   * @returns Decrypted buffer
   */
  protected performRSADecryption(
    ciphertext: Buffer,
    privateKey: string
  ): Buffer {
    return crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      ciphertext
    );
  }

  /**
   * Converts encrypted data to Buffer
   * @param encryptedData - Base64 string or Uint8Array
   * @returns Buffer containing encrypted data
   */
  protected convertEncryptedData(encryptedData: string | Uint8Array): Buffer {
    return typeof encryptedData === "string"
      ? Buffer.from(encryptedData, "base64")
      : Buffer.from(encryptedData);
  }

  /**
   * Generates an RSA-2048 key pair
   * @returns Promise resolving to PEM-formatted key pair
   */
  async generateKey(): Promise<KeyPair> {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
        modulusLength: this.modulusLength,
        publicKeyEncoding: {
          type: "spki",
          format: "pem",
        },
        privateKeyEncoding: {
          type: "pkcs8",
          format: "pem",
        },
      });

      return {
        publicKey,
        privateKey,
      };
    } catch (error) {
      throw new Error(
        `RSA key generation failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Creates base metadata for RSA operations
   * @param algorithmName - Specific algorithm name
   * @param additionalMetadata - Additional metadata fields
   * @returns Metadata object
   */
  protected createMetadata(
    algorithmName: string,
    additionalMetadata: Record<string, unknown> = {}
  ): Record<string, unknown> {
    return {
      algorithm: algorithmName,
      keySize: this.modulusLength,
      padding: "OAEP",
      hashFunction: "SHA-256",
      ...additionalMetadata,
    };
  }
}
