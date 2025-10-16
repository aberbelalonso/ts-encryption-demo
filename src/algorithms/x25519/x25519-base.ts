import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  DecryptionResult,
  EncryptionResult,
  KeyPair,
} from "../../types/types";

/**
 * Base X25519 implementation with common functionality
 * Provides shared key generation, validation, and core ECDH operations
 */
export abstract class BaseX25519Algorithm implements AlgorithmImplementation {
  public abstract readonly name: string;
  public readonly type = "asymmetric" as const;

  protected readonly curveName = "x25519";
  protected readonly maxPureDataBytes = 32; // For pure ECDH (shared secret size)

  /**
   * Abstract methods to be implemented by concrete classes
   */
  abstract encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult>;

  abstract decrypt(
    encryptedData: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<DecryptionResult>;

  /**
   * Validates input and extracts key pair
   * @param keyPair - X25519 key pair
   * @returns Validated key pair with base64 encoded keys
   */
  protected validateKeyPair(keyPair: string | Uint8Array | KeyPair): {
    publicKey: string;
    privateKey: string;
  } {
    if (typeof keyPair === "string" || keyPair instanceof Uint8Array) {
      throw new Error("X25519 operations require a KeyPair object");
    }

    const publicKey =
      typeof keyPair.publicKey === "string"
        ? keyPair.publicKey
        : keyPair.publicKey.toString();

    const privateKey =
      typeof keyPair.privateKey === "string"
        ? keyPair.privateKey
        : keyPair.privateKey.toString();

    return { publicKey, privateKey };
  }

  /**
   * Converts input data to Buffer and validates size for pure algorithms
   * @param data - Input data
   * @param maxBytes - Maximum allowed bytes (optional)
   * @returns Buffer containing the data
   */
  protected validateAndConvertData(
    data: string | Uint8Array,
    maxBytes?: number
  ): Buffer {
    const buffer =
      typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);

    if (maxBytes && buffer.length > maxBytes) {
      throw new Error(
        `Data too large for pure X25519 ECDH. Maximum ${maxBytes} bytes, got ${buffer.length}`
      );
    }

    return buffer;
  }

  /**
   * Creates a public key object from base64 DER format
   * @param publicKeyBase64 - Base64-encoded DER public key
   * @returns Public key object
   */
  protected createPublicKey(publicKeyBase64: string): crypto.KeyObject {
    return crypto.createPublicKey({
      key: Buffer.from(publicKeyBase64, "base64"),
      format: "der",
      type: "spki",
    });
  }

  /**
   * Creates a private key object from base64 DER format
   * @param privateKeyBase64 - Base64-encoded DER private key
   * @returns Private key object
   */
  protected createPrivateKey(privateKeyBase64: string): crypto.KeyObject {
    return crypto.createPrivateKey({
      key: Buffer.from(privateKeyBase64, "base64"),
      format: "der",
      type: "pkcs8",
    });
  }

  /**
   * Generates an ephemeral X25519 key pair for ECDH
   * @returns Key pair objects
   */
  protected generateEphemeralKeyPair(): {
    publicKey: crypto.KeyObject;
    privateKey: crypto.KeyObject;
  } {
    return crypto.generateKeyPairSync("x25519");
  }

  /**
   * Performs ECDH key agreement
   * @param privateKey - Private key for ECDH
   * @param publicKey - Public key for ECDH
   * @returns Shared secret buffer
   */
  protected performECDH(
    privateKey: crypto.KeyObject,
    publicKey: crypto.KeyObject
  ): Buffer {
    return crypto.diffieHellman({
      privateKey,
      publicKey,
    });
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
   * Exports a public key as DER format
   * @param publicKey - Public key object
   * @returns DER-encoded public key buffer
   */
  protected exportPublicKeyDer(publicKey: crypto.KeyObject): Buffer {
    return publicKey.export({ format: "der", type: "spki" }) as Buffer;
  }

  /**
   * Generates an X25519 key pair
   * @returns Promise resolving to base64-encoded DER key pair
   */
  async generateKey(): Promise<KeyPair> {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519", {
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "der" },
      });

      return {
        publicKey: Buffer.from(publicKey).toString("base64"),
        privateKey: Buffer.from(privateKey).toString("base64"),
      };
    } catch (error) {
      throw new Error(
        `X25519 key generation failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Creates base metadata for X25519 operations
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
      curve: this.curveName,
      keySize: 255, // X25519 uses Curve25519 (255-bit)
      ...additionalMetadata,
    };
  }
}
