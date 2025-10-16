import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  DecryptionResult,
  EncryptionResult,
  KeyPair,
} from "../../types/types";

/**
 * Base P-256 implementation with common functionality
 * Provides shared key generation, validation, and core ECC operations
 */
export abstract class BaseP256Algorithm implements AlgorithmImplementation {
  public abstract readonly name: string;
  public readonly type = "asymmetric" as const;

  protected readonly curveName = "prime256v1"; // P-256 curve
  protected readonly maxPureDataBytes = 32; // For pure ECDH (shared secret size)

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
   * @param keyPair - ECC key pair
   * @returns Validated key pair with string keys
   */
  protected validateKeyPair(keyPair: string | Uint8Array | KeyPair): {
    publicKey: string;
    privateKey: string;
  } {
    if (typeof keyPair === "string" || keyPair instanceof Uint8Array) {
      throw new Error("ECC operations require a KeyPair object");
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
        `Data too large for pure ECDH. Maximum ${maxBytes} bytes, got ${buffer.length}`
      );
    }

    return buffer;
  }

  /**
   * Creates a public key object from PEM format
   * @param publicKeyPem - PEM-formatted public key
   * @returns Public key object
   */
  protected createPublicKey(publicKeyPem: string): crypto.KeyObject {
    return crypto.createPublicKey({
      key: publicKeyPem,
      format: "pem",
      type: "spki",
    });
  }

  /**
   * Creates a private key object from PEM format
   * @param privateKeyPem - PEM-formatted private key
   * @returns Private key object
   */
  protected createPrivateKey(privateKeyPem: string): crypto.KeyObject {
    return crypto.createPrivateKey({
      key: privateKeyPem,
      format: "pem",
      type: "pkcs8",
    });
  }

  /**
   * Generates an ephemeral ECC key pair for ECDH
   * @returns Key pair objects
   */
  protected generateEphemeralKeyPair(): {
    publicKey: crypto.KeyObject;
    privateKey: crypto.KeyObject;
  } {
    return crypto.generateKeyPairSync("ec", {
      namedCurve: this.curveName,
    });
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
   * Generates an ECC key pair on prime256v1 (P-256) curve
   * @returns Promise resolving to PEM-formatted key pair
   */
  async generateKey(): Promise<KeyPair> {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
        namedCurve: this.curveName,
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
        `ECC key generation failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Creates base metadata for ECC operations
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
      keySize: 256,
      ...additionalMetadata,
    };
  }
}
