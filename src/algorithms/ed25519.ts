import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  DecryptionResult,
  EncryptionResult,
  KeyPair,
} from "../types/types";

/**
 * Ed25519 Digital Signature implementation using Node.js built-in crypto
 * Ed25519 is primarily used for digital signatures, not encryption
 * This implementation provides signing and verification functionality
 *
 * Note: Ed25519 is not an encryption algorithm, but we implement it
 * within the same interface for educational purposes in the training demo
 */
export class Ed25519Algorithm implements AlgorithmImplementation {
  public readonly name = "Ed25519-Signature";
  public readonly type = "asymmetric" as const;

  /**
   * "Encrypts" data by creating a digital signature
   * Note: This is actually signing, not encryption. Ed25519 is a signature algorithm.
   * The "encrypted" output contains the original message + signature for verification
   * @param data - Data to sign (string or Uint8Array)
   * @param keyPair - Ed25519 key pair (uses private key for signing)
   * @returns Promise resolving to signature result
   */
  async encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult> {
    try {
      if (typeof keyPair === "string" || keyPair instanceof Uint8Array) {
        throw new Error("Ed25519 signing requires a KeyPair object");
      }

      // Convert input data to Buffer
      const message =
        typeof data === "string"
          ? Buffer.from(data, "utf8")
          : Buffer.from(data);

      // Get private key for signing
      const privateKey =
        typeof keyPair.privateKey === "string"
          ? crypto.createPrivateKey({
              key: Buffer.from(keyPair.privateKey, "base64"),
              format: "der",
              type: "pkcs8",
            })
          : crypto.createPrivateKey({
              key: Buffer.from(keyPair.privateKey),
              format: "der",
              type: "pkcs8",
            });

      // Sign the message (Ed25519 doesn't need a hash algorithm specified)
      const signature = crypto.sign(null, message, privateKey);

      // For compatibility with the interface, we return the message + signature
      // In real applications, you'd typically send signature and message separately
      const combined = Buffer.concat([
        Buffer.from([message.length >> 8, message.length & 0xff]), // 2-byte length prefix
        message,
        signature,
      ]);

      return {
        encrypted: combined.toString("base64"),
        metadata: {
          algorithm: this.name,
          curve: "Ed25519",
          keySize: 255, // Ed25519 uses 255-bit keys
          operation: "sign",
          signatureSize: 64, // Ed25519 signatures are always 64 bytes
          authenticated: true,
        },
      };
    } catch (error) {
      throw new Error(
        `Ed25519 signing failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * "Decrypts" data by verifying the digital signature
   * Note: This is actually signature verification, not decryption.
   * @param encryptedData - Signed data (base64 string or Uint8Array)
   * @param keyPair - Ed25519 key pair (uses public key for verification)
   * @returns Promise resolving to verification result
   */
  async decrypt(
    encryptedData: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<DecryptionResult> {
    try {
      if (typeof keyPair === "string" || keyPair instanceof Uint8Array) {
        throw new Error("Ed25519 verification requires a KeyPair object");
      }

      // Get public key for verification
      const publicKey =
        typeof keyPair.publicKey === "string"
          ? crypto.createPublicKey({
              key: Buffer.from(keyPair.publicKey, "base64"),
              format: "der",
              type: "spki",
            })
          : crypto.createPublicKey({
              key: Buffer.from(keyPair.publicKey),
              format: "der",
              type: "spki",
            });

      // Decode the combined data
      const combined =
        typeof encryptedData === "string"
          ? Buffer.from(encryptedData, "base64")
          : Buffer.from(encryptedData);

      // Extract message and signature
      if (combined.length < 2) {
        throw new Error("Invalid signature data format");
      }
      const messageLength = (combined[0]! << 8) | combined[1]!;
      const message = combined.subarray(2, 2 + messageLength);
      const signature = combined.subarray(2 + messageLength);

      // Verify the signature
      const isValid = crypto.verify(null, message, publicKey, signature);

      if (!isValid) {
        throw new Error(
          "Signature verification failed - message may be tampered with"
        );
      }

      return {
        decrypted: message.toString("utf8"),
        metadata: {
          algorithm: this.name,
          curve: "Ed25519",
          keySize: 255,
          operation: "verify",
          signatureSize: 64,
          authenticated: true,
          signatureValid: isValid,
        },
      };
    } catch (error) {
      const errorMessage =
        error instanceof Error ? error.message : String(error);

      if (
        errorMessage.includes("verification failed") ||
        errorMessage.includes("signature") ||
        errorMessage.includes("tampered")
      ) {
        throw new Error(
          "Signature verification failed - message may be tampered with"
        );
      }

      throw new Error(`Ed25519 verification failed: ${errorMessage}`);
    }
  }

  /**
   * Generates an Ed25519 key pair for digital signatures
   * @returns Promise resolving to base64-encoded DER key pair
   */
  async generateKey(): Promise<KeyPair> {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "der" },
      });

      return {
        publicKey: Buffer.from(publicKey).toString("base64"),
        privateKey: Buffer.from(privateKey).toString("base64"),
      };
    } catch (error) {
      throw new Error(
        `Ed25519 key generation failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }
}
