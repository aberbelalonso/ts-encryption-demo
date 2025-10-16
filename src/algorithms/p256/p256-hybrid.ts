import * as crypto from "crypto";
import { DecryptionResult, EncryptionResult, KeyPair } from "../../types/types";
import { BaseP256Algorithm } from "./p256-base";

/**
 * P-256 Elliptic Curve Cryptography implementation using Node.js built-in crypto
 * Uses P-256 (prime256v1/secp256r1) curve with ECIES (Elliptic Curve Integrated Encryption Scheme)
 */
export class P256Algorithm extends BaseP256Algorithm {
  public readonly name = "ECC-P256-ECIES";

  /**
   * Encrypts data using ECC public key with ECIES
   * @param data - Data to encrypt (string or Uint8Array)
   * @param keyPair - ECC key pair (uses public key for encryption)
   * @returns Promise resolving to encryption result
   */
  async encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult> {
    try {
      const { publicKey: publicKeyPem } = this.validateKeyPair(keyPair);
      const plaintext = this.validateAndConvertData(data);

      // Create public key object from PEM format
      const publicKey = this.createPublicKey(publicKeyPem);

      // Generate ephemeral key pair for ECDH
      const { publicKey: ephemeralPublicKey, privateKey: ephemeralPrivateKey } =
        this.generateEphemeralKeyPair();

      // Perform ECDH to compute shared secret
      const sharedSecret = this.performECDH(ephemeralPrivateKey, publicKey);

      // Derive encryption key using HKDF
      const encryptionKey = crypto.hkdfSync(
        "sha256",
        sharedSecret,
        Buffer.alloc(0),
        "encryption",
        32
      );

      // Generate random IV (12 bytes for GCM)
      const iv = crypto.randomBytes(12);

      // Encrypt using AES-256-GCM (provides built-in authentication)
      const cipher = crypto.createCipheriv(
        "aes-256-gcm",
        Buffer.from(encryptionKey),
        iv
      );

      // Export ephemeral public key as DER for AAD
      const ephemeralPublicKeyDer = ephemeralPublicKey.export({
        format: "der",
        type: "spki",
      }) as Buffer;

      // Add additional authenticated data (AAD)
      cipher.setAAD(ephemeralPublicKeyDer);

      const encrypted = Buffer.concat([
        cipher.update(plaintext),
        cipher.final(),
      ]);

      // Get authentication tag from GCM
      const authTag = cipher.getAuthTag();

      // Combine all components
      const result = Buffer.concat([
        ephemeralPublicKeyDer,
        iv,
        authTag,
        encrypted,
      ]);

      return {
        encrypted: result.toString("base64"),
        metadata: this.createMetadata(this.name, {
          hashFunction: "SHA-256",
          symmetricCipher: "AES-256-GCM",
          authenticated: true,
        }),
      };
    } catch (error) {
      throw new Error(
        `ECC encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Decrypts data using ECC private key with ECIES
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param keyPair - ECC key pair (uses private key for decryption)
   * @returns Promise resolving to decryption result
   */
  async decrypt(
    encryptedData: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<DecryptionResult> {
    try {
      const { privateKey: privateKeyPem } = this.validateKeyPair(keyPair);
      const combined = this.convertEncryptedData(encryptedData);

      // Create private key object from PEM format
      const privateKey = this.createPrivateKey(privateKeyPem);

      // The DER-encoded ephemeral public key varies in size, so we need to parse it
      // DER format starts with 0x30 (SEQUENCE) followed by length
      if (combined.length < 2) {
        throw new Error("Invalid encrypted data: too short");
      }

      let ephemeralKeyLength = 0;
      if (combined[1]! & 0x80) {
        // Long form length
        const lengthBytes = combined[1]! & 0x7f;
        if (combined.length < 2 + lengthBytes) {
          throw new Error("Invalid encrypted data: incomplete length encoding");
        }
        for (let i = 0; i < lengthBytes; i++) {
          ephemeralKeyLength = (ephemeralKeyLength << 8) + combined[2 + i]!;
        }
        ephemeralKeyLength += 2 + lengthBytes; // Add header bytes
      } else {
        // Short form length
        ephemeralKeyLength = combined[1]! + 2;
      }

      // Extract components
      const ephemeralPublicKeyDer = combined.subarray(0, ephemeralKeyLength);
      const iv = combined.subarray(ephemeralKeyLength, ephemeralKeyLength + 12); // 12 bytes IV
      const authTag = combined.subarray(
        ephemeralKeyLength + 12,
        ephemeralKeyLength + 28
      ); // 16 bytes auth tag
      const encrypted = combined.subarray(ephemeralKeyLength + 28);

      // Create ephemeral public key object
      const ephemeralPublicKey = crypto.createPublicKey({
        key: ephemeralPublicKeyDer,
        format: "der",
        type: "spki",
      });

      // Perform ECDH to compute shared secret
      const sharedSecret = this.performECDH(privateKey, ephemeralPublicKey);

      // Derive encryption key
      const encryptionKey = crypto.hkdfSync(
        "sha256",
        sharedSecret,
        Buffer.alloc(0),
        "encryption",
        32
      );

      // Decrypt using AES-256-GCM (authentication is built-in)
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        Buffer.from(encryptionKey),
        iv
      );

      // Set authentication tag and AAD
      decipher.setAuthTag(authTag);
      decipher.setAAD(ephemeralPublicKeyDer);
      const decrypted = Buffer.concat([
        decipher.update(encrypted),
        decipher.final(),
      ]);

      return {
        decrypted: decrypted.toString("utf8"),
        metadata: this.createMetadata(this.name, {
          hashFunction: "SHA-256",
          symmetricCipher: "AES-256-GCM",
          authenticated: true,
        }),
      };
    } catch (error) {
      throw new Error(
        `ECC decryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }
}
