import * as crypto from "crypto";
import { DecryptionResult, EncryptionResult, KeyPair } from "../../types/types";
import { BaseP256Algorithm } from "./p256-base";

/**
 * Pure P-256 ECDH implementation using Node.js built-in crypto
 * This is raw ECDH key agreement without hybrid encryption (ECIES)
 * Educational comparison to show pure ECC limitations vs hybrid approaches
 * Note: This only works for data that fits in the shared secret (32 bytes)
 */
export class P256PureAlgorithm extends BaseP256Algorithm {
  public readonly name = "ECC-P256-Pure";

  /**
   * "Encrypts" data using pure ECDH (very size limited)
   * Note: This is not real encryption - it's XOR with shared secret
   * Only suitable for keys/small data (32 bytes max)
   * @param data - Data to encrypt (string or Uint8Array)
   * @param keyPair - ECC key pair (uses public key for ECDH)
   * @returns Promise resolving to encryption result
   */
  async encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult> {
    try {
      const { publicKey: publicKeyPem } = this.validateKeyPair(keyPair);
      const plaintext = this.validateAndConvertData(
        data,
        this.maxPureDataBytes
      );

      // Create public key object from PEM format
      const publicKey = this.createPublicKey(publicKeyPem);

      // Generate ephemeral key pair for ECDH
      const { publicKey: ephemeralPublicKey, privateKey: ephemeralPrivateKey } =
        this.generateEphemeralKeyPair();

      // Perform ECDH to compute shared secret
      const sharedSecret = this.performECDH(ephemeralPrivateKey, publicKey);

      // "Encrypt" by XORing with shared secret (NOT secure for real use!)
      // This is just for educational comparison
      const encrypted = Buffer.alloc(plaintext.length);
      for (let i = 0; i < plaintext.length; i++) {
        encrypted[i] = plaintext[i]! ^ sharedSecret[i]!;
      }

      // Export ephemeral public key as DER
      const ephemeralPublicKeyDer = ephemeralPublicKey.export({
        format: "der",
        type: "spki",
      }) as Buffer;

      // Combine ephemeral public key + encrypted data
      const result = Buffer.concat([ephemeralPublicKeyDer, encrypted]);

      return {
        encrypted: result.toString("base64"),
        metadata: this.createMetadata(this.name, {
          maxPlaintextSize: this.maxPureDataBytes,
          pure: true,
          warning: "Not secure - XOR with shared secret only!",
          educational: true,
        }),
      };
    } catch (error) {
      throw new Error(
        `ECC Pure encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * "Decrypts" data using pure ECDH (XOR with shared secret)
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param keyPair - ECC key pair (uses private key for ECDH)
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

      // Parse DER-encoded ephemeral public key (similar to ECIES version)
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
        ephemeralKeyLength += 2 + lengthBytes;
      } else {
        // Short form length
        ephemeralKeyLength = combined[1]! + 2;
      }

      // Extract components
      const ephemeralPublicKeyDer = combined.subarray(0, ephemeralKeyLength);
      const encrypted = combined.subarray(ephemeralKeyLength);

      // Create ephemeral public key object
      const ephemeralPublicKey = crypto.createPublicKey({
        key: ephemeralPublicKeyDer,
        format: "der",
        type: "spki",
      });

      // Perform ECDH to compute shared secret
      const sharedSecret = this.performECDH(privateKey, ephemeralPublicKey);

      // "Decrypt" by XORing with shared secret
      const decrypted = Buffer.alloc(encrypted.length);
      for (let i = 0; i < encrypted.length; i++) {
        decrypted[i] = encrypted[i]! ^ sharedSecret[i]!;
      }

      return {
        decrypted: decrypted.toString("utf8"),
        metadata: this.createMetadata(this.name, {
          pure: true,
          warning: "Not secure - XOR with shared secret only!",
          educational: true,
        }),
      };
    } catch (error) {
      throw new Error(
        `ECC Pure decryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }
}
