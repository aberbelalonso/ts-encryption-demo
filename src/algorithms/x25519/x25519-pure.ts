import * as crypto from "crypto";
import { DecryptionResult, EncryptionResult, KeyPair } from "../../types/types";
import { BaseX25519Algorithm } from "./x25519-base";

/**
 * Pure X25519 ECDH implementation using Node.js built-in crypto
 * This is raw ECDH key agreement without hybrid encryption (no AES layer)
 * Educational comparison to show pure ECDH limitations vs hybrid approaches
 * Note: This only works for data that fits in the shared secret (32 bytes)
 */
export class X25519PureAlgorithm extends BaseX25519Algorithm {
  public readonly name = "X25519-Pure";

  /**
   * "Encrypts" data using pure X25519 ECDH (very size limited)
   * Note: This is not real encryption - it's XOR with shared secret
   * Only suitable for keys/small data (32 bytes max)
   * @param data - Data to encrypt (string or Uint8Array)
   * @param keyPair - X25519 key pair (uses public key for ECDH)
   * @returns Promise resolving to encryption result
   */
  async encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult> {
    try {
      const { publicKey: publicKeyBase64 } = this.validateKeyPair(keyPair);
      const plaintext = this.validateAndConvertData(
        data,
        this.maxPureDataBytes
      );

      // Get recipient public key
      const recipientPublicKey = this.createPublicKey(publicKeyBase64);

      // Generate ephemeral X25519 key pair
      const ephemeralKeyPair = this.generateEphemeralKeyPair();

      // Perform ECDH to get shared secret
      const sharedSecret = this.performECDH(
        ephemeralKeyPair.privateKey,
        recipientPublicKey
      );

      // "Encrypt" by XORing with shared secret (NOT secure for real use!)
      // This is just for educational comparison
      const encrypted = Buffer.alloc(plaintext.length);
      for (let i = 0; i < plaintext.length; i++) {
        encrypted[i] = plaintext[i]! ^ sharedSecret[i]!;
      }

      // Get ephemeral public key in DER format
      const ephemeralPublicKeyDer = this.exportPublicKeyDer(
        ephemeralKeyPair.publicKey
      );

      // Combine: ephemeral_public_key_length (2 bytes) + ephemeral_public_key + encrypted_data
      const ephemeralPubKeyBuffer = Buffer.from(ephemeralPublicKeyDer);
      const ephemeralPubKeyLength = Buffer.allocUnsafe(2);
      ephemeralPubKeyLength.writeUInt16BE(ephemeralPubKeyBuffer.length, 0);

      const combined = Buffer.concat([
        ephemeralPubKeyLength,
        ephemeralPubKeyBuffer,
        encrypted,
      ]);

      return {
        encrypted: combined.toString("base64"),
        metadata: this.createMetadata(this.name, {
          maxPlaintextSize: this.maxPureDataBytes,
          pure: true,
          warning: "Not secure - XOR with shared secret only!",
          educational: true,
        }),
      };
    } catch (error) {
      throw new Error(
        `X25519 Pure encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * "Decrypts" data using pure X25519 ECDH (XOR with shared secret)
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param keyPair - X25519 key pair (uses private key for ECDH)
   * @returns Promise resolving to decryption result
   */
  async decrypt(
    encryptedData: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<DecryptionResult> {
    try {
      const { privateKey: privateKeyBase64 } = this.validateKeyPair(keyPair);
      const combined = this.convertEncryptedData(encryptedData);

      // Get our private key
      const ourPrivateKey = this.createPrivateKey(privateKeyBase64);

      // Extract components
      const ephemeralPubKeyLength = combined.readUInt16BE(0);
      const ephemeralPublicKeyDer = combined.subarray(
        2,
        2 + ephemeralPubKeyLength
      );
      const encrypted = combined.subarray(2 + ephemeralPubKeyLength);

      // Create ephemeral public key object
      const ephemeralPublicKey = crypto.createPublicKey({
        key: ephemeralPublicKeyDer,
        format: "der",
        type: "spki",
      });

      // Perform ECDH to recreate shared secret
      const sharedSecret = this.performECDH(ourPrivateKey, ephemeralPublicKey);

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
        `X25519 Pure decryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }
}
