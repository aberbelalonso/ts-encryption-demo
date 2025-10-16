import * as crypto from "crypto";
import { DecryptionResult, EncryptionResult, KeyPair } from "../../types/types";
import { BaseX25519Algorithm } from "./x25519-base";

/**
 * X25519 ECDH implementation using Node.js built-in crypto
 * X25519 is a modern elliptic curve for Diffie-Hellman key exchange
 * Combined with AES-256-GCM for hybrid encryption
 */
export class X25519Algorithm extends BaseX25519Algorithm {
  public readonly name = "X25519-ECDH-AES256";

  /**
   * Encrypts data using X25519 ECDH + AES-256-GCM hybrid encryption
   * @param data - Data to encrypt (string or Uint8Array)
   * @param keyPair - X25519 key pair (uses public key for encryption)
   * @returns Promise resolving to encryption result
   */
  async encrypt(
    data: string | Uint8Array,
    keyPair: string | Uint8Array | KeyPair
  ): Promise<EncryptionResult> {
    try {
      const { publicKey: publicKeyBase64 } = this.validateKeyPair(keyPair);
      const plaintext = this.validateAndConvertData(data);

      // Get recipient public key
      const recipientPublicKey = this.createPublicKey(publicKeyBase64);

      // Generate ephemeral X25519 key pair
      const ephemeralKeyPair = this.generateEphemeralKeyPair();

      // Perform ECDH to get shared secret
      const sharedSecret = this.performECDH(
        ephemeralKeyPair.privateKey,
        recipientPublicKey
      );

      // Derive AES key from shared secret using HKDF
      const aesKeyBuffer = crypto.hkdfSync(
        "sha256",
        sharedSecret,
        Buffer.alloc(0),
        "X25519-AES",
        32
      );
      const aesKey = Buffer.from(aesKeyBuffer);

      // Generate random IV for AES-GCM
      const iv = crypto.randomBytes(12);

      // Encrypt with AES-256-GCM
      const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
      const encrypted = Buffer.concat([
        cipher.update(plaintext),
        cipher.final(),
      ]);
      const authTag = cipher.getAuthTag();

      // Get ephemeral public key in DER format
      const ephemeralPublicKeyDer = this.exportPublicKeyDer(
        ephemeralKeyPair.publicKey
      );

      // Combine: ephemeral_public_key_length (2 bytes) + ephemeral_public_key + iv + auth_tag + encrypted_data
      const ephemeralPubKeyBuffer = Buffer.from(ephemeralPublicKeyDer);
      const ephemeralPubKeyLength = Buffer.allocUnsafe(2);
      ephemeralPubKeyLength.writeUInt16BE(ephemeralPubKeyBuffer.length, 0);

      const combined = Buffer.concat([
        ephemeralPubKeyLength,
        ephemeralPubKeyBuffer,
        iv,
        authTag,
        encrypted,
      ]);

      return {
        encrypted: combined.toString("base64"),
        metadata: this.createMetadata(this.name, {
          symmetricCipher: "AES-256-GCM",
          hashFunction: "SHA-256",
          authenticated: true,
          kdf: "HKDF-SHA256",
        }),
      };
    } catch (error) {
      throw new Error(
        `X25519 encryption failed: ${
          error instanceof Error ? error.message : "Unknown error"
        }`
      );
    }
  }

  /**
   * Decrypts data using X25519 ECDH + AES-256-GCM hybrid decryption
   * @param encryptedData - Encrypted data (base64 string or Uint8Array)
   * @param keyPair - X25519 key pair (uses private key for decryption)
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
      const iv = combined.subarray(
        2 + ephemeralPubKeyLength,
        2 + ephemeralPubKeyLength + 12
      ); // 12 bytes IV
      const authTag = combined.subarray(
        2 + ephemeralPubKeyLength + 12,
        2 + ephemeralPubKeyLength + 12 + 16
      ); // 16 bytes auth tag
      const encrypted = combined.subarray(2 + ephemeralPubKeyLength + 12 + 16);

      // Create ephemeral public key object
      const ephemeralPublicKey = crypto.createPublicKey({
        key: ephemeralPublicKeyDer,
        format: "der",
        type: "spki",
      });

      // Perform ECDH to recreate shared secret
      const sharedSecret = this.performECDH(ourPrivateKey, ephemeralPublicKey);

      // Derive AES key from shared secret using HKDF
      const aesKeyBuffer = crypto.hkdfSync(
        "sha256",
        sharedSecret,
        Buffer.alloc(0),
        "X25519-AES",
        32
      );
      const aesKey = Buffer.from(aesKeyBuffer);

      // Decrypt with AES-256-GCM
      const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
      decipher.setAuthTag(authTag);

      const decrypted = Buffer.concat([
        decipher.update(encrypted),
        decipher.final(),
      ]);

      return {
        decrypted: decrypted.toString("utf8"),
        metadata: this.createMetadata(this.name, {
          symmetricCipher: "AES-256-GCM",
          hashFunction: "SHA-256",
          authenticated: true,
          kdf: "HKDF-SHA256",
        }),
      };
    } catch (error) {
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

      throw new Error(`X25519 decryption failed: ${errorMessage}`);
    }
  }
}
