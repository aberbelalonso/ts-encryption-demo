import { BaseRSAAlgorithm } from "../../algorithms/rsa/rsa-base";
import { RSAAlgorithm } from "../../algorithms/rsa/rsa-hybrid";
import { RSAPureAlgorithm } from "../../algorithms/rsa/rsa-pure";

describe("RSA Base Functionality & Cross-Implementation Tests", () => {
  describe("Base RSA Functionality", () => {
    // Test both implementations to ensure they share common behavior
    const implementations: Array<{
      name: string;
      algorithm: BaseRSAAlgorithm;
    }> = [
      { name: "RSA Hybrid (OAEP)", algorithm: new RSAAlgorithm() },
      { name: "RSA Pure", algorithm: new RSAPureAlgorithm() },
    ];

    implementations.forEach(({ name, algorithm }) => {
      describe(`${name} - Base Functionality`, () => {
        test("should generate valid key pairs", async () => {
          const keyPair = await algorithm.generateKey();
          expect(typeof keyPair).toBe("object");
          expect(keyPair.publicKey).toBeDefined();
          expect(keyPair.privateKey).toBeDefined();
          expect(typeof keyPair.publicKey).toBe("string");
          expect(typeof keyPair.privateKey).toBe("string");
          expect(keyPair.publicKey).toContain("BEGIN PUBLIC KEY");
          expect(keyPair.privateKey).toContain("BEGIN PRIVATE KEY");
        });

        test("should encrypt and decrypt data correctly", async () => {
          const data = "Hello, RSA!";
          const keyPair = await algorithm.generateKey();

          const encrypted = await algorithm.encrypt(data, keyPair);
          expect(encrypted.encrypted).toBeDefined();
          expect(typeof encrypted.encrypted).toBe("string");

          const decrypted = await algorithm.decrypt(
            encrypted.encrypted,
            keyPair
          );
          expect(decrypted.decrypted).toBe(data);
        });

          test("should generate unique key pairs", async () => {
            const keyPair1 = await algorithm.generateKey();
            const keyPair2 = await algorithm.generateKey();

            expect(keyPair1.publicKey).not.toBe(keyPair2.publicKey);
            expect(keyPair1.privateKey).not.toBe(keyPair2.privateKey);
          });

        test("should encrypt same data differently each time (OAEP padding)", async () => {
          const data = "Test data";
          const keyPair = await algorithm.generateKey();

          const encrypted1 = await algorithm.encrypt(data, keyPair);
          const encrypted2 = await algorithm.encrypt(data, keyPair);

          // Due to OAEP padding with random elements, encrypted data should be different
          expect(encrypted1.encrypted).not.toBe(encrypted2.encrypted);

          const decrypted1 = await algorithm.decrypt(
            encrypted1.encrypted,
            keyPair
          );
          const decrypted2 = await algorithm.decrypt(
            encrypted2.encrypted,
            keyPair
          );

          expect(decrypted1.decrypted).toBe(data);
          expect(decrypted2.decrypted).toBe(data);
        });

        test("should fail with wrong private key", async () => {
          const data = "Secret data";
          const keyPair1 = await algorithm.generateKey();
          const keyPair2 = await algorithm.generateKey();

          const encrypted = await algorithm.encrypt(data, keyPair1);

          await expect(
            algorithm.decrypt(encrypted.encrypted, keyPair2)
          ).rejects.toThrow();
        });

        test("should handle data up to size limit", async () => {
          // RSA-2048 with OAEP can encrypt up to ~190 bytes
          const data = "A".repeat(100); // Well within limit
          const keyPair = await algorithm.generateKey();

          const encrypted = await algorithm.encrypt(data, keyPair);
          const decrypted = await algorithm.decrypt(
            encrypted.encrypted,
            keyPair
          );

          expect(decrypted.decrypted).toBe(data);
        });

        test("should reject data that exceeds size limit", async () => {
          // Try to encrypt data that's too large for RSA-2048
          const data = "A".repeat(300); // Exceeds RSA limit
          const keyPair = await algorithm.generateKey();

          await expect(algorithm.encrypt(data, keyPair)).rejects.toThrow(
            "Data too large for RSA encryption"
          );
        });

        test("should have correct algorithm type", () => {
          expect(algorithm.type).toBe("asymmetric");
        });

        test("should throw errors for invalid key pairs", async () => {
          const data = "test";
          const invalidKeyPair = { publicKey: "invalid", privateKey: "invalid" };

          await expect(algorithm.encrypt(data, invalidKeyPair)).rejects.toThrow();
          await expect(algorithm.decrypt("invalid", invalidKeyPair)).rejects.toThrow();
        });
      });
    });
  });

  describe("Cross-Implementation Compatibility", () => {
    test("should be able to decrypt data encrypted by either implementation", async () => {
      const data = "Cross-compatible data";
      const rsaHybrid = new RSAAlgorithm();
      const rsaPure = new RSAPureAlgorithm();

      // Generate a single key pair to use with both implementations
      const keyPair = await rsaHybrid.generateKey();

      // Encrypt with hybrid, decrypt with pure
      const encryptedByHybrid = await rsaHybrid.encrypt(data, keyPair);
      const decryptedByPure = await rsaPure.decrypt(
        encryptedByHybrid.encrypted,
        keyPair
      );
      expect(decryptedByPure.decrypted).toBe(data);

      // Encrypt with pure, decrypt with hybrid
      const encryptedByPure = await rsaPure.encrypt(data, keyPair);
      const decryptedByHybrid = await rsaHybrid.decrypt(
        encryptedByPure.encrypted,
        keyPair
      );
      expect(decryptedByHybrid.decrypted).toBe(data);
    });

    test("should use identical encryption logic from shared base class", async () => {
      // This test demonstrates that both implementations use the same base encryption
      const data = "Shared logic test";
      const rsaHybrid = new RSAAlgorithm();
      const rsaPure = new RSAPureAlgorithm();

      const keyPair = await rsaHybrid.generateKey();

      // Both implementations should encrypt and decrypt successfully
      const encrypted1 = await rsaHybrid.encrypt(data, keyPair);
      const encrypted2 = await rsaPure.encrypt(data, keyPair);

      // Both should decrypt correctly with either implementation
      const decrypted1 = await rsaHybrid.decrypt(encrypted1.encrypted, keyPair);
      const decrypted2 = await rsaPure.decrypt(encrypted2.encrypted, keyPair);
      const crossDecrypted1 = await rsaPure.decrypt(
        encrypted1.encrypted,
        keyPair
      );
      const crossDecrypted2 = await rsaHybrid.decrypt(
        encrypted2.encrypted,
        keyPair
      );

      expect(decrypted1.decrypted).toBe(data);
      expect(decrypted2.decrypted).toBe(data);
      expect(crossDecrypted1.decrypted).toBe(data);
      expect(crossDecrypted2.decrypted).toBe(data);
    });

    test("should demonstrate educational value of comparing implementations", async () => {
      const rsaHybrid = new RSAAlgorithm();
      const rsaPure = new RSAPureAlgorithm();

      // Both should have different names but identical behavior
      expect(rsaHybrid.name).toBe("RSA-2048-OAEP");
      expect(rsaPure.name).toBe("RSA-2048-Pure");
      expect(rsaHybrid.type).toBe(rsaPure.type);

      // Both should generate compatible key pairs
      const keyPairHybrid = await rsaHybrid.generateKey();
      const keyPairPure = await rsaPure.generateKey();

      expect(typeof keyPairHybrid).toBe(typeof keyPairPure);
      expect(keyPairHybrid.publicKey).toContain("BEGIN PUBLIC KEY");
      expect(keyPairPure.publicKey).toContain("BEGIN PUBLIC KEY");
    });

    test("should handle both implementations with same error conditions", async () => {
      const rsaHybrid = new RSAAlgorithm();
      const rsaPure = new RSAPureAlgorithm();
      const oversizedData = "A".repeat(400);

      const keyPair = await rsaHybrid.generateKey();

      // Both should fail with oversized data
      await expect(rsaHybrid.encrypt(oversizedData, keyPair)).rejects.toThrow();
      await expect(rsaPure.encrypt(oversizedData, keyPair)).rejects.toThrow();
    });
  });
});
