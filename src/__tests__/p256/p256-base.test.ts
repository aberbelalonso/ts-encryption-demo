import { P256Algorithm } from "../../algorithms/p256/p256-hybrid";
import { P256PureAlgorithm } from "../../algorithms/p256/p256-pure";
import { KeyPair } from "../../types/types";

describe("BaseP256Algorithm - Common Functionality", () => {
  describe("Key Generation", () => {
    test.each([
      ["hybrid", P256Algorithm],
      ["pure", P256PureAlgorithm],
    ])(
      "should generate valid ECC key pairs - %s",
      async (_name, AlgorithmClass) => {
        const algorithm = new AlgorithmClass();
        const keyPair = await algorithm.generateKey();

        expect(keyPair).toBeDefined();
        expect(keyPair.publicKey).toContain("-----BEGIN PUBLIC KEY-----");
        expect(keyPair.privateKey).toContain("-----BEGIN PRIVATE KEY-----");
        expect(typeof keyPair.publicKey).toBe("string");
        expect(typeof keyPair.privateKey).toBe("string");
      }
    );
  });

  describe("Cross-Implementation Compatibility", () => {
    test("both implementations should generate compatible key formats", async () => {
      const hybrid = new P256Algorithm();
      const pure = new P256PureAlgorithm();

      const hybridKeys = await hybrid.generateKey();
      const pureKeys = await pure.generateKey();

      // Both should generate PEM format keys
      expect(hybridKeys.publicKey).toMatch(
        /-----BEGIN PUBLIC KEY-----[\s\S]*-----END PUBLIC KEY-----/
      );
      expect(hybridKeys.privateKey).toMatch(
        /-----BEGIN PRIVATE KEY-----[\s\S]*-----END PRIVATE KEY-----/
      );
      expect(pureKeys.publicKey).toMatch(
        /-----BEGIN PUBLIC KEY-----[\s\S]*-----END PUBLIC KEY-----/
      );
      expect(pureKeys.privateKey).toMatch(
        /-----BEGIN PRIVATE KEY-----[\s\S]*-----END PRIVATE KEY-----/
      );
    });

    test("should have consistent algorithm properties", () => {
      const hybrid = new P256Algorithm();
      const pure = new P256PureAlgorithm();

      expect(hybrid.type).toBe("asymmetric");
      expect(pure.type).toBe("asymmetric");
      expect(hybrid.name).toBe("ECC-P256-ECIES");
      expect(pure.name).toBe("ECC-P256-Pure");
    });

    test("both implementations can encrypt small data with same keys", async () => {
      const data = "Hello!"; // Small data that works for both
      const hybrid = new P256Algorithm();
      const pure = new P256PureAlgorithm();

      const keyPair = await hybrid.generateKey(); // Use same keys

      const hybridEncrypted = await hybrid.encrypt(data, keyPair);
      const pureEncrypted = await pure.encrypt(data, keyPair);

      // Both should encrypt successfully (different ciphertext)
      expect(hybridEncrypted.encrypted).toBeDefined();
      expect(pureEncrypted.encrypted).toBeDefined();
      expect(hybridEncrypted.encrypted).not.toBe(pureEncrypted.encrypted);

      // Both should decrypt to original data
      const hybridDecrypted = await hybrid.decrypt(
        hybridEncrypted.encrypted,
        keyPair
      );
      const pureDecrypted = await pure.decrypt(
        pureEncrypted.encrypted,
        keyPair
      );

      expect(hybridDecrypted.decrypted).toBe(data);
      expect(pureDecrypted.decrypted).toBe(data);
    });
  });

  describe("Error Handling", () => {
    test.each([
      ["hybrid", P256Algorithm],
      ["pure", P256PureAlgorithm],
    ])(
      "should reject invalid key pair types - %s",
      async (_name, AlgorithmClass) => {
        const algorithm = new AlgorithmClass();
        const data = "test";

        await expect(
          algorithm.encrypt(data, "invalid" as unknown as KeyPair)
        ).rejects.toThrow("ECC operations require a KeyPair object");

        await expect(
          algorithm.decrypt("data", "invalid" as unknown as KeyPair)
        ).rejects.toThrow("ECC operations require a KeyPair object");
      }
    );

    test.each([
      ["hybrid", P256Algorithm],
      ["pure", P256PureAlgorithm],
    ])(
      "should fail with wrong private key - %s",
      async (name, AlgorithmClass) => {
        const algorithm = new AlgorithmClass();
        const data = name === "pure" ? "Hello!" : "Secret data"; // Small data for pure

        const keyPair1 = await algorithm.generateKey();
        const keyPair2 = await algorithm.generateKey();

        const encrypted = await algorithm.encrypt(data, keyPair1);

        if (name === "pure") {
          // Pure ECDH XOR doesn't provide authentication - it will "decrypt" but produce garbage
          // This is expected behavior and demonstrates why pure ECDH isn't secure
          const decrypted = await algorithm.decrypt(
            encrypted.encrypted,
            keyPair2
          );
          expect(decrypted.decrypted).not.toBe(data); // Should be garbage
          expect(decrypted.metadata?.["warning"]).toBe(
            "Not secure - XOR with shared secret only!"
          );
        } else {
          // ECIES should fail with authentication error
          await expect(
            algorithm.decrypt(encrypted.encrypted, keyPair2)
          ).rejects.toThrow();
        }
      }
    );
  });

  describe("Metadata Consistency", () => {
    test.each([
      ["hybrid", P256Algorithm, "ECC-P256-ECIES"],
      ["pure", P256PureAlgorithm, "ECC-P256-Pure"],
    ])(
      "should include algorithm name in metadata - %s",
      async (name, AlgorithmClass, expectedName) => {
        const algorithm = new AlgorithmClass();
        const data = name === "pure" ? "Test!" : "Test data"; // Small data for pure
        const keyPair = await algorithm.generateKey();

        const encrypted = await algorithm.encrypt(data, keyPair);
        expect(encrypted.metadata?.["algorithm"]).toBe(expectedName);
        expect(encrypted.metadata?.["curve"]).toBe("prime256v1");
        expect(encrypted.metadata?.["keySize"]).toBe(256);

        const decrypted = await algorithm.decrypt(encrypted.encrypted, keyPair);
        expect(decrypted.metadata?.["algorithm"]).toBe(expectedName);
        expect(decrypted.metadata?.["curve"]).toBe("prime256v1");
        expect(decrypted.metadata?.["keySize"]).toBe(256);
      }
    );
  });
});
