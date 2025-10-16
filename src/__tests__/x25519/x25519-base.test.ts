import { X25519Algorithm } from "../../algorithms/x25519/x25519-hybrid";
import { X25519PureAlgorithm } from "../../algorithms/x25519/x25519-pure";
import { KeyPair } from "../../types/types";

describe("BaseX25519Algorithm - Common Functionality", () => {
  describe("Key Generation", () => {
    test.each([
      ["hybrid", X25519Algorithm],
      ["pure", X25519PureAlgorithm],
    ])(
      "should generate valid X25519 key pairs - %s",
      async (_name, AlgorithmClass) => {
        const algorithm = new AlgorithmClass();
        const keyPair = await algorithm.generateKey();

        expect(keyPair).toBeDefined();
        expect(typeof keyPair.publicKey).toBe("string");
        expect(typeof keyPair.privateKey).toBe("string");
        // X25519 keys should be base64 encoded DER format
        expect(() =>
          Buffer.from(keyPair.publicKey as string, "base64")
        ).not.toThrow();
        expect(() =>
          Buffer.from(keyPair.privateKey as string, "base64")
        ).not.toThrow();
      }
    );
  });

  describe("Cross-Implementation Compatibility", () => {
    test("both implementations should generate compatible key formats", async () => {
      const hybrid = new X25519Algorithm();
      const pure = new X25519PureAlgorithm();

      const hybridKeys = await hybrid.generateKey();
      const pureKeys = await pure.generateKey();

      // Both should generate base64 DER format keys
      expect(typeof hybridKeys.publicKey).toBe("string");
      expect(typeof hybridKeys.privateKey).toBe("string");
      expect(typeof pureKeys.publicKey).toBe("string");
      expect(typeof pureKeys.privateKey).toBe("string");
    });

    test("should have consistent algorithm properties", () => {
      const hybrid = new X25519Algorithm();
      const pure = new X25519PureAlgorithm();

      expect(hybrid.type).toBe("asymmetric");
      expect(pure.type).toBe("asymmetric");
      expect(hybrid.name).toBe("X25519-ECDH-AES256");
      expect(pure.name).toBe("X25519-Pure");
    });

    test("both implementations can encrypt small data with same keys", async () => {
      const data = "Hello!"; // Small data that works for both
      const hybrid = new X25519Algorithm();
      const pure = new X25519PureAlgorithm();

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
      ["hybrid", X25519Algorithm],
      ["pure", X25519PureAlgorithm],
    ])(
      "should reject invalid key pair types - %s",
      async (_name, AlgorithmClass) => {
        const algorithm = new AlgorithmClass();
        const data = "test";

        await expect(
          algorithm.encrypt(data, "invalid" as unknown as KeyPair)
        ).rejects.toThrow("X25519 operations require a KeyPair object");

        await expect(
          algorithm.decrypt("data", "invalid" as unknown as KeyPair)
        ).rejects.toThrow("X25519 operations require a KeyPair object");
      }
    );

    test.each([
      ["hybrid", X25519Algorithm],
      ["pure", X25519PureAlgorithm],
    ])(
      "should fail with wrong private key - %s",
      async (name, AlgorithmClass) => {
        const algorithm = new AlgorithmClass();
        const data = name === "pure" ? "Hello!" : "Secret data"; // Small data for pure

        const keyPair1 = await algorithm.generateKey();
        const keyPair2 = await algorithm.generateKey();

        const encrypted = await algorithm.encrypt(data, keyPair1);

        if (name === "pure") {
          // Pure X25519 XOR doesn't provide authentication - it will "decrypt" but produce garbage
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
          // X25519-AES hybrid should fail with authentication error
          await expect(
            algorithm.decrypt(encrypted.encrypted, keyPair2)
          ).rejects.toThrow();
        }
      }
    );
  });

  describe("Metadata Consistency", () => {
    test.each([
      ["hybrid", X25519Algorithm, "X25519-ECDH-AES256"],
      ["pure", X25519PureAlgorithm, "X25519-Pure"],
    ])(
      "should include algorithm name in metadata - %s",
      async (name, AlgorithmClass, expectedName) => {
        const algorithm = new AlgorithmClass();
        const data = name === "pure" ? "Test!" : "Test data"; // Small data for pure
        const keyPair = await algorithm.generateKey();

        const encrypted = await algorithm.encrypt(data, keyPair);
        expect(encrypted.metadata?.["algorithm"]).toBe(expectedName);
        expect(encrypted.metadata?.["curve"]).toBe("x25519");
        expect(encrypted.metadata?.["keySize"]).toBe(255);

        const decrypted = await algorithm.decrypt(encrypted.encrypted, keyPair);
        expect(decrypted.metadata?.["algorithm"]).toBe(expectedName);
        expect(decrypted.metadata?.["curve"]).toBe("x25519");
        expect(decrypted.metadata?.["keySize"]).toBe(255);
      }
    );
  });
});
