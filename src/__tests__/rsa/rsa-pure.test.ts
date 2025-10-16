import { RSAPureAlgorithm } from "../../algorithms/rsa/rsa-pure";

describe("RSA Pure Implementation (RSA-2048-Pure) - Specific Tests", () => {
  let rsaPure: RSAPureAlgorithm;

  beforeEach(() => {
    rsaPure = new RSAPureAlgorithm();
  });

  test("should have correct algorithm name", () => {
    expect(rsaPure.name).toBe("RSA-2048-Pure");
  });

  test("should have correct algorithm type", () => {
    expect(rsaPure.type).toBe("asymmetric");
  });

  test("should include correct metadata for pure implementation", async () => {
    const data = "Test data";
    const keyPair = await rsaPure.generateKey();

    const encrypted = await rsaPure.encrypt(data, keyPair);
    expect(encrypted.metadata?.["algorithm"]).toBe("RSA-2048-Pure");
    expect(encrypted.metadata?.["keySize"]).toBe(2048);
    expect(encrypted.metadata?.["padding"]).toBe("OAEP");
    expect(encrypted.metadata?.["hashFunction"]).toBe("SHA-256");

    const decrypted = await rsaPure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.metadata?.["algorithm"]).toBe("RSA-2048-Pure");
  });

  test("should handle maximum data size for pure RSA-2048", async () => {
    // Test with data close to the RSA-2048 limit (~190 bytes)
    const data = "A".repeat(180); // Close to but within limit
    const keyPair = await rsaPure.generateKey();

    const encrypted = await rsaPure.encrypt(data, keyPair);
    const decrypted = await rsaPure.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should fail with data exceeding pure RSA-2048 size limit", async () => {
    const data = "A".repeat(250); // Exceeds RSA-2048 limit
    const keyPair = await rsaPure.generateKey();

    await expect(rsaPure.encrypt(data, keyPair)).rejects.toThrow(
      "Data too large for RSA encryption"
    );
  });

  test("should demonstrate educational purpose with size limitations", async () => {
    // This test emphasizes the educational nature of the pure implementation
    const smallData = "Small data for pure RSA";
    const keyPair = await rsaPure.generateKey();

    // Should work fine with small data
    const encrypted = await rsaPure.encrypt(smallData, keyPair);
    const decrypted = await rsaPure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.decrypted).toBe(smallData);

    // Should fail with larger data to demonstrate RSA limitations
    const largeData = "A".repeat(300);
    await expect(rsaPure.encrypt(largeData, keyPair)).rejects.toThrow();
  });
});
