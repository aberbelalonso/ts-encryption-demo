import { RSAAlgorithm } from "../../algorithms/rsa/rsa-hybrid";

describe("RSA Hybrid Implementation (RSA-2048-OAEP) - Specific Tests", () => {
  let rsaHybrid: RSAAlgorithm;

  beforeEach(() => {
    rsaHybrid = new RSAAlgorithm();
  });

  test("should have correct algorithm name", () => {
    expect(rsaHybrid.name).toBe("RSA-2048-OAEP");
  });

  test("should have correct algorithm type", () => {
    expect(rsaHybrid.type).toBe("asymmetric");
  });

  test("should include correct metadata for hybrid implementation", async () => {
    const data = "Test data";
    const keyPair = await rsaHybrid.generateKey();

    const encrypted = await rsaHybrid.encrypt(data, keyPair);
    expect(encrypted.metadata?.["algorithm"]).toBe("RSA-2048-OAEP");
    expect(encrypted.metadata?.["keySize"]).toBe(2048);
    expect(encrypted.metadata?.["padding"]).toBe("OAEP");
    expect(encrypted.metadata?.["hashFunction"]).toBe("SHA-256");
    expect(encrypted.metadata?.["pure"]).toBeUndefined(); // Should not have pure flag

    const decrypted = await rsaHybrid.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.metadata?.["algorithm"]).toBe("RSA-2048-OAEP");
    expect(decrypted.metadata?.["pure"]).toBeUndefined(); // Should not have pure flag
  });

  test("should handle maximum data size for RSA-2048-OAEP", async () => {
    // Test with data close to the RSA-2048 OAEP limit (~190 bytes)
    const data = "A".repeat(180); // Close to but within limit
    const keyPair = await rsaHybrid.generateKey();

    const encrypted = await rsaHybrid.encrypt(data, keyPair);
    const decrypted = await rsaHybrid.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should fail with data exceeding RSA-2048-OAEP size limit", async () => {
    const data = "A".repeat(250); // Exceeds RSA-2048 OAEP limit
    const keyPair = await rsaHybrid.generateKey();

    await expect(rsaHybrid.encrypt(data, keyPair)).rejects.toThrow(
      "Data too large for RSA encryption"
    );
  });
});
