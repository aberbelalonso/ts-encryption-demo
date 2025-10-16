import { X25519Algorithm } from "../../algorithms/x25519/x25519-hybrid";

describe("X25519Algorithm - Hybrid ECDH+AES Implementation", () => {
  let x25519: X25519Algorithm;

  beforeEach(() => {
    x25519 = new X25519Algorithm();
  });

  test("should encrypt and decrypt data correctly", async () => {
    const data = "Hello, X25519!";
    const keyPair = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair);
    expect(encrypted.encrypted).toBeDefined();
    expect(typeof encrypted.encrypted).toBe("string");

    const decrypted = await x25519.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should encrypt same data differently each time", async () => {
    const data = "Test data";
    const keyPair = await x25519.generateKey();

    const encrypted1 = await x25519.encrypt(data, keyPair);
    const encrypted2 = await x25519.encrypt(data, keyPair);

    // X25519 ECDH uses ephemeral keys, so encrypted data should be different
    expect(encrypted1.encrypted).not.toBe(encrypted2.encrypted);

    const decrypted1 = await x25519.decrypt(encrypted1.encrypted, keyPair);
    const decrypted2 = await x25519.decrypt(encrypted2.encrypted, keyPair);

    expect(decrypted1.decrypted).toBe(data);
    expect(decrypted2.decrypted).toBe(data);
  });

  test("should fail with wrong private key", async () => {
    const data = "Secret data";
    const keyPair1 = await x25519.generateKey();
    const keyPair2 = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair1);

    await expect(
      x25519.decrypt(encrypted.encrypted, keyPair2)
    ).rejects.toThrow();
  });

  test("should handle large data efficiently", async () => {
    // X25519 ECDH with AES-256-GCM can handle large data efficiently
    const data = "A".repeat(5000);
    const keyPair = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair);
    const decrypted = await x25519.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should include correct metadata", async () => {
    const data = "Test data";
    const keyPair = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair);
    expect(encrypted.metadata?.["algorithm"]).toBe("X25519-ECDH-AES256");
    expect(encrypted.metadata?.["curve"]).toBe("x25519");
    expect(encrypted.metadata?.["authenticated"]).toBe(true);

    const decrypted = await x25519.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.metadata?.["algorithm"]).toBe("X25519-ECDH-AES256");
    expect(decrypted.metadata?.["curve"]).toBe("x25519");
  });

  test("should be authenticated (tamper detection)", async () => {
    const data = "Important data";
    const keyPair = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair);

    // Tamper with encrypted data
    const tamperedData = encrypted.encrypted.slice(0, -4) + "XXXX";

    await expect(x25519.decrypt(tamperedData, keyPair)).rejects.toThrow();
  });

  test("should handle unicode data", async () => {
    const data = "🔐 Unicode test: 日本語, العربية, русский 🚀";
    const keyPair = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair);
    const decrypted = await x25519.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should have modern performance characteristics", async () => {
    const data = "Performance test data";
    const keyPair = await x25519.generateKey();

    const startTime = Date.now();
    const encrypted = await x25519.encrypt(data, keyPair);
    const decrypted = await x25519.decrypt(encrypted.encrypted, keyPair);
    const endTime = Date.now();

    expect(decrypted.decrypted).toBe(data);
    expect(endTime - startTime).toBeLessThan(100); // Should be very fast
  });

  test("should use ECDH+AES256-GCM for security", async () => {
    const data = "Security test";
    const keyPair = await x25519.generateKey();

    const encrypted = await x25519.encrypt(data, keyPair);

    // Should include authentication tag and be secure
    expect(encrypted.metadata?.["authenticated"]).toBe(true);
    expect(encrypted.metadata?.["keySize"]).toBe(255);

    // Encryption should be non-deterministic due to random IV
    const encrypted2 = await x25519.encrypt(data, keyPair);
    expect(encrypted.encrypted).not.toBe(encrypted2.encrypted);
  });
});
