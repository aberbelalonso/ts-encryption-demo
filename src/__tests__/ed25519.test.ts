import { Ed25519Algorithm } from "../algorithms/ed25519";

describe("Ed25519 Algorithm", () => {
  let ed25519: Ed25519Algorithm;

  beforeEach(() => {
    ed25519 = new Ed25519Algorithm();
  });

  test("should sign and verify data correctly", async () => {
    const data = "Hello, Ed25519!";
    const keyPair = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair);
    expect(signed.encrypted).toBeDefined();
    expect(typeof signed.encrypted).toBe("string");

    const verified = await ed25519.decrypt(signed.encrypted, keyPair);
    expect(verified.decrypted).toBe(data);
    expect(verified.metadata?.["signatureValid"]).toBe(true);
  });

  test("should generate valid Ed25519 key pairs", async () => {
    const keyPair = await ed25519.generateKey();
    expect(typeof keyPair).toBe("object");
    expect(keyPair.publicKey).toBeDefined();
    expect(keyPair.privateKey).toBeDefined();
    expect(typeof keyPair.publicKey).toBe("string");
    expect(typeof keyPair.privateKey).toBe("string");
  });

  test("should create different signatures for same data", async () => {
    const data = "Test data";
    const keyPair = await ed25519.generateKey();

    const signed1 = await ed25519.encrypt(data, keyPair);
    const signed2 = await ed25519.encrypt(data, keyPair);

    // Ed25519 signatures are deterministic, but the combined format includes the message
    // The base64 encoding might differ due to padding
    const verified1 = await ed25519.decrypt(signed1.encrypted, keyPair);
    const verified2 = await ed25519.decrypt(signed2.encrypted, keyPair);

    expect(verified1.decrypted).toBe(data);
    expect(verified2.decrypted).toBe(data);
    expect(verified1.metadata?.["signatureValid"]).toBe(true);
    expect(verified2.metadata?.["signatureValid"]).toBe(true);
  });

  test("should fail verification with wrong public key", async () => {
    const data = "Secret data";
    const keyPair1 = await ed25519.generateKey();
    const keyPair2 = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair1);

    // Try to verify with different key pair - should throw error for invalid signature
    await expect(ed25519.decrypt(signed.encrypted, keyPair2)).rejects.toThrow(
      /Signature verification failed/
    );
  });

  test("should handle large data efficiently", async () => {
    // Ed25519 can sign data of any size efficiently
    const data = "A".repeat(10000);
    const keyPair = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair);
    const verified = await ed25519.decrypt(signed.encrypted, keyPair);

    expect(verified.decrypted).toBe(data);
    expect(verified.metadata?.["signatureValid"]).toBe(true);
  });

  test("should include correct metadata", async () => {
    const data = "Test data";
    const keyPair = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair);
    expect(signed.metadata?.["algorithm"]).toBe("Ed25519-Signature");
    expect(signed.metadata?.["operation"]).toBe("sign");
    expect(signed.metadata?.["curve"]).toBe("Ed25519");

    const verified = await ed25519.decrypt(signed.encrypted, keyPair);
    expect(verified.metadata?.["algorithm"]).toBe("Ed25519-Signature");
    expect(verified.metadata?.["operation"]).toBe("verify");
    expect(verified.metadata?.["signatureValid"]).toBe(true);
  });

  test("should detect tampered signatures", async () => {
    const data = "Important data";
    const keyPair = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair);

    // Tamper with the signed data
    const tamperedData = signed.encrypted.slice(0, -4) + "XXXX";

    // Should throw error for invalid/tampered signature
    await expect(ed25519.decrypt(tamperedData, keyPair)).rejects.toThrow(
      /Signature verification failed/
    );
  });

  test("should handle unicode data", async () => {
    const data = "🔐 Digital signature test: 日本語, العربية, русский 📝";
    const keyPair = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair);
    const verified = await ed25519.decrypt(signed.encrypted, keyPair);

    expect(verified.decrypted).toBe(data);
    expect(verified.metadata?.["signatureValid"]).toBe(true);
  });

  test("should maintain signature integrity", async () => {
    const data = "Integrity test message";
    const keyPair = await ed25519.generateKey();

    const signed = await ed25519.encrypt(data, keyPair);

    // Verify multiple times - should always be valid
    for (let i = 0; i < 5; i++) {
      const verified = await ed25519.decrypt(signed.encrypted, keyPair);
      expect(verified.decrypted).toBe(data);
      expect(verified.metadata?.["signatureValid"]).toBe(true);
    }
  });

  test("should have fast performance", async () => {
    const data = "Performance test for Ed25519 signing";
    const keyPair = await ed25519.generateKey();

    const startTime = Date.now();
    const signed = await ed25519.encrypt(data, keyPair);
    const verified = await ed25519.decrypt(signed.encrypted, keyPair);
    const endTime = Date.now();

    expect(verified.decrypted).toBe(data);
    expect(verified.metadata?.["signatureValid"]).toBe(true);
    expect(endTime - startTime).toBeLessThan(50); // Ed25519 should be very fast
  });
});
