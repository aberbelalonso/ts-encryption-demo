import { P256Algorithm } from "../../algorithms/p256/p256-hybrid";

describe("P256Algorithm - ECIES Implementation", () => {
  let p256: P256Algorithm;

  beforeEach(() => {
    p256 = new P256Algorithm();
  });

  test("should encrypt and decrypt data correctly", async () => {
    const data = "Hello, P-256 ECIES!";
    const keyPair = await p256.generateKey();

    const encrypted = await p256.encrypt(data, keyPair);
    expect(encrypted.encrypted).toBeDefined();
    expect(typeof encrypted.encrypted).toBe("string");

    const decrypted = await p256.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should encrypt same data differently each time", async () => {
    const data = "Test data";
    const keyPair = await p256.generateKey();

    const encrypted1 = await p256.encrypt(data, keyPair);
    const encrypted2 = await p256.encrypt(data, keyPair);

    // ECIES uses ephemeral keys, so encrypted data should be different
    expect(encrypted1.encrypted).not.toBe(encrypted2.encrypted);

    const decrypted1 = await p256.decrypt(encrypted1.encrypted, keyPair);
    const decrypted2 = await p256.decrypt(encrypted2.encrypted, keyPair);

    expect(decrypted1.decrypted).toBe(data);
    expect(decrypted2.decrypted).toBe(data);
  });

  test("should handle large data (no size limit like RSA)", async () => {
    // P-256 ECIES can handle larger data than RSA due to hybrid encryption
    const data = "A".repeat(10000); // 10KB
    const keyPair = await p256.generateKey();

    const encrypted = await p256.encrypt(data, keyPair);
    const decrypted = await p256.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should include ECIES-specific metadata", async () => {
    const data = "Test data";
    const keyPair = await p256.generateKey();

    const encrypted = await p256.encrypt(data, keyPair);
    expect(encrypted.metadata?.["algorithm"]).toBe("ECC-P256-ECIES");
    expect(encrypted.metadata?.["hashFunction"]).toBe("SHA-256");
    expect(encrypted.metadata?.["symmetricCipher"]).toBe("AES-256-GCM");
    expect(encrypted.metadata?.["authenticated"]).toBe(true);

    const decrypted = await p256.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.metadata?.["algorithm"]).toBe("ECC-P256-ECIES");
    expect(decrypted.metadata?.["hashFunction"]).toBe("SHA-256");
    expect(decrypted.metadata?.["symmetricCipher"]).toBe("AES-256-GCM");
    expect(decrypted.metadata?.["authenticated"]).toBe(true);
  });

  test("should be authenticated (tamper detection)", async () => {
    const data = "Important data";
    const keyPair = await p256.generateKey();

    const encrypted = await p256.encrypt(data, keyPair);

    // Tamper with encrypted data
    const tamperedData = encrypted.encrypted.slice(0, -4) + "XXXX";

    await expect(p256.decrypt(tamperedData, keyPair)).rejects.toThrow();
  });

  test("should handle binary data", async () => {
    const binaryData = new Uint8Array([0, 1, 2, 3, 255, 254, 253]);
    const keyPair = await p256.generateKey();

    const encrypted = await p256.encrypt(binaryData, keyPair);
    const decrypted = await p256.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(Buffer.from(binaryData).toString("utf8"));
  });

  test("should handle very large data efficiently", async () => {
    const largeData = "A".repeat(100000); // 100KB
    const keyPair = await p256.generateKey();

    const startTime = process.hrtime.bigint();
    const encrypted = await p256.encrypt(largeData, keyPair);
    const decrypted = await p256.decrypt(encrypted.encrypted, keyPair);
    const endTime = process.hrtime.bigint();

    expect(decrypted.decrypted).toBe(largeData);

    // Should complete in reasonable time (less than 1 second)
    const durationMs = Number(endTime - startTime) / 1_000_000;
    expect(durationMs).toBeLessThan(1000);
  });

  test("should fail gracefully with invalid encrypted data", async () => {
    const keyPair = await p256.generateKey();

    await expect(p256.decrypt("invalid-base64", keyPair)).rejects.toThrow();
    await expect(p256.decrypt("", keyPair)).rejects.toThrow();
    await expect(p256.decrypt("YWJj", keyPair)).rejects.toThrow(); // "abc" in base64 - too short
  });

  test("should use ephemeral keys for forward secrecy", async () => {
    const data = "Secret message";
    const keyPair = await p256.generateKey();

    const encrypted1 = await p256.encrypt(data, keyPair);
    const encrypted2 = await p256.encrypt(data, keyPair);

    // Extract the encrypted data to verify different ephemeral keys were used
    const combined1 = Buffer.from(encrypted1.encrypted as string, "base64");
    const combined2 = Buffer.from(encrypted2.encrypted as string, "base64");

    // The ephemeral public keys should be different (forward secrecy)
    expect(combined1.equals(combined2)).toBe(false);

    // But both should decrypt correctly
    const decrypted1 = await p256.decrypt(encrypted1.encrypted, keyPair);
    const decrypted2 = await p256.decrypt(encrypted2.encrypted, keyPair);

    expect(decrypted1.decrypted).toBe(data);
    expect(decrypted2.decrypted).toBe(data);
  });
});
