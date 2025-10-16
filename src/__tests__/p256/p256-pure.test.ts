import { P256PureAlgorithm } from "../../algorithms/p256/p256-pure";

describe("P256PureAlgorithm - Pure ECDH Implementation", () => {
  let p256Pure: P256PureAlgorithm;

  beforeEach(() => {
    p256Pure = new P256PureAlgorithm();
  });

  test("should encrypt and decrypt small data correctly", async () => {
    const data = "Hello, Pure P-256!";
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(data, keyPair);
    expect(encrypted.encrypted).toBeDefined();
    expect(typeof encrypted.encrypted).toBe("string");

    const decrypted = await p256Pure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should enforce size limit (32 bytes max)", async () => {
    const keyPair = await p256Pure.generateKey();

    // Data exactly 32 bytes should work
    const maxData = "A".repeat(32);
    await expect(p256Pure.encrypt(maxData, keyPair)).resolves.toBeDefined();

    // Data over 32 bytes should fail
    const oversizedData = "A".repeat(33);
    await expect(p256Pure.encrypt(oversizedData, keyPair)).rejects.toThrow(
      "Data too large for pure ECDH. Maximum 32 bytes, got 33"
    );
  });

  test("should include pure-specific metadata", async () => {
    const data = "Test!";
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(data, keyPair);
    expect(encrypted.metadata?.["algorithm"]).toBe("ECC-P256-Pure");
    expect(encrypted.metadata?.["maxPlaintextSize"]).toBe(32);
    expect(encrypted.metadata?.["pure"]).toBe(true);
    expect(encrypted.metadata?.["warning"]).toBe(
      "Not secure - XOR with shared secret only!"
    );
    expect(encrypted.metadata?.["educational"]).toBe(true);

    const decrypted = await p256Pure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.metadata?.["algorithm"]).toBe("ECC-P256-Pure");
    expect(decrypted.metadata?.["pure"]).toBe(true);
    expect(decrypted.metadata?.["warning"]).toBe(
      "Not secure - XOR with shared secret only!"
    );
    expect(decrypted.metadata?.["educational"]).toBe(true);
  });

  test("should produce different ciphertext each time (ephemeral keys)", async () => {
    const data = "Test data";
    const keyPair = await p256Pure.generateKey();

    const encrypted1 = await p256Pure.encrypt(data, keyPair);
    const encrypted2 = await p256Pure.encrypt(data, keyPair);

    // Different ephemeral keys should produce different ciphertext
    expect(encrypted1.encrypted).not.toBe(encrypted2.encrypted);

    // But both should decrypt to the same plaintext
    const decrypted1 = await p256Pure.decrypt(encrypted1.encrypted, keyPair);
    const decrypted2 = await p256Pure.decrypt(encrypted2.encrypted, keyPair);

    expect(decrypted1.decrypted).toBe(data);
    expect(decrypted2.decrypted).toBe(data);
  });

  test("should handle binary data within size limits", async () => {
    const binaryData = new Uint8Array([0, 1, 2, 3, 255, 254, 253, 252]); // 8 bytes
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(binaryData, keyPair);
    const decrypted = await p256Pure.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(Buffer.from(binaryData).toString("utf8"));
  });

  test("should demonstrate XOR weakness (educational)", async () => {
    const data = "AAAA"; // Repeated pattern
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(data, keyPair);

    // The encrypted result should be different from input
    expect(encrypted.encrypted).not.toBe(Buffer.from(data).toString("base64"));

    // But it should decrypt back correctly
    const decrypted = await p256Pure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should fail with data exactly at size limit boundary", async () => {
    const keyPair = await p256Pure.generateKey();

    // Test boundary conditions
    const data31 = "A".repeat(31); // Should work
    const data32 = "A".repeat(32); // Should work
    const data33 = "A".repeat(33); // Should fail

    await expect(p256Pure.encrypt(data31, keyPair)).resolves.toBeDefined();
    await expect(p256Pure.encrypt(data32, keyPair)).resolves.toBeDefined();
    await expect(p256Pure.encrypt(data33, keyPair)).rejects.toThrow();
  });

  test("should handle empty string", async () => {
    const data = "";
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(data, keyPair);
    const decrypted = await p256Pure.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should work with single byte", async () => {
    const data = "A";
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(data, keyPair);
    const decrypted = await p256Pure.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should fail gracefully with invalid encrypted data", async () => {
    const keyPair = await p256Pure.generateKey();

    await expect(p256Pure.decrypt("invalid-base64", keyPair)).rejects.toThrow();
    await expect(p256Pure.decrypt("", keyPair)).rejects.toThrow();
    await expect(p256Pure.decrypt("YWJj", keyPair)).rejects.toThrow(); // "abc" in base64 - too short
  });

  test("should demonstrate lack of authentication (educational)", async () => {
    const data = "Test";
    const keyPair = await p256Pure.generateKey();

    const encrypted = await p256Pure.encrypt(data, keyPair);

    // Pure ECDH XOR doesn't provide authentication, so tampering might not be detected
    // This is intentional for educational purposes to show the weakness
    expect(encrypted.metadata?.["warning"]).toBe(
      "Not secure - XOR with shared secret only!"
    );
    expect(encrypted.metadata?.["educational"]).toBe(true);
  });
});
