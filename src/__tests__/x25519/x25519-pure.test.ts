import { X25519PureAlgorithm } from "../../algorithms/x25519/x25519-pure";

describe("X25519PureAlgorithm - Pure ECDH Implementation", () => {
  let x25519Pure: X25519PureAlgorithm;

  beforeEach(() => {
    x25519Pure = new X25519PureAlgorithm();
  });

  test("should encrypt and decrypt small data correctly", async () => {
    const data = "Hello!"; // Small data for XOR
    const keyPair = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair);
    expect(encrypted.encrypted).toBeDefined();
    expect(typeof encrypted.encrypted).toBe("string");

    const decrypted = await x25519Pure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should handle data up to 32 bytes (shared secret length)", async () => {
    const data = "A".repeat(32); // Exactly 32 bytes
    const keyPair = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair);
    const decrypted = await x25519Pure.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should fail with data longer than shared secret", async () => {
    const data = "A".repeat(33); // Too long for XOR with 32-byte shared secret
    const keyPair = await x25519Pure.generateKey();

    await expect(x25519Pure.encrypt(data, keyPair)).rejects.toThrow(
      "Data too large for pure X25519 ECDH"
    );
  });

  test("should include security warning in metadata", async () => {
    const data = "Test";
    const keyPair = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair);
    expect(encrypted.metadata?.["algorithm"]).toBe("X25519-Pure");
    expect(encrypted.metadata?.["warning"]).toBe(
      "Not secure - XOR with shared secret only!"
    );
    expect(encrypted.metadata?.["pure"]).toBe(true);
    expect(encrypted.metadata?.["educational"]).toBe(true);

    const decrypted = await x25519Pure.decrypt(encrypted.encrypted, keyPair);
    expect(decrypted.metadata?.["warning"]).toBe(
      "Not secure - XOR with shared secret only!"
    );
  });

  test("should use ephemeral keys (non-deterministic)", async () => {
    const data = "Test";
    const keyPair = await x25519Pure.generateKey();

    const encrypted1 = await x25519Pure.encrypt(data, keyPair);
    const encrypted2 = await x25519Pure.encrypt(data, keyPair);

    // Pure XOR with ephemeral keys should NOT be deterministic
    expect(encrypted1.encrypted).not.toBe(encrypted2.encrypted);

    // But both should decrypt to the same data
    const decrypted1 = await x25519Pure.decrypt(encrypted1.encrypted, keyPair);
    const decrypted2 = await x25519Pure.decrypt(encrypted2.encrypted, keyPair);

    expect(decrypted1.decrypted).toBe(data);
    expect(decrypted2.decrypted).toBe(data);
  });

  test("should not provide authentication (vulnerability demonstration)", async () => {
    const data = "Secret";
    const keyPair1 = await x25519Pure.generateKey();
    const keyPair2 = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair1);

    // Wrong key will "decrypt" but produce garbage - no authentication
    const fakeDecrypted = await x25519Pure.decrypt(
      encrypted.encrypted,
      keyPair2
    );
    expect(fakeDecrypted.decrypted).not.toBe(data);
    expect(fakeDecrypted.decrypted).toBeDefined(); // But it won't throw an error!
    expect(fakeDecrypted.metadata?.["warning"]).toBe(
      "Not secure - XOR with shared secret only!"
    );
  });

  test("should handle empty data", async () => {
    const data = "";
    const keyPair = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair);
    const decrypted = await x25519Pure.decrypt(encrypted.encrypted, keyPair);

    expect(decrypted.decrypted).toBe(data);
  });

  test("should demonstrate XOR properties", async () => {
    const data = "A"; // Single byte
    const keyPair = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair);

    // XOR the encrypted data with the original - should give us the key material
    const encryptedBuffer = Buffer.from(
      encrypted.encrypted as string,
      "base64"
    );
    const dataBuffer = Buffer.from(data, "utf8");

    // Ensure we have the expected data
    expect(encryptedBuffer.length).toBeGreaterThan(0);
    expect(dataBuffer.length).toBeGreaterThan(0);

    const keyMaterial = Buffer.from([encryptedBuffer[0]! ^ dataBuffer[0]!]);

    // XOR the encrypted data with the extracted key material - should give original
    const recovered = Buffer.from([encryptedBuffer[0]! ^ keyMaterial[0]!]);
    expect(recovered.toString("utf8")).toBe(data);
  });

  test("should demonstrate malleability (security weakness)", async () => {
    const data = "Hello"; // 5 bytes
    const keyPair = await x25519Pure.generateKey();

    const encrypted = await x25519Pure.encrypt(data, keyPair);
    const encryptedBuffer = Buffer.from(
      encrypted.encrypted as string,
      "base64"
    );

    // Flip a bit in the encrypted data
    if (encryptedBuffer.length > 0) {
      encryptedBuffer[0]! ^= 0x01;
      const tamperedEncrypted = encryptedBuffer.toString("base64");

      // Pure XOR will "decrypt" the tampered data without error
      const decrypted = await x25519Pure.decrypt(tamperedEncrypted, keyPair);
      expect(decrypted.decrypted).not.toBe(data); // Should be corrupted
      expect(decrypted.decrypted).toBeDefined(); // But no error thrown
    }
  });

  test("should show performance characteristics", async () => {
    const data = "Speed";
    const keyPair = await x25519Pure.generateKey();

    const startTime = Date.now();
    const encrypted = await x25519Pure.encrypt(data, keyPair);
    const decrypted = await x25519Pure.decrypt(encrypted.encrypted, keyPair);
    const endTime = Date.now();

    expect(decrypted.decrypted).toBe(data);
    expect(endTime - startTime).toBeLessThan(50); // Should be very fast (just XOR)
  });
});
