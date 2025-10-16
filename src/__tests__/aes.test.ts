import { AESAlgorithm } from "../algorithms/aes";

describe("AES Algorithm", () => {
  let aes: AESAlgorithm;

  beforeEach(() => {
    aes = new AESAlgorithm();
  });

  test("should encrypt and decrypt data correctly", async () => {
    const data = "Hello, World!";
    const key = await aes.generateKey();

    const encrypted = await aes.encrypt(data, key);
    expect(encrypted.encrypted).toBeDefined();
    expect(typeof encrypted.encrypted).toBe("string");

    const decrypted = await aes.decrypt(encrypted.encrypted, key);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should generate valid keys", async () => {
    const key = await aes.generateKey();
    expect(typeof key).toBe("string");
    expect(key.length).toBeGreaterThan(0);
  });

  test("should encrypt same data differently each time", async () => {
    const data = "Test data";
    const key = await aes.generateKey();

    const encrypted1 = await aes.encrypt(data, key);
    const encrypted2 = await aes.encrypt(data, key);

    expect(encrypted1.encrypted).not.toBe(encrypted2.encrypted);

    const decrypted1 = await aes.decrypt(encrypted1.encrypted, key);
    const decrypted2 = await aes.decrypt(encrypted2.encrypted, key);

    expect(decrypted1.decrypted).toBe(data);
    expect(decrypted2.decrypted).toBe(data);
  });

  test("should fail with wrong key", async () => {
    const data = "Secret data";
    const key1 = await aes.generateKey();
    const key2 = await aes.generateKey();

    const encrypted = await aes.encrypt(data, key1);

    await expect(aes.decrypt(encrypted.encrypted, key2)).rejects.toThrow();
  });

  test("should be authenticated (tamper detection)", async () => {
    const data = "Important data";
    const key = await aes.generateKey();

    const encrypted = await aes.encrypt(data, key);

    // Tamper with encrypted data (change last character)
    const tamperedData = encrypted.encrypted.slice(0, -4) + "XXXX";

    await expect(aes.decrypt(tamperedData, key)).rejects.toThrow(
      /Authentication verification failed/
    );
  });

  test("should include authentication metadata", async () => {
    const data = "Test data";
    const key = await aes.generateKey();

    const encrypted = await aes.encrypt(data, key);
    expect(encrypted.metadata?.["authenticated"]).toBe(true);
    expect(encrypted.metadata?.["algorithm"]).toBe("AES-256-GCM");
    expect(encrypted.metadata?.["tagSize"]).toBe(128);

    const decrypted = await aes.decrypt(encrypted.encrypted, key);
    expect(decrypted.metadata?.["authenticated"]).toBe(true);
    expect(decrypted.metadata?.["algorithm"]).toBe("AES-256-GCM");
  });
});
