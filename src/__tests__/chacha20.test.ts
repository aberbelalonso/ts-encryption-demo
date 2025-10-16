import { ChaCha20Algorithm } from "../algorithms/chacha20";

describe("ChaCha20 Algorithm", () => {
  let chacha20: ChaCha20Algorithm;

  beforeEach(() => {
    chacha20 = new ChaCha20Algorithm();
  });

  test("should encrypt and decrypt data correctly", async () => {
    const data = "Hello, ChaCha20!";
    const key = await chacha20.generateKey();

    const encrypted = await chacha20.encrypt(data, key);
    expect(encrypted.encrypted).toBeDefined();
    expect(typeof encrypted.encrypted).toBe("string");

    const decrypted = await chacha20.decrypt(encrypted.encrypted, key);
    expect(decrypted.decrypted).toBe(data);
  });

  test("should generate valid keys", async () => {
    const key = await chacha20.generateKey();
    expect(typeof key).toBe("string");
    expect(key.length).toBeGreaterThan(0);
  });

  test("should handle binary data", async () => {
    const data = new Uint8Array([1, 2, 3, 4, 5]);
    const key = await chacha20.generateKey();

    const encrypted = await chacha20.encrypt(data, key);
    const decrypted = await chacha20.decrypt(encrypted.encrypted, key);

    // Convert back to compare
    const originalText = new TextDecoder().decode(data);
    expect(decrypted.decrypted).toBe(originalText);
  });

  test("should be authenticated (tamper detection)", async () => {
    const data = "Important data";
    const key = await chacha20.generateKey();

    const encrypted = await chacha20.encrypt(data, key);

    // Tamper with encrypted data
    const tamperedData = encrypted.encrypted.slice(0, -4) + "XXXX";

    await expect(chacha20.decrypt(tamperedData, key)).rejects.toThrow();
  });
});
