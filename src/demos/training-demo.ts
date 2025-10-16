#!/usr/bin/env ts-node

import { AESAlgorithm } from "../algorithms/aes";
import { ChaCha20Algorithm } from "../algorithms/chacha20";
import { Ed25519Algorithm } from "../algorithms/ed25519";
import { P256Algorithm } from "../algorithms/p256/p256-hybrid";
import { RSAAlgorithm } from "../algorithms/rsa/rsa-hybrid";
import { X25519Algorithm } from "../algorithms/x25519/x25519-hybrid";

/**
 * Interactive encryption training demo
 * Demonstrates different encryption algorithms with practical examples
 */
async function runTrainingDemo(): Promise<void> {
  console.log("🎓 Encryption Training Session\n");
  console.log("Welcome to the Encryption Algorithm Training Demo!");
  console.log(
    "This demo will show you how different encryption algorithms work.\n"
  );

  const message =
    "Hello, World! This is a secret message for encryption training.";
  console.log(`📝 Original message: "${message}"\n`);

  // AES Demo
  console.log("🔐 AES-256-GCM Demonstration:");
  console.log("=====================================");
  const aes = new AESAlgorithm();

  try {
    const aesKey = await aes.generateKey();
    console.log(`🔑 Generated AES key: ${aesKey.substring(0, 16)}...`);

    const aesEncrypted = await aes.encrypt(message, aesKey);
    console.log(
      `🔒 Encrypted: ${(aesEncrypted.encrypted as string).substring(0, 32)}...`
    );

    const aesDecrypted = await aes.decrypt(aesEncrypted.encrypted, aesKey);
    console.log(`🔓 Decrypted: "${aesDecrypted.decrypted}"`);
    console.log(`✅ Match: ${aesDecrypted.decrypted === message}\n`);
  } catch (error) {
    console.error(`❌ AES Error: ${error}\n`);
  }

  // ChaCha20 Demo
  console.log("🔐 ChaCha20-Poly1305 Demonstration:");
  console.log("=====================================");
  const chacha20 = new ChaCha20Algorithm();

  try {
    const chachaKey = await chacha20.generateKey();
    console.log(`🔑 Generated ChaCha20 key: ${chachaKey.substring(0, 16)}...`);

    const chachaEncrypted = await chacha20.encrypt(message, chachaKey);
    console.log(
      `🔒 Encrypted: ${(chachaEncrypted.encrypted as string).substring(
        0,
        32
      )}...`
    );

    const chachaDecrypted = await chacha20.decrypt(
      chachaEncrypted.encrypted,
      chachaKey
    );
    console.log(`🔓 Decrypted: "${chachaDecrypted.decrypted}"`);
    console.log(`✅ Match: ${chachaDecrypted.decrypted === message}\n`);
  } catch (error) {
    console.error(`❌ ChaCha20 Error: ${error}\n`);
  }

  // RSA Demo (shorter message due to size limitations)
  const shortMessage = "Secret RSA message!";
  console.log("🔐 RSA-2048-OAEP Demonstration:");
  console.log("=====================================");
  console.log(`📝 Using shorter message for RSA: "${shortMessage}"`);
  const rsa = new RSAAlgorithm();

  try {
    console.log("🔑 Generating RSA key pair (this may take a moment)...");
    const rsaKeyPair = await rsa.generateKey();
    console.log(`🔑 Generated RSA key pair (2048 bits)`);

    const rsaEncrypted = await rsa.encrypt(shortMessage, rsaKeyPair);
    console.log(
      `🔒 Encrypted: ${(rsaEncrypted.encrypted as string).substring(0, 32)}...`
    );

    const rsaDecrypted = await rsa.decrypt(rsaEncrypted.encrypted, rsaKeyPair);
    console.log(`🔓 Decrypted: "${rsaDecrypted.decrypted}"`);
    console.log(`✅ Match: ${rsaDecrypted.decrypted === shortMessage}\n`);
  } catch (error) {
    console.error(`❌ RSA Error: ${error}\n`);
  }

  // P-256 ECC Demo
  console.log("🔐 P-256-ECIES Demonstration:");
  console.log("=====================================");
  const p256 = new P256Algorithm();

  try {
    const p256KeyPair = await p256.generateKey();
    console.log(`🔑 Generated P-256 key pair (NIST standard curve)`);

    const p256Encrypted = await p256.encrypt(message, p256KeyPair);
    console.log(
      `🔒 Encrypted: ${(p256Encrypted.encrypted as string).substring(0, 32)}...`
    );

    const p256Decrypted = await p256.decrypt(
      p256Encrypted.encrypted,
      p256KeyPair
    );
    console.log(`🔓 Decrypted: "${p256Decrypted.decrypted}"`);
    console.log(`✅ Match: ${p256Decrypted.decrypted === message}\n`);
  } catch (error) {
    console.error(`❌ P-256 Error: ${error}\n`);
  }

  // X25519 Demo
  console.log("🔐 X25519-ECDH Demonstration:");
  console.log("=====================================");
  const x25519 = new X25519Algorithm();

  try {
    const x25519KeyPair = await x25519.generateKey();
    console.log(`🔑 Generated X25519 key pair (modern ECDH)`);

    const x25519Encrypted = await x25519.encrypt(message, x25519KeyPair);
    console.log(
      `🔒 Encrypted: ${(x25519Encrypted.encrypted as string).substring(
        0,
        32
      )}...`
    );

    const x25519Decrypted = await x25519.decrypt(
      x25519Encrypted.encrypted,
      x25519KeyPair
    );
    console.log(`🔓 Decrypted: "${x25519Decrypted.decrypted}"`);
    console.log(`✅ Match: ${x25519Decrypted.decrypted === message}\n`);
  } catch (error) {
    console.error(`❌ X25519 Error: ${error}\n`);
  }

  // Ed25519 Demo
  console.log("🔐 Ed25519 Digital Signature Demonstration:");
  console.log("=====================================");
  const ed25519 = new Ed25519Algorithm();

  try {
    const ed25519KeyPair = await ed25519.generateKey();
    console.log(`🔑 Generated Ed25519 key pair (digital signatures)`);

    const ed25519Signed = await ed25519.encrypt(message, ed25519KeyPair);
    console.log(
      `🔒 Signed: ${(ed25519Signed.encrypted as string).substring(0, 32)}...`
    );

    const ed25519Verified = await ed25519.decrypt(
      ed25519Signed.encrypted,
      ed25519KeyPair
    );
    console.log(`🔓 Verified: "${ed25519Verified.decrypted}"`);
    console.log(`✅ Match: ${ed25519Verified.decrypted === message}`);
    console.log(
      `✅ Signature Valid: ${ed25519Verified.metadata?.["signatureValid"]}\n`
    );
  } catch (error) {
    console.error(`❌ Ed25519 Error: ${error}\n`);
  }

  console.log("📚 Training Summary:");
  console.log("====================");
  console.log("• AES-GCM: Fast authenticated encryption, widely used standard");
  console.log("• ChaCha20: Modern symmetric cipher, often faster than AES");
  console.log(
    "• RSA: Asymmetric encryption, good for key exchange (size limited)"
  );
  console.log("• P-256: NIST standard elliptic curve, smaller keys than RSA");
  console.log(
    "• X25519: Modern ECDH key exchange, state-of-the-art performance"
  );
  console.log(
    "• Ed25519: Fast digital signatures, recommended for authentication"
  );
  console.log("\n🔐 Key Takeaways:");
  console.log("• Symmetric algorithms are much faster for bulk data");
  console.log(
    "• Asymmetric algorithms are used for key exchange and digital signatures"
  );
  console.log("• Always use authenticated encryption when possible");
  console.log(
    "• Modern curves (X25519, Ed25519) offer better security and performance"
  );
  console.log(
    "• Digital signatures provide authentication and non-repudiation"
  );
  console.log("• Key management is crucial for security");

  console.log("\n🎯 Next Steps:");
  console.log("• Run benchmarks: npm run benchmark");
  console.log("• Explore the source code in src/algorithms/");
  console.log("• Try modifying parameters and see the effects");
  console.log("• Learn about hybrid cryptosystems combining both approaches");

  console.log("\n✅ Training demo completed successfully!");
}

if (require.main === module) {
  runTrainingDemo().catch(console.error);
}
