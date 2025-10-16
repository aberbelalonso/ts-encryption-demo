#!/usr/bin/env ts-node

import { AESAlgorithm } from "../algorithms/aes";
import { ChaCha20Algorithm } from "../algorithms/chacha20";
import { Ed25519Algorithm } from "../algorithms/ed25519";
import { P256Algorithm } from "../algorithms/p256/p256-hybrid";
import { P256PureAlgorithm } from "../algorithms/p256/p256-pure";
import { RSAAlgorithm } from "../algorithms/rsa/rsa-hybrid";
import { RSAPureAlgorithm } from "../algorithms/rsa/rsa-pure";
import { X25519Algorithm } from "../algorithms/x25519/x25519-hybrid";
import { X25519PureAlgorithm } from "../algorithms/x25519/x25519-pure";
import { BenchmarkConfig, BenchmarkResult } from "../types/types";
import { EncryptionBenchmark } from "./encryption-benchmark";

/**
 * Educational Encryption Algorithm Benchmark
 * Compares real-world performance at two meaningful data sizes
 */
async function runBenchmarks(): Promise<void> {
  console.log("🎓 Educational Encryption Algorithm Benchmark\n");
  console.log("Comparing algorithms at two realistic data sizes:");
  console.log(
    "• Small data (32 bytes) - hash/key size, works with all algorithms"
  );
  console.log("• Large data (1MB) - file/document encryption\n");

  const benchmark = new EncryptionBenchmark();

  // Register realistic algorithms
  benchmark.registerAlgorithm(new AESAlgorithm());
  benchmark.registerAlgorithm(new ChaCha20Algorithm());
  benchmark.registerAlgorithm(new RSAAlgorithm());
  benchmark.registerAlgorithm(new P256Algorithm()); // ECIES hybrid
  benchmark.registerAlgorithm(new X25519Algorithm()); // ECDH + AES hybrid
  benchmark.registerAlgorithm(new Ed25519Algorithm()); // Digital signatures

  // Register pure algorithms for educational comparison
  benchmark.registerAlgorithm(new RSAPureAlgorithm());
  benchmark.registerAlgorithm(new P256PureAlgorithm());
  benchmark.registerAlgorithm(new X25519PureAlgorithm());

  // Educational benchmark parameters
  const iterations = 200;
  const warmupRuns = 10;

  const SMALL_DATA = 32; // bytes - small enough for all algorithms including pure ECC
  const LARGE_DATA = 1000000; // 1MB - file/document

  // Configuration for small data benchmark
  const smallDataConfig: BenchmarkConfig = {
    algorithms: [
      "AES-256-GCM", // Fast symmetric
      "ChaCha20-Poly1305", // Fast symmetric alternative
      "RSA-2048-OAEP", // Hybrid RSA (can handle 30 bytes easily)
      "RSA-2048-Pure", // Pure RSA (size limited but faster)
      "ECC-P256-ECIES", // Hybrid ECC
      "ECC-P256-Pure", // Pure ECC (32 bytes max, educational)
      "X25519-ECDH-AES256", // Modern ECC hybrid
      "X25519-Pure", // Pure X25519 (32 bytes max, educational)
    ],
    dataSizes: [SMALL_DATA],
    iterations,
    warmupRuns,
  };

  // Configuration for large data benchmark
  const largeDataConfig: BenchmarkConfig = {
    algorithms: [
      "AES-256-GCM",
      "ChaCha20-Poly1305",
      // RSA excluded - cannot handle 1MB (both pure and hybrid)
      // Pure ECC excluded - 32 byte limit
      "ECC-P256-ECIES", // Only hybrid ECC can handle large data
      "X25519-ECDH-AES256", // Only hybrid X25519 can handle large data
    ],
    dataSizes: [LARGE_DATA],
    iterations: 50, // Fewer iterations for large data
    warmupRuns: 5,
  };

  try {
    // === SMALL DATA BENCHMARK ===
    console.log("📝 SMALL DATA BENCHMARK (32 bytes)");
    console.log("=".repeat(50));

    const smallEncryptResults = await benchmark.benchmarkEncryption(
      smallDataConfig
    );
    const smallDecryptResults = await benchmark.benchmarkDecryption(
      smallDataConfig
    );

    console.log("\n📈 Small Data Encryption Performance:");
    console.log(benchmark.formatResults(smallEncryptResults));

    console.log("\n📉 Small Data Decryption Performance:");
    console.log(benchmark.formatResults(smallDecryptResults));

    // === LARGE DATA BENCHMARK ===
    console.log("\n📊 LARGE DATA BENCHMARK (1MB)");
    console.log("=".repeat(50));

    const largeEncryptResults = await benchmark.benchmarkEncryption(
      largeDataConfig
    );
    const largeDecryptResults = await benchmark.benchmarkDecryption(
      largeDataConfig
    );

    console.log("\n📈 Large Data Encryption Performance:");
    console.log(benchmark.formatResults(largeEncryptResults));

    console.log("\n📉 Large Data Decryption Performance:");
    console.log(benchmark.formatResults(largeDecryptResults));

    // === KEY GENERATION BENCHMARK ===
    console.log("\n🔐 KEY GENERATION BENCHMARK");
    console.log("=".repeat(50));
    console.log("Understanding the cost of creating cryptographic keys\n");

    const keyGenIterations = 100; // Key generation is expensive, use fewer iterations
    const keyGenResults: BenchmarkResult[] = [];

    // Run key generation benchmarks sequentially to avoid resource contention
    const keyGenAlgorithms = [
      "AES-256-GCM",
      "ChaCha20-Poly1305",
      "RSA-2048-OAEP",
      "RSA-2048-Pure", // Same as hybrid RSA
      "ECC-P256-ECIES",
      "ECC-P256-Pure", // Same as hybrid P-256
      "X25519-ECDH-AES256",
      "X25519-Pure", // Same as hybrid X25519
      "Ed25519-Signature",
    ];

    for (const algorithmName of keyGenAlgorithms) {
      console.log(`🔑 Benchmarking ${algorithmName} key generation...`);
      const result = await benchmark.benchmarkKeyGeneration(
        algorithmName,
        keyGenIterations
      );
      keyGenResults.push(result);
    }

    console.log("\n🔑 Key Generation Results:");
    console.log(
      "Note: RSA key generation is significantly slower than ECC or symmetric keys"
    );
    console.log(benchmark.formatResults(keyGenResults));

    // === DIGITAL SIGNATURE BENCHMARK ===
    console.log("\n🔏 DIGITAL SIGNATURE BENCHMARK");
    console.log("=".repeat(50));
    console.log(
      "Demonstrating Ed25519 hash-then-sign behavior across data sizes\n"
    );

    const signatureConfig: BenchmarkConfig = {
      algorithms: ["Ed25519-Signature"],
      dataSizes: [32, 1000, 10000], // Show hash-then-sign: tiny hash, small data, medium data
      iterations: iterations,
      warmupRuns: warmupRuns,
    };

    const signResults = await benchmark.benchmarkEncryption(signatureConfig); // "encrypt" is actually signing

    console.log("📝 Digital Signature (Sign) Results:");
    console.log(
      "Ed25519 signs a hash - performance scales only with hashing time, not signature complexity"
    );
    console.log(benchmark.formatResults(signResults));

    try {
      const verifyResults = await benchmark.benchmarkDecryption(
        signatureConfig
      ); // "decrypt" is actually verifying
      console.log("\n🔍 Digital Signature (Verify) Results:");
      console.log(benchmark.formatResults(verifyResults));
    } catch (error) {
      console.log("\n🔍 Digital Signature (Verify) Results:");
      console.log(
        "⚠️  Verification benchmark skipped due to data format issue"
      );
      console.log(
        `   Error: ${error instanceof Error ? error.message : String(error)}`
      );
    }

    console.log("\n✅ Benchmark completed successfully!");

    // Performance insights with fair comparisons
    console.log("\n💡 Performance Insights:");
    console.log("🚀 Symmetric vs Asymmetric Comparison:");
    console.log(
      "   • Symmetric algorithms are 10-100x faster for bulk data encryption"
    );
    console.log(
      "   • Asymmetric algorithms excel at key exchange and digital signatures"
    );
    console.log("");
    console.log("🔒 Algorithm-Specific Insights:");
    console.log("   • AES-GCM: Hardware-accelerated on modern CPUs, very fast");
    console.log("   • ChaCha20: Often faster than AES on CPUs without AES-NI");
    console.log(
      "   • RSA: Size-limited (~214 bytes max), slower encryption/decryption"
    );
    console.log(
      "   • P-256 ECIES: Hybrid encryption, no size limits, good performance"
    );
    console.log(
      "   • X25519: State-of-the-art ECDH, excellent performance for key exchange"
    );
    console.log(
      "   • Ed25519: Extremely fast digital signatures, ideal for authentication"
    );
    console.log("");
    console.log("⚡ Key Takeaways:");
    console.log(
      "   • Use symmetric encryption for bulk data (AES-GCM or ChaCha20)"
    );
    console.log(
      "   • Use asymmetric encryption for key exchange (X25519 or P-256)"
    );
    console.log("   • Use digital signatures for authentication (Ed25519)");
    console.log("   • ECC algorithms scale better with data size than RSA");
  } catch (error) {
    console.error("❌ Benchmark failed:", error);
    process.exit(1);
  }
}

// Run benchmarks if this file is executed directly
if (require.main === module) {
  runBenchmarks().catch(console.error);
}
