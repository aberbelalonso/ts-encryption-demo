import * as crypto from "crypto";
import {
  AlgorithmImplementation,
  BenchmarkConfig,
  BenchmarkResult,
  KeyPair,
} from "../types/types";

/**
 * Performance benchmarking utility for encryption algorithms
 */
export class EncryptionBenchmark {
  private algorithms: Map<string, AlgorithmImplementation> = new Map();

  /**
   * Register an algorithm for benchmarking
   */
  registerAlgorithm(algorithm: AlgorithmImplementation): void {
    this.algorithms.set(algorithm.name, algorithm);
  }

  /**
   * Generate cryptographically secure random test data of specified size
   */
  private generateTestData(size: number): Uint8Array {
    return crypto.randomBytes(size);
  }

  /**
   * Benchmark encryption performance
   */
  async benchmarkEncryption(
    config: BenchmarkConfig
  ): Promise<BenchmarkResult[]> {
    const results: BenchmarkResult[] = [];

    for (const algorithmName of config.algorithms) {
      const algorithm = this.algorithms.get(algorithmName);
      if (!algorithm) {
        console.warn(`Algorithm ${algorithmName} not found, skipping...`);
        continue;
      }

      for (const dataSize of config.dataSizes) {
        const testData = this.generateTestData(dataSize);
        const times: number[] = [];

        // Generate key once for symmetric algorithms
        let key: string | Uint8Array | KeyPair | undefined;
        if (algorithm.generateKey) {
          key = await algorithm.generateKey();
        }

        // Warmup runs
        for (let i = 0; i < config.warmupRuns; i++) {
          await algorithm.encrypt(testData, key);
        }

        // Actual benchmark runs
        for (let i = 0; i < config.iterations; i++) {
          const startTime = process.hrtime.bigint();
          await algorithm.encrypt(testData, key);
          const endTime = process.hrtime.bigint();

          const timeMs = Number(endTime - startTime) / 1000000; // Convert nanoseconds to milliseconds
          times.push(timeMs);
        }

        const avgTime = times.reduce((a, b) => a + b, 0) / times.length;
        const minTime = Math.min(...times);
        const maxTime = Math.max(...times);
        const opsPerSecond = 1000 / avgTime;

        results.push({
          algorithm: algorithmName,
          operation: "encrypt",
          dataSize,
          iterations: config.iterations,
          avgTimeMs: avgTime,
          minTimeMs: minTime,
          maxTimeMs: maxTime,
          opsPerSecond,
          timestamp: new Date(),
        });
      }
    }

    return results;
  }

  /**
   * Benchmark decryption performance
   */
  async benchmarkDecryption(
    config: BenchmarkConfig
  ): Promise<BenchmarkResult[]> {
    const results: BenchmarkResult[] = [];

    for (const algorithmName of config.algorithms) {
      const algorithm = this.algorithms.get(algorithmName);
      if (!algorithm) {
        console.warn(`Algorithm ${algorithmName} not found, skipping...`);
        continue;
      }

      for (const dataSize of config.dataSizes) {
        const testData = this.generateTestData(dataSize);
        const times: number[] = [];

        // Generate key and encrypt data once
        let key: string | Uint8Array | KeyPair | undefined;
        if (algorithm.generateKey) {
          key = await algorithm.generateKey();
        }

        const encryptResult = await algorithm.encrypt(testData, key);

        // Warmup runs
        for (let i = 0; i < config.warmupRuns; i++) {
          await algorithm.decrypt(
            encryptResult.encrypted,
            (key || encryptResult.key)!
          );
        }

        // Actual benchmark runs
        for (let i = 0; i < config.iterations; i++) {
          const startTime = process.hrtime.bigint();
          await algorithm.decrypt(
            encryptResult.encrypted,
            (key || encryptResult.key)!
          );
          const endTime = process.hrtime.bigint();

          const timeMs = Number(endTime - startTime) / 1000000;
          times.push(timeMs);
        }

        const avgTime = times.reduce((a, b) => a + b, 0) / times.length;
        const minTime = Math.min(...times);
        const maxTime = Math.max(...times);
        const opsPerSecond = 1000 / avgTime;

        results.push({
          algorithm: algorithmName,
          operation: "decrypt",
          dataSize,
          iterations: config.iterations,
          avgTimeMs: avgTime,
          minTimeMs: minTime,
          maxTimeMs: maxTime,
          opsPerSecond,
          timestamp: new Date(),
        });
      }
    }

    return results;
  }

  /**
   * Benchmark key generation performance
   */
  async benchmarkKeyGeneration(
    algorithmName: string,
    iterations: number = 10
  ): Promise<BenchmarkResult> {
    const algorithm = this.algorithms.get(algorithmName);
    if (!algorithm || !algorithm.generateKey) {
      throw new Error(
        `Algorithm ${algorithmName} not found or doesn't support key generation`
      );
    }

    const times: number[] = [];

    // Warmup runs
    for (let i = 0; i < Math.min(5, iterations); i++) {
      await algorithm.generateKey();
    }

    // Actual benchmark runs
    for (let i = 0; i < iterations; i++) {
      const startTime = process.hrtime.bigint();
      await algorithm.generateKey();
      const endTime = process.hrtime.bigint();

      const timeMs = Number(endTime - startTime) / 1000000;
      times.push(timeMs);
    }

    const avgTime = times.reduce((a, b) => a + b, 0) / times.length;
    const minTime = Math.min(...times);
    const maxTime = Math.max(...times);
    const opsPerSecond = 1000 / avgTime;

    return {
      algorithm: algorithmName,
      operation: "keygen",
      dataSize: 0,
      iterations,
      avgTimeMs: avgTime,
      minTimeMs: minTime,
      maxTimeMs: maxTime,
      opsPerSecond,
      timestamp: new Date(),
    };
  }

  /**
   * Format benchmark results as a table
   */
  formatResults(results: BenchmarkResult[]): string {
    if (results.length === 0) {
      return "No benchmark results to display.";
    }

    const headers = [
      "Algorithm",
      "Operation",
      "Data Size",
      "Avg Time (ms)",
      "Min Time (ms)",
      "Max Time (ms)",
      "OPS",
    ];
    const rows = results.map((result) => [
      result.algorithm,
      result.operation,
      result.dataSize === 0 ? "N/A" : `${result.dataSize} bytes`,
      result.avgTimeMs.toFixed(3),
      result.minTimeMs.toFixed(3),
      result.maxTimeMs.toFixed(3),
      result.opsPerSecond.toFixed(2),
    ]);

    const colWidths = headers.map((header, i) =>
      Math.max(
        header.length,
        ...rows.map((row) => row[i]?.toString().length || 0)
      )
    );

    const separator =
      "+" + colWidths.map((width) => "-".repeat(width + 2)).join("+") + "+";
    const headerRow =
      "|" +
      headers
        .map((header, i) => ` ${header.padEnd(colWidths[i] || 0)} `)
        .join("|") +
      "|";

    const dataRows = rows.map(
      (row) =>
        "|" +
        row
          .map((cell, i) => ` ${cell.toString().padEnd(colWidths[i] || 0)} `)
          .join("|") +
        "|"
    );

    return [separator, headerRow, separator, ...dataRows, separator].join("\n");
  }
}
