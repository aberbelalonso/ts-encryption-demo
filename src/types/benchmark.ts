/**
 * Types for performance benchmarking
 */

export interface BenchmarkResult {
  algorithm: string;
  operation: "encrypt" | "decrypt" | "keygen";
  dataSize: number;
  iterations: number;
  avgTimeMs: number;
  minTimeMs: number;
  maxTimeMs: number;
  opsPerSecond: number;
  timestamp: Date;
}

export interface BenchmarkConfig {
  algorithms: string[];
  dataSizes: number[];
  iterations: number;
  warmupRuns: number;
}
