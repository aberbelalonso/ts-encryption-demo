import { BaseRSAAlgorithm } from "./rsa-base";

/**
 * Pure RSA implementation using Node.js built-in crypto
 * This is raw RSA without hybrid encryption - limited to small data sizes
 * Educational comparison to show RSA limitations vs hybrid approaches
 */
export class RSAPureAlgorithm extends BaseRSAAlgorithm {
  public readonly name = "RSA-2048-Pure";
}
