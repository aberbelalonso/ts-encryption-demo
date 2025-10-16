import { BaseRSAAlgorithm } from "./rsa-base";

/**
 * RSA implementation using Node.js built-in crypto
 * Supports RSA-2048 with OAEP padding and SHA-256
 */
export class RSAAlgorithm extends BaseRSAAlgorithm {
  public readonly name = "RSA-2048-OAEP";
}
