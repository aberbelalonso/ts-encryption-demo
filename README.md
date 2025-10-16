# TypeScript Encryption Training Demo

A modern TypeScript project demonstrating state-of-the-art encryption algorithms using **Node.js built-in crypto** only. Perfect for educational and training purposes.

## 🔐 Features

- **Six Modern Encryption Algorithms**:

  - **AES-256-GCM** (Advanced Encryption Standard with authentication)
  - **ChaCha20-Poly1305** (Modern authenticated encryption)
  - **RSA-2048-OAEP** (Asymmetric encryption with OAEP padding)
  - **ECC-P256-ECIES** (Elliptic Curve Integrated Encryption)
  - **X25519-ECDH-AES256** (Modern ECDH key exchange + AES)
  - **Ed25519-Signature** (Fast digital signatures)

- **Zero External Dependencies**: Uses only Node.js built-in `crypto` module
- **Performance Benchmarking**: Comprehensive performance testing with meaningful data sizes
- **Educational Examples**: Interactive training demonstrations
- **Complete Testing**: 44 unit tests covering all algorithms
- **Modern TypeScript**: Latest TypeScript 5.9 with strict configuration

## 🚀 Quick Start

### Prerequisites

- Node.js 18+ (for built-in Web Crypto API support)
- npm or yarn

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd ts-encryption-demo

# Install dependencies (dev-only: TypeScript, Jest, ESLint)
npm install

# Build the project
npm run build
```

### Running the Training Demo

```bash
# Interactive encryption demonstration
npm run demo
```

### Running Performance Benchmarks

```bash
# Compare algorithm performance
npm run benchmark
```

## 📁 Project Structure

```
src/
├── algorithms/              # Six encryption algorithm implementations
│   ├── aes.ts              # AES-256-GCM (symmetric encryption)
│   ├── chacha20.ts         # ChaCha20-Poly1305 (symmetric encryption)
│   ├── rsa.ts              # RSA-2048-OAEP (asymmetric encryption)
│   ├── p256.ts             # ECC-P256-ECIES (elliptic curve encryption)
│   ├── x25519.ts           # X25519-ECDH-AES256 (key exchange + encryption)
│   └── ed25519.ts          # Ed25519 (digital signatures)
├── benchmarks/             # Custom performance testing system
│   ├── encryption-benchmark.ts  # Benchmark engine with hrtime precision
│   └── runner.ts           # Comprehensive benchmark runner
├── demos/                  # Interactive training demonstrations
│   └── training-demo.ts    # Educational examples and comparisons
├── types/                  # Domain-organized TypeScript definitions
│   ├── algorithm.ts        # Core algorithm interfaces
│   ├── benchmark.ts        # Benchmarking types
│   └── types.ts           # Common type definitions
└── __tests__/             # Comprehensive test suite (44 tests)
    ├── aes.test.ts        # AES-256-GCM tests
    ├── chacha20.test.ts   # ChaCha20-Poly1305 tests
    ├── rsa.test.ts        # RSA-2048-OAEP tests
    ├── p256.test.ts       # ECC-P256-ECIES tests
    ├── x25519.test.ts     # X25519-ECDH-AES256 tests
    └── ed25519.test.ts    # Ed25519 signature tests
```

## 🔧 Available Scripts

- `npm run build` - Compile TypeScript to JavaScript
- `npm run dev` - Run development version with ts-node
- `npm run test` - Run unit tests
- `npm run test:watch` - Run tests in watch mode
- `npm run benchmark` - Run performance benchmarks
- `npm run demo` - Run interactive training demo
- `npm run lint` - Run ESLint
- `npm run lint:fix` - Fix ESLint issues automatically
- `npm run clean` - Remove build artifacts

## 📚 Algorithm Overview

### Symmetric Encryption (Fast, bulk data)

#### AES-256-GCM

- **Use Case**: Industry standard with built-in authentication
- **Key Size**: 256 bits
- **Authentication**: Galois/Counter Mode (GCM) with 128-bit auth tag
- **Performance**: Hardware-accelerated on modern CPUs
- **Security**: NIST approved, quantum-resistant

#### ChaCha20-Poly1305

- **Use Case**: Modern alternative to AES, software-optimized
- **Key Size**: 256 bits (ChaCha20) + 256 bits (Poly1305)
- **Authentication**: Built-in with Poly1305 MAC
- **Performance**: Excellent on CPUs without AES-NI
- **Security**: Used in TLS 1.3, Google's preference

### Asymmetric Encryption (Slow, key exchange)

#### RSA-2048-OAEP

- **Use Case**: Legacy compatibility, small data encryption
- **Key Size**: 2048 bits
- **Padding**: OAEP with SHA-256 (prevents padding oracle attacks)
- **Limitations**: ~214 bytes maximum plaintext (base64: ~190 bytes)
- **Performance**: Very slow, 10-100x slower than ECC

#### ECC-P256-ECIES

- **Use Case**: Modern asymmetric encryption with smaller keys
- **Curve**: secp256r1 (P-256, NIST standard)
- **Key Size**: 256 bits (equivalent to RSA-3072 security)
- **Scheme**: ECIES with AES-256-GCM + HKDF-SHA256
- **Performance**: Much faster than RSA with equivalent security

### Modern Cryptography

#### X25519-ECDH-AES256

- **Use Case**: State-of-the-art key exchange + symmetric encryption
- **Curve**: Curve25519 (Montgomery curve, fastest ECDH)
- **Key Size**: 255 bits (equivalent to RSA-3072 security)
- **Scheme**: ECDH key agreement + AES-256-GCM data encryption
- **Performance**: Fastest asymmetric encryption, highly optimized

#### Ed25519-Signature

- **Use Case**: Ultra-fast digital signatures and authentication
- **Curve**: Edwards25519 (twisted Edwards curve)
- **Key Size**: 255 bits, 32-byte public keys, 64-byte signatures
- **Performance**: 10-100x faster than RSA signatures
- **Security**: Immune to timing attacks, very robust

## 💡 Usage Examples

### Basic Encryption/Decryption

```typescript
import { AESAlgorithm } from "./src/algorithms/aes";

const aes = new AESAlgorithm();

// Generate a key
const key = await aes.generateKey();

// Encrypt data
const result = await aes.encrypt("Hello, World!", key);
console.log("Encrypted:", result.encrypted);
console.log("Auth Tag:", result.metadata?.authTag);

// Decrypt data (with authentication verification)
const decrypted = await aes.decrypt(result.encrypted, key);
console.log("Decrypted:", decrypted.decrypted);
console.log("Authenticated:", decrypted.metadata?.authenticated);
```

### Digital Signatures

```typescript
import { Ed25519Algorithm } from "./src/algorithms/ed25519";

const ed25519 = new Ed25519Algorithm();

// Generate key pair
const keyPair = await ed25519.generateKey();

// Sign message
const signature = await ed25519.encrypt("Hello, World!", keyPair);
console.log("Signature:", signature.encrypted);

// Verify signature
const verification = await ed25519.decrypt(signature.encrypted, keyPair);
console.log("Message:", verification.decrypted);
console.log("Valid:", verification.metadata?.signatureValid);
```

### Performance Benchmarking

```typescript
import { EncryptionBenchmark } from "./src/benchmarks/encryption-benchmark";

const benchmark = new EncryptionBenchmark();

// Configure benchmark with meaningful data sizes
const config = {
  algorithms: ["AES-256-GCM", "ChaCha20-Poly1305", "X25519-ECDH-AES256"],
  dataSizes: [140, 10000, 100000, 1000000], // 140B to 1MB
  iterations: 50,
  warmupRuns: 5,
};

const results = await benchmark.benchmarkEncryption(config);
console.log(benchmark.formatResults(results));
```

## 🎓 Training Session Guide

### Session 1: Modern Symmetric Encryption

1. Run the interactive demo: `npm run demo`
2. Compare AES-256-GCM vs ChaCha20-Poly1305
3. Understand authenticated encryption (GCM/Poly1305)
4. Explore the Node.js crypto module usage

### Session 2: Elliptic Curve Cryptography

1. Compare P-256 vs Curve25519 performance
2. Understand ECDH key exchange (X25519)
3. Learn digital signatures (Ed25519)
4. See why ECC is replacing RSA

### Session 3: Performance & Scalability

1. Run comprehensive benchmarks: `npm run benchmark`
2. Analyze performance scaling across data sizes (140B to 1MB)
3. Compare symmetric vs asymmetric trade-offs
4. Understand hybrid cryptosystem benefits

### Session 4: Security Architecture

1. Review authentication vs encryption
2. Learn proper key derivation and management
3. Understand modern cryptographic primitives
4. Discuss post-quantum cryptography considerations

## 🔒 Security Considerations

- **Authenticated Encryption**: All symmetric algorithms use authenticated modes (GCM/Poly1305)
- **Secure Random Generation**: Uses Node.js `crypto.randomBytes()` and `crypto.getRandomValues()`
- **Key Management**: All keys are ephemeral, never hardcoded or stored
- **Modern Standards**: 256-bit keys, OAEP padding, HKDF key derivation
- **Constant-Time Operations**: Node.js crypto uses timing-attack-resistant implementations
- **No External Dependencies**: Eliminates supply chain attack surface

## 🧪 Testing

Run the comprehensive test suite (44 tests):

```bash
npm test
```

Tests cover:

- ✅ **Encryption/Decryption**: Round-trip data integrity for all 6 algorithms
- ✅ **Key Generation**: Proper key format and randomness validation
- ✅ **Authentication**: GCM/Poly1305 tag verification and tamper detection
- ✅ **Digital Signatures**: Ed25519 sign/verify operations
- ✅ **Error Handling**: Invalid keys, corrupted data, size limits
- ✅ **Binary Data**: Handles arbitrary byte arrays, not just text
- ✅ **Cross-Algorithm**: Ensures keys from one algorithm don't work with others

## 📈 Performance Expectations

Typical performance on modern hardware (operations per second @ 140 bytes):

| Algorithm          | Encryption | Decryption | Key Generation | Notes                   |
| ------------------ | ---------- | ---------- | -------------- | ----------------------- |
| AES-256-GCM        | ~23,000    | ~34,000    | ~450           | Hardware accelerated    |
| ChaCha20-Poly1305  | ~25,000    | ~40,000    | ~500           | Software optimized      |
| RSA-2048-OAEP      | ~8,700     | ~700       | ~25            | Legacy, size limited    |
| ECC-P256-ECIES     | ~1,750     | ~2,970     | ~230           | Standard NIST curve     |
| X25519-ECDH-AES256 | ~3,020     | ~3,890     | ~260           | Modern, fastest ECC     |
| Ed25519-Signature  | ~6,320     | ~verify    | ~450           | Digital signatures only |

**Performance scales inversely with data size**. At 1MB, symmetric algorithms drop to ~200 ops/sec, while asymmetric performance depends on hybrid encryption efficiency.

_Benchmarks run on Node.js with hardware crypto acceleration where available._

## 🛠️ Development

### Adding New Algorithms

1. Implement the `AlgorithmImplementation` interface in `src/types/algorithm.ts`
2. Add comprehensive unit tests in `src/__tests__/`
3. Register in benchmark and demo scripts
4. Update documentation and performance tables

### Zero Dependencies Philosophy

This project intentionally uses **only Node.js built-in crypto**:

- ✅ **Security**: No external dependency vulnerabilities
- ✅ **Maintenance**: No dependency updates or breaking changes
- ✅ **Performance**: Direct access to optimized native implementations
- ✅ **Learning**: Understand the underlying crypto APIs directly

### Modern TypeScript Configuration

- **TypeScript 5.9**: Latest stable with all modern features
- **Strict Mode**: `strict: true`, `noImplicitAny: true`, `exactOptionalPropertyTypes: true`
- **Domain Types**: Organized by concern (`algorithm.ts`, `benchmark.ts`, `types.ts`)
- **Interface-Driven**: All algorithms implement common interfaces for consistency

## 📄 License

MIT License - see LICENSE file for details.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## 📚 Further Reading

**Standards & Specifications:**

- [NIST SP 800-38D - GCM Mode](https://csrc.nist.gov/publications/detail/sp/800-38d/final)
- [RFC 7539 - ChaCha20 and Poly1305](https://tools.ietf.org/html/rfc7539)
- [RFC 7748 - Elliptic Curves for Security (X25519/Ed25519)](https://tools.ietf.org/html/rfc7748)
- [RFC 8017 - PKCS #1 RSA Cryptography](https://tools.ietf.org/html/rfc8017)

**Modern Cryptography:**

- [A Few Thoughts on Cryptographic Engineering](https://blog.cryptographyengineering.com/)
- [Crypto 101 - Introductory Course on Cryptography](https://www.crypto101.io/)
- [The Cryptopals Crypto Challenges](https://cryptopals.com/)
- [Curve25519: High-speed Elliptic-curve Cryptography](https://cr.yp.to/ecdh.html)

**Node.js Crypto Documentation:**

- [Node.js Crypto Module](https://nodejs.org/api/crypto.html)
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)

---

Happy learning! 🔐✨
