# Chainge Kernel for TypeScript

[![npm version](https://img.shields.io/npm/v/@chainge/kernel.svg)](https://www.npmjs.com/package/@chainge/kernel)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3+-blue.svg)](https://www.typescriptlang.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

The official TypeScript implementation of the Chainge Kernel - a cryptographic primitive for creating tamper-proof, content-addressed receipts.

## Overview

The Chainge Kernel provides a universal format for **cryptographic receipts** - signed attestations that form an auditable, content-addressed DAG (Directed Acyclic Graph). Each receipt contains:

| Field | Description |
|-------|-------------|
| **Author** | Ed25519 public key (32 bytes) - who signed this |
| **Schema** | URI string (ASCII, max 256 bytes) - how to interpret the payload |
| **Refs** | Array of receipt IDs - causal references to other receipts |
| **Payload** | Opaque bytes (max 64KB) - the actual content |
| **Signature** | Ed25519 signature (64 bytes) - cryptographic proof |

## Features

- **Deterministic** - Same inputs always produce identical outputs across all implementations
- **Content-addressed** - Receipt IDs are SHA-256 hashes with domain separation
- **IPFS-compatible** - CIDv1 generation for decentralized storage
- **Canonical encoding** - DAG-CBOR with deterministic key ordering
- **Cross-platform** - Byte-for-byte compatible with Rust, Swift, Go, Kotlin, and Java implementations
- **TypeScript-first** - Full type definitions included

## Installation

```bash
npm install @chainge/kernel
# or
yarn add @chainge/kernel
# or
pnpm add @chainge/kernel
```

## Quick Start

```typescript
import { Receipt, Keypair, ReceiptId } from '@chainge/kernel';

// Create a keypair (random or from seed)
const keypair = Keypair.generate();
// const keypair = Keypair.fromSeed(your32ByteSeed);

// Create a receipt
const receipt = Receipt.create(
  keypair,
  'example.attestation/v1',
  [],  // References to other receipts
  new TextEncoder().encode('Hello, World!')
);

// Get the receipt ID (content-addressed hash)
const receiptId = receipt.id();
console.log('Receipt ID:', receiptId.hex);

// Get CID for IPFS
console.log('CID:', receipt.cid());

// Verify the signature
receipt.verifySync();  // throws if invalid

// Serialize to bytes
const bytes = receipt.toBytes();

// Deserialize and verify
const decoded = Receipt.fromBytes(bytes);
```

## API Reference

### `Keypair`

Ed25519 keypair for signing receipts.

```typescript
// Generate random keypair
const keypair = Keypair.generate();

// Create from 32-byte seed (deterministic)
const keypair = Keypair.fromSeed(seedBytes);

// Get the public key
const author: Author = keypair.author;

// Sign a message
const signature = keypair.sign(message);
const signature = await keypair.signAsync(message);  // async version
```

### `Receipt`

Immutable, signed attestation.

```typescript
// Create and sign (sync)
const receipt = Receipt.create(keypair, schema, refs, payload);

// Create and sign (async)
const receipt = await Receipt.createAsync(keypair, schema, refs, payload);

// Properties
receipt.author      // Author (public key)
receipt.schema      // string
receipt.refs        // readonly ReceiptId[] (sorted)
receipt.payload     // Uint8Array
receipt.signature   // Signature

// Methods
receipt.id()        // ReceiptId - content-addressed hash
receipt.cid()       // string - CIDv1 for IPFS
receipt.verify()    // Promise<void> - async verify
receipt.verifySync()// void - sync verify (throws if invalid)
receipt.toBytes()   // Uint8Array - canonical CBOR encoding

// Decode (validates signature)
const receipt = Receipt.fromBytes(bytes);
```

### `ReceiptId`

32-byte content-addressed identifier.

```typescript
const id = new ReceiptId(bytes);
const id = ReceiptId.fromHex('abcd...');
id.hex              // hex string
id.bytes            // Uint8Array
ReceiptId.zero      // all zeros
id.equals(other)    // boolean
id.compare(other)   // -1, 0, or 1
```

### `Author`

32-byte Ed25519 public key.

```typescript
const author = new Author(bytes);
const author = Author.fromHex('abcd...');
author.hex          // hex string
author.bytes        // Uint8Array
await author.verify(message, signature);
author.verifySync(message, signature);
```

## Error Types

```typescript
import {
  KernelError,        // Base error class
  SchemaTooLongError, // Schema exceeds 256 bytes
  SchemaNotAsciiError,// Schema contains non-ASCII
  TooManyRefsError,   // More than 128 refs
  RefsDuplicateError, // Duplicate ref IDs
  RefsNotSortedError, // Refs not in canonical order (decode)
  PayloadTooLargeError,// Payload exceeds 64KB
  InvalidSignatureError,// Signature verification failed
  InvalidPublicKeyError,// Malformed public key
  MalformedReceiptError,// CBOR structure invalid
  DecodingError,      // CBOR parsing failed
} from '@chainge/kernel';
```

## Canonical Format

Receipts use DAG-CBOR encoding with deterministic key ordering:

```
Receipt = {
    "refs": [bytes],      // Sorted array of 32-byte IDs
    "author": bytes,      // 32-byte public key
    "schema": text,       // ASCII string
    "payload": bytes,     // Opaque data
    "signature": bytes    // 64-byte Ed25519 signature
}
```

Keys are ordered by their CBOR-encoded byte representation (RFC 8949).

### Domain Separation

- **Signing**: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- **Receipt ID**: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Cross-Platform Compatibility

This implementation passes the official Chainge Kernel golden vector test suite, ensuring byte-for-byte compatibility with:

- [Chainge-Kernel.Swift](https://github.com/ericyarmo/Chainge-Kernel.Swift) - Swift/iOS/macOS
- [Chainge-Kernel.Rust](https://github.com/chainge/kernel-rust) - Rust
- [Chainge-Kernel.Go](https://github.com/chainge/kernel-go) - Go
- [Chainge-Kernel.Kotlin](https://github.com/chainge/kernel-kotlin) - Kotlin/Android
- [Chainge-Kernel.Java](https://github.com/chainge/kernel-java) - Java

## Use Cases

- **Supply Chain** - Track goods with signed attestations at each handoff
- **IoT Sensors** - Tamper-proof sensor readings with causal ordering
- **Digital Signatures** - Countersigning, multi-party agreements
- **Audit Logs** - Immutable, verifiable event sequences
- **Decentralized Identity** - Self-sovereign credential issuance

## Requirements

- Node.js 18+
- TypeScript 5.3+ (for development)

## Running Tests

```bash
npm test
```

The test suite includes:
- Unit tests for all public APIs
- Golden vector tests (10 vectors) for cross-platform compatibility

## Building

```bash
npm run build
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

**Part of the Chainge Kernel family** - Universal cryptographic receipts for every platform.
