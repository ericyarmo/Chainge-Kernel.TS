# Kernel (TypeScript)

Cryptographic receipts for portable, verifiable memory.

## What It Is

A receipt is a signed attestation:

```typescript
interface Receipt {
  author: Uint8Array;    // Ed25519 public key (32 bytes)
  schema: string;        // Payload type identifier (≤256 bytes)
  refs: Uint8Array[];    // Links to other receipts (sorted, ≤128)
  payload: Uint8Array;   // Opaque content (≤64KB)
  signature: Uint8Array; // Ed25519 signature (64 bytes)
}
```

Properties:
- **Signed** - Cryptographic proof of authorship
- **Immutable** - Content-addressed, can't be changed
- **Linkable** - Refs create DAGs (chains, merges, witnesses)
- **Portable** - Verify anywhere, no network required

## Install

```bash
npm install @chainge/kernel
```

## Usage

```typescript
import {
  createReceipt,
  validateReceipt,
  encodeReceipt,
  getPublicKey,
  sign,
  verify,
  computeReceiptIdHex,
  computeCid,
  hexToBytes,
  bytesToHex,
} from '@chainge/kernel';

// Create keypair (32-byte seed)
const privateKey = new Uint8Array(32); // your seed
crypto.getRandomValues(privateKey);
const publicKey = getPublicKey(privateKey);

// Create receipt
const receipt = createReceipt(
  privateKey,
  'example/v1',
  [],  // refs
  new TextEncoder().encode('hello')
);

// Encode to bytes
const receiptBytes = encodeReceipt(receipt);

// Validate (decode + verify signature)
const decoded = validateReceipt(receiptBytes);

// Get IDs
const receiptId = computeReceiptIdHex(receiptBytes);  // 32-byte hash as hex
const cid = computeCid(receiptBytes);                  // IPFS CIDv1
```

## 5 Core Operations

| Operation | Description |
|-----------|-------------|
| `encodeContent` | Encode 4 fields (no signature) to CBOR |
| `encodeReceipt` | Encode 5 fields (with signature) to CBOR |
| `sign` | Ed25519 sign with domain separation |
| `verify` | Ed25519 verify with domain separation |
| `computeReceiptId` | SHA-256 hash with domain separation |

## Encoding

DAG-CBOR with deterministic key ordering:
- Keys: `refs` < `author` < `schema` < `payload` < `signature`
- Refs sorted lexicographically, no duplicates

Domain separation:
- Signing: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- Receipt ID: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Test Vectors

`test/golden_vectors.json` contains 10 vectors. Any implementation producing identical outputs is compatible.

```bash
npm test
```

## Other Implementations

| Language | Repository |
|----------|------------|
| Rust | [github.com/ericyarmo/Chainge-Kernel](https://github.com/ericyarmo/Chainge-Kernel) |
| Swift | [github.com/ericyarmo/ChaingeKernelSwift](https://github.com/ericyarmo/ChaingeKernelSwift) |
| Go | [github.com/ericyarmo/ChaingeKernelGo](https://github.com/ericyarmo/ChaingeKernelGo) |
| Kotlin | [github.com/ericyarmo/ChaingeKernelKotlin](https://github.com/ericyarmo/ChaingeKernelKotlin) |
| Java | [github.com/ericyarmo/ChaingeKernelJava](https://github.com/ericyarmo/ChaingeKernelJava) |
| Python | [github.com/ericyarmo/ChaingeKernelPy](https://github.com/ericyarmo/ChaingeKernelPy) |
| C# | [github.com/ericyarmo/ChaingeKernelCSharp](https://github.com/ericyarmo/ChaingeKernelCSharp) |
| JavaScript | [github.com/ericyarmo/ChaingeKernelJS](https://github.com/ericyarmo/ChaingeKernelJS) |
| R | [github.com/ericyarmo/ChaingeKernelR](https://github.com/ericyarmo/ChaingeKernelR) |

## License

MIT

## Contact

chaingestl@gmail.com
