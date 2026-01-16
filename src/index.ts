/**
 * Chainge Kernel for TypeScript
 *
 * The Chainge Kernel - cryptographic receipts for verifiable computation.
 *
 * A receipt is an immutable, signed attestation with four semantic fields:
 * - Author: Who created this (Ed25519 public key)
 * - Schema: How to interpret the payload (URI string)
 * - Refs: Causal references to other receipts (content-addressed)
 * - Payload: The actual content (opaque bytes)
 *
 * Receipts form a DAG (Directed Acyclic Graph) enabling:
 * - Tamper-proof audit trails
 * - Causal ordering of events
 * - Cross-platform verification
 * - Content-addressed storage (IPFS-compatible)
 *
 * @packageDocumentation
 */

// Core types
export { Receipt } from './receipt';
export { Keypair, Author, Signature, ReceiptId } from './crypto';

// Errors
export {
  KernelError,
  SchemaTooLongError,
  SchemaNotAsciiError,
  TooManyRefsError,
  RefsDuplicateError,
  RefsNotSortedError,
  PayloadTooLargeError,
  InvalidSignatureError,
  InvalidPublicKeyError,
  MalformedReceiptError,
  DecodingError,
} from './errors';

// Constants
export {
  SIGN_DOMAIN,
  ID_DOMAIN,
  MAX_SCHEMA_LEN,
  MAX_REFS,
  MAX_PAYLOAD_LEN,
  KERNEL_VERSION,
} from './constants';

// Utilities (for advanced use)
export { hexToBytes, bytesToHex, sha256, hashToCid } from './crypto';
export { canonicalContent, canonicalReceipt, signMessage, decodeReceipt } from './cbor';
