/**
 * Receipt - Immutable, signed attestation
 *
 * A receipt is an immutable, signed attestation with 4 semantic fields:
 * - author: Who created this (Ed25519 public key)
 * - schema: How to interpret the payload (URI, ASCII only)
 * - refs: Causal references to other receipts (sorted, no duplicates)
 * - payload: The actual content (opaque bytes, ≤64KB)
 */

import {
  MAX_SCHEMA_LEN,
  MAX_REFS,
  MAX_PAYLOAD_LEN,
} from './constants';
import {
  SchemaTooLongError,
  SchemaNotAsciiError,
  TooManyRefsError,
  RefsDuplicateError,
  RefsNotSortedError,
  PayloadTooLargeError,
} from './errors';
import {
  canonicalContent,
  canonicalReceipt,
  signMessage,
  decodeReceipt,
} from './cbor';
import {
  Author,
  Signature,
  Keypair,
  ReceiptId,
  sha256,
  hashToCid,
  computeReceiptId,
  bytesEqual,
} from './crypto';

export interface ReceiptData {
  author: Author;
  schema: string;
  refs: ReceiptId[];
  payload: Uint8Array;
  signature: Signature;
}

/**
 * Receipt: immutable, signed attestation.
 */
export class Receipt {
  /** The author's public key (who signed this). */
  readonly author: Author;

  /** Schema URI (how to interpret the payload). ASCII only, max 256 bytes. */
  readonly schema: string;

  /** Causal references to other receipts (sorted, no duplicates). */
  readonly refs: readonly ReceiptId[];

  /** The payload (opaque to the kernel). Max 64KB. */
  readonly payload: Uint8Array;

  /** Ed25519 signature over canonical content with domain separation. */
  readonly signature: Signature;

  private constructor(data: ReceiptData) {
    this.author = data.author;
    this.schema = data.schema;
    this.refs = Object.freeze([...data.refs]);
    this.payload = data.payload;
    this.signature = data.signature;
  }

  /**
   * Create and sign a new receipt.
   *
   * Refs are automatically sorted. Duplicate refs are rejected.
   */
  static create(
    keypair: Keypair,
    schema: string,
    refs: ReceiptId[],
    payload: Uint8Array
  ): Receipt {
    // Validate schema
    const schemaBytes = new TextEncoder().encode(schema);
    if (schemaBytes.length > MAX_SCHEMA_LEN) {
      throw new SchemaTooLongError(schemaBytes.length);
    }
    if (!isAscii(schema)) {
      throw new SchemaNotAsciiError();
    }

    // Validate refs count
    if (refs.length > MAX_REFS) {
      throw new TooManyRefsError(refs.length);
    }

    // Normalize refs: sort and reject duplicates
    const sortedRefs = normalizeRefs(refs);

    // Validate payload
    if (payload.length > MAX_PAYLOAD_LEN) {
      throw new PayloadTooLargeError(payload.length);
    }

    const author = keypair.author;

    // Build canonical content and sign
    const contentBytes = canonicalContent(
      author.bytes,
      schema,
      sortedRefs.map((r) => r.bytes),
      payload
    );

    const signMsg = signMessage(contentBytes);
    const signature = keypair.sign(signMsg);

    return new Receipt({
      author,
      schema,
      refs: sortedRefs,
      payload,
      signature,
    });
  }

  /**
   * Async version of create (for environments requiring async crypto).
   */
  static async createAsync(
    keypair: Keypair,
    schema: string,
    refs: ReceiptId[],
    payload: Uint8Array
  ): Promise<Receipt> {
    // Validate schema
    const schemaBytes = new TextEncoder().encode(schema);
    if (schemaBytes.length > MAX_SCHEMA_LEN) {
      throw new SchemaTooLongError(schemaBytes.length);
    }
    if (!isAscii(schema)) {
      throw new SchemaNotAsciiError();
    }

    // Validate refs count
    if (refs.length > MAX_REFS) {
      throw new TooManyRefsError(refs.length);
    }

    // Normalize refs: sort and reject duplicates
    const sortedRefs = normalizeRefs(refs);

    // Validate payload
    if (payload.length > MAX_PAYLOAD_LEN) {
      throw new PayloadTooLargeError(payload.length);
    }

    const author = keypair.author;

    // Build canonical content and sign
    const contentBytes = canonicalContent(
      author.bytes,
      schema,
      sortedRefs.map((r) => r.bytes),
      payload
    );

    const signMsg = signMessage(contentBytes);
    const signature = await keypair.signAsync(signMsg);

    return new Receipt({
      author,
      schema,
      refs: sortedRefs,
      payload,
      signature,
    });
  }

  /**
   * Decode from canonical CBOR bytes.
   *
   * Validates signature and refs ordering.
   */
  static fromBytes(bytes: Uint8Array): Receipt {
    const decoded = decodeReceipt(bytes);

    // Validate schema is ASCII
    if (!isAscii(decoded.schema)) {
      throw new SchemaNotAsciiError();
    }

    // Convert refs
    const refs = decoded.refs.map((r) => new ReceiptId(r));

    // Validate refs are sorted and unique
    validateRefsSorted(refs);

    const receipt = new Receipt({
      author: new Author(decoded.author),
      schema: decoded.schema,
      refs,
      payload: decoded.payload,
      signature: new Signature(decoded.signature),
    });

    // Verify signature on decode
    receipt.verifySync();

    return receipt;
  }

  /**
   * Compute the receipt ID (content-addressed SHA-256 hash with domain separation).
   */
  id(): ReceiptId {
    return computeReceiptId(this.toBytes());
  }

  /**
   * Compute the CIDv1 for IPFS interoperability.
   */
  cid(): string {
    const receiptBytes = this.toBytes();
    const hash = sha256(receiptBytes);
    return hashToCid(hash);
  }

  /**
   * Verify the signature with domain separation.
   */
  async verify(): Promise<void> {
    const contentBytes = canonicalContent(
      this.author.bytes,
      this.schema,
      this.refs.map((r) => r.bytes),
      this.payload
    );
    const signMsg = signMessage(contentBytes);
    await this.author.verify(signMsg, this.signature.bytes);
  }

  /**
   * Synchronous signature verification.
   */
  verifySync(): void {
    const contentBytes = canonicalContent(
      this.author.bytes,
      this.schema,
      this.refs.map((r) => r.bytes),
      this.payload
    );
    const signMsg = signMessage(contentBytes);
    this.author.verifySync(signMsg, this.signature.bytes);
  }

  /**
   * Encode to canonical CBOR bytes.
   */
  toBytes(): Uint8Array {
    return canonicalReceipt(
      this.author.bytes,
      this.schema,
      this.refs.map((r) => r.bytes),
      this.payload,
      this.signature.bytes
    );
  }

  /**
   * Check if this receipt references another.
   */
  references(receiptId: ReceiptId): boolean {
    return this.refs.some((r) => r.equals(receiptId));
  }

  /**
   * Check equality with another receipt.
   */
  equals(other: Receipt): boolean {
    return this.id().equals(other.id());
  }
}

// Helper functions

function isAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 127) {
      return false;
    }
  }
  return true;
}

function normalizeRefs(refs: ReceiptId[]): ReceiptId[] {
  if (refs.length <= 1) {
    return refs;
  }

  const sorted = [...refs].sort((a, b) => a.compare(b));

  // Check for duplicates (adjacent after sort)
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i].equals(sorted[i - 1])) {
      throw new RefsDuplicateError();
    }
  }

  return sorted;
}

function validateRefsSorted(refs: ReceiptId[]): void {
  if (refs.length <= 1) {
    return;
  }

  for (let i = 1; i < refs.length; i++) {
    const cmp = refs[i].compare(refs[i - 1]);
    if (cmp < 0) {
      throw new RefsNotSortedError();
    } else if (cmp === 0) {
      throw new RefsDuplicateError();
    }
  }
}
