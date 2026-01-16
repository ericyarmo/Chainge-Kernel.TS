/**
 * Cryptographic Primitives
 *
 * Ed25519 signing and SHA-256 hashing using @noble libraries.
 * Produces deterministic signatures compatible with ed25519-dalek.
 */

import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { sha256 as sha256Hash } from '@noble/hashes/sha256';
import { InvalidPublicKeyError, InvalidSignatureError } from './errors';
import { ID_DOMAIN } from './constants';

// Configure @noble/ed25519 to use sha512
ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

/**
 * Compute SHA-256 hash.
 */
export function sha256(data: Uint8Array): Uint8Array {
  return sha256Hash(data);
}

/**
 * Convert a SHA-256 hash to CIDv1 (dag-cbor, base32lower).
 *
 * Format: `b` + base32lower(0x01 || 0x71 || 0x12 || 0x20 || hash)
 */
export function hashToCid(hash: Uint8Array): string {
  const cidBytes = new Uint8Array(36);
  cidBytes[0] = 0x01; // CIDv1
  cidBytes[1] = 0x71; // dag-cbor codec
  cidBytes[2] = 0x12; // sha2-256 multihash
  cidBytes[3] = 0x20; // 32 bytes
  cidBytes.set(hash, 4);
  return 'b' + base32Encode(cidBytes);
}

// Base32 encoding (RFC 4648, lowercase, no padding)
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

function base32Encode(data: Uint8Array): string {
  let result = '';
  let buffer = 0;
  let bitsInBuffer = 0;

  for (const byte of data) {
    buffer = (buffer << 8) | byte;
    bitsInBuffer += 8;

    while (bitsInBuffer >= 5) {
      bitsInBuffer -= 5;
      const index = (buffer >> bitsInBuffer) & 0x1f;
      result += BASE32_ALPHABET[index];
    }
  }

  if (bitsInBuffer > 0) {
    const index = (buffer << (5 - bitsInBuffer)) & 0x1f;
    result += BASE32_ALPHABET[index];
  }

  return result;
}

/**
 * 32-byte Ed25519 public key (Author).
 */
export class Author {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== 32) {
      throw new InvalidPublicKeyError();
    }
    this.bytes = bytes;
  }

  static fromHex(hex: string): Author {
    return new Author(hexToBytes(hex));
  }

  get hex(): string {
    return bytesToHex(this.bytes);
  }

  /**
   * Verify a signature over a message.
   */
  async verify(message: Uint8Array, signature: Uint8Array): Promise<void> {
    if (signature.length !== 64) {
      throw new InvalidSignatureError();
    }

    const isValid = ed.verify(signature, message, this.bytes);
    if (!isValid) {
      throw new InvalidSignatureError();
    }
  }

  /**
   * Synchronous signature verification.
   */
  verifySync(message: Uint8Array, signature: Uint8Array): void {
    if (signature.length !== 64) {
      throw new InvalidSignatureError();
    }

    const isValid = ed.verify(signature, message, this.bytes);
    if (!isValid) {
      throw new InvalidSignatureError();
    }
  }

  equals(other: Author): boolean {
    return bytesEqual(this.bytes, other.bytes);
  }
}

/**
 * 64-byte Ed25519 signature.
 */
export class Signature {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== 64) {
      throw new InvalidSignatureError();
    }
    this.bytes = bytes;
  }

  static fromHex(hex: string): Signature {
    return new Signature(hexToBytes(hex));
  }

  get hex(): string {
    return bytesToHex(this.bytes);
  }

  equals(other: Signature): boolean {
    return bytesEqual(this.bytes, other.bytes);
  }
}

/**
 * Ed25519 keypair for signing receipts.
 *
 * Uses @noble/ed25519 which produces deterministic signatures
 * compatible with ed25519-dalek (Rust) and other implementations.
 */
export class Keypair {
  private readonly seed: Uint8Array;
  private readonly _publicKey: Uint8Array;

  private constructor(seed: Uint8Array, publicKey: Uint8Array) {
    this.seed = seed;
    this._publicKey = publicKey;
  }

  /**
   * Generate a new random keypair.
   */
  static generate(): Keypair {
    const seed = ed.utils.randomPrivateKey();
    const publicKey = ed.getPublicKey(seed);
    return new Keypair(seed, publicKey);
  }

  /**
   * Create from a 32-byte seed.
   *
   * This matches ed25519-dalek's `SigningKey::from_bytes` behavior.
   */
  static fromSeed(seed: Uint8Array): Keypair {
    if (seed.length !== 32) {
      throw new Error('Seed must be 32 bytes');
    }
    const publicKey = ed.getPublicKey(seed);
    return new Keypair(seed, publicKey);
  }

  /**
   * Get the public key (author).
   */
  get author(): Author {
    return new Author(this._publicKey);
  }

  /**
   * Sign a message using Ed25519.
   *
   * Produces deterministic signatures matching RFC 8032.
   */
  sign(message: Uint8Array): Signature {
    const sig = ed.sign(message, this.seed);
    return new Signature(sig);
  }

  /**
   * Async sign (for environments that require async crypto).
   */
  async signAsync(message: Uint8Array): Promise<Signature> {
    const sig = await ed.signAsync(message, this.seed);
    return new Signature(sig);
  }
}

/**
 * 32-byte receipt identifier.
 */
export class ReceiptId {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== 32) {
      throw new Error('ReceiptId must be 32 bytes');
    }
    this.bytes = bytes;
  }

  static fromHex(hex: string): ReceiptId {
    return new ReceiptId(hexToBytes(hex));
  }

  static get zero(): ReceiptId {
    return new ReceiptId(new Uint8Array(32));
  }

  get hex(): string {
    return bytesToHex(this.bytes);
  }

  equals(other: ReceiptId): boolean {
    return bytesEqual(this.bytes, other.bytes);
  }

  /**
   * Compare for sorting (lexicographic).
   */
  compare(other: ReceiptId): number {
    for (let i = 0; i < 32; i++) {
      if (this.bytes[i] < other.bytes[i]) return -1;
      if (this.bytes[i] > other.bytes[i]) return 1;
    }
    return 0;
  }
}

// Utility functions

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Compute receipt ID with domain separation.
 */
export function computeReceiptId(receiptBytes: Uint8Array): ReceiptId {
  const toHash = new Uint8Array(ID_DOMAIN.length + receiptBytes.length);
  toHash.set(ID_DOMAIN);
  toHash.set(receiptBytes, ID_DOMAIN.length);
  return new ReceiptId(sha256(toHash));
}
