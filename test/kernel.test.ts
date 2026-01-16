import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'fs';
import { join } from 'path';
import {
  Receipt,
  Keypair,
  ReceiptId,
  Author,
  hexToBytes,
  bytesToHex,
  sha256,
  SIGN_DOMAIN,
  ID_DOMAIN,
  MAX_SCHEMA_LEN,
  MAX_REFS,
  MAX_PAYLOAD_LEN,
  SchemaTooLongError,
  SchemaNotAsciiError,
  TooManyRefsError,
  RefsDuplicateError,
  PayloadTooLargeError,
  canonicalContent,
  signMessage,
} from '../src';

// Base32 encoding for CID tests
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

describe('ChaingeKernel', () => {
  describe('Basic Receipt Tests', () => {
    it('should create and verify a receipt', () => {
      const keypair = Keypair.generate();
      const receipt = Receipt.create(
        keypair,
        'test/v1',
        [],
        new TextEncoder().encode('hello')
      );

      expect(() => receipt.verifySync()).not.toThrow();
      expect(receipt.author.equals(keypair.author)).toBe(true);
      expect(receipt.schema).toBe('test/v1');
      expect(receipt.refs.length).toBe(0);
      expect(new TextDecoder().decode(receipt.payload)).toBe('hello');
    });

    it('should produce deterministic IDs', () => {
      const seed = new Uint8Array(32).fill(0x42);
      const keypair = Keypair.fromSeed(seed);
      const receipt = Receipt.create(
        keypair,
        'test/v1',
        [],
        new TextEncoder().encode('hello')
      );

      const id1 = receipt.id();
      const id2 = receipt.id();
      expect(id1.equals(id2)).toBe(true);
    });

    it('should roundtrip encode/decode', () => {
      const keypair = Keypair.generate();
      const ref = new ReceiptId(new Uint8Array(32).fill(0xab));
      const original = Receipt.create(
        keypair,
        'test/v1',
        [ref],
        new TextEncoder().encode('hello world')
      );

      const bytes = original.toBytes();
      const decoded = Receipt.fromBytes(bytes);

      expect(original.id().equals(decoded.id())).toBe(true);
      expect(original.author.equals(decoded.author)).toBe(true);
      expect(original.schema).toBe(decoded.schema);
      expect(original.refs.length).toBe(decoded.refs.length);
      expect(bytesToHex(original.payload)).toBe(bytesToHex(decoded.payload));
    });

    it('should auto-sort refs', () => {
      const keypair = Keypair.generate();
      const ref1 = new ReceiptId(new Uint8Array(32).fill(0xaa));
      const ref2 = new ReceiptId(new Uint8Array(32).fill(0xbb));

      // Wrong order - should be auto-sorted
      const receipt = Receipt.create(
        keypair,
        'test/v1',
        [ref2, ref1],
        new TextEncoder().encode('payload')
      );

      // Verify refs are now sorted
      expect(receipt.refs[0].equals(ref1)).toBe(true);
      expect(receipt.refs[1].equals(ref2)).toBe(true);
    });

    it('should reject duplicate refs', () => {
      const keypair = Keypair.generate();
      const ref1 = new ReceiptId(new Uint8Array(32).fill(0xaa));

      expect(() =>
        Receipt.create(
          keypair,
          'test/v1',
          [ref1, ref1],
          new TextEncoder().encode('payload')
        )
      ).toThrow(RefsDuplicateError);
    });

    it('should reject non-ASCII schema', () => {
      const keypair = Keypair.generate();

      // ASCII schema should work
      expect(() =>
        Receipt.create(keypair, 'test/v1', [], new TextEncoder().encode('hello'))
      ).not.toThrow();

      // Non-ASCII schema must be rejected
      expect(() =>
        Receipt.create(
          keypair,
          'test/v1/😀',
          [],
          new TextEncoder().encode('hello')
        )
      ).toThrow(SchemaNotAsciiError);
    });

    it('should reject schema too long', () => {
      const keypair = Keypair.generate();
      const longSchema = 'x'.repeat(MAX_SCHEMA_LEN + 1);

      expect(() =>
        Receipt.create(keypair, longSchema, [], new Uint8Array())
      ).toThrow(SchemaTooLongError);
    });

    it('should reject too many refs', () => {
      const keypair = Keypair.generate();
      const refs = Array.from({ length: MAX_REFS + 1 }, (_, i) =>
        new ReceiptId(new Uint8Array(32).fill(i % 256))
      );

      expect(() =>
        Receipt.create(keypair, 'test/v1', refs, new Uint8Array())
      ).toThrow(TooManyRefsError);
    });

    it('should reject payload too large', () => {
      const keypair = Keypair.generate();
      const payload = new Uint8Array(MAX_PAYLOAD_LEN + 1);

      expect(() =>
        Receipt.create(keypair, 'test/v1', [], payload)
      ).toThrow(PayloadTooLargeError);
    });

    it('should generate valid CID format', () => {
      const seed = new Uint8Array(32).fill(0x42);
      const keypair = Keypair.fromSeed(seed);
      const receipt = Receipt.create(
        keypair,
        'test/v1',
        [],
        new TextEncoder().encode('hello')
      );

      const cid = receipt.cid();

      // CID should start with 'b' (base32 multibase prefix)
      expect(cid.startsWith('b')).toBe(true);
      // Should be lowercase
      expect(cid).toBe(cid.toLowerCase());
    });

    it('should have correct domain prefixes', () => {
      expect(new TextDecoder().decode(SIGN_DOMAIN)).toBe('chainge/receipt-sig/v1');
      expect(SIGN_DOMAIN.length).toBe(22);

      expect(new TextDecoder().decode(ID_DOMAIN)).toBe('chainge/receipt-id/v1');
      expect(ID_DOMAIN.length).toBe(21);
    });
  });

  describe('Hex Encoding', () => {
    it('should roundtrip hex encoding', () => {
      const original = new Uint8Array([0x00, 0x01, 0x0f, 0x10, 0xff]);
      const hex = bytesToHex(original);
      expect(hex).toBe('00010f10ff');

      const decoded = hexToBytes(hex);
      expect(bytesToHex(decoded)).toBe(bytesToHex(original));
    });
  });

  describe('Base32 Encoding', () => {
    it('should match RFC 4648 test vectors', () => {
      // Test vectors from RFC 4648 (lowercase, no padding)
      expect(base32Encode(new Uint8Array())).toBe('');
      expect(base32Encode(new TextEncoder().encode('f'))).toBe('my');
      expect(base32Encode(new TextEncoder().encode('fo'))).toBe('mzxq');
      expect(base32Encode(new TextEncoder().encode('foo'))).toBe('mzxw6');
      expect(base32Encode(new TextEncoder().encode('foob'))).toBe('mzxw6yq');
      expect(base32Encode(new TextEncoder().encode('fooba'))).toBe('mzxw6ytb');
      expect(base32Encode(new TextEncoder().encode('foobar'))).toBe('mzxw6ytboi');
    });
  });
});

// Golden Vector Tests
describe('Golden Vector Tests', () => {
  interface GoldenVector {
    name: string;
    description: string;
    author_seed: string;
    author_pk: string;
    schema: string;
    refs: string[];
    payload: string;
    content_bytes: string;
    signed_message: string;
    signature: string;
    receipt_bytes: string;
    receipt_id: string;
    cid: string;
  }

  interface VectorFile {
    version: string;
    description: string;
    domain_sign: string;
    domain_id: string;
    vectors: GoldenVector[];
  }

  let vectors: GoldenVector[] = [];

  beforeAll(() => {
    const vectorPath = join(__dirname, 'golden_vectors.json');
    const data = readFileSync(vectorPath, 'utf-8');
    const file: VectorFile = JSON.parse(data);
    vectors = file.vectors;
  });

  it('should have 10 vectors', () => {
    expect(vectors.length).toBe(10);
  });

  it('should pass all golden vectors', () => {
    for (const v of vectors) {
      // Parse inputs
      const seed = hexToBytes(v.author_seed);
      const keypair = Keypair.fromSeed(seed);

      // Verify author matches
      expect(keypair.author.hex).toBe(v.author_pk);

      // Parse refs
      const refs = v.refs.map((hex) => ReceiptId.fromHex(hex));

      // Parse payload
      const payload = hexToBytes(v.payload);

      // Test canonical content
      const contentBytes = canonicalContent(
        keypair.author.bytes,
        v.schema,
        refs.map((r) => r.bytes),
        payload
      );
      expect(bytesToHex(contentBytes)).toBe(v.content_bytes);

      // Test signed message
      const signMsg = signMessage(contentBytes);
      expect(bytesToHex(signMsg)).toBe(v.signed_message);

      // Create receipt
      const receipt = Receipt.create(keypair, v.schema, refs, payload);

      // Test signature
      expect(receipt.signature.hex).toBe(v.signature);

      // Test receipt bytes
      expect(bytesToHex(receipt.toBytes())).toBe(v.receipt_bytes);

      // Test receipt ID
      expect(receipt.id().hex).toBe(v.receipt_id);

      // Test CID
      expect(receipt.cid()).toBe(v.cid);

      // Test verification
      expect(() => receipt.verifySync()).not.toThrow();

      // Test roundtrip
      const decoded = Receipt.fromBytes(receipt.toBytes());
      expect(decoded.id().equals(receipt.id())).toBe(true);
    }
  });
});
