/**
 * DAG-CBOR Canonical Encoder/Decoder
 *
 * Implements RFC 8949 canonical CBOR encoding with deterministic key ordering.
 * Keys are sorted by their CBOR-encoded byte representation.
 */

import { DecodingError, MalformedReceiptError } from './errors';
import { SIGN_DOMAIN } from './constants';

// CBOR major types
const MAJOR_UNSIGNED = 0;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const MAJOR_MAP = 5;

/**
 * Encode an unsigned integer with the given major type.
 */
function encodeUint(major: number, n: number): Uint8Array {
  const mt = major << 5;

  if (n < 24) {
    return new Uint8Array([mt | n]);
  } else if (n <= 0xff) {
    return new Uint8Array([mt | 24, n]);
  } else if (n <= 0xffff) {
    const buf = new Uint8Array(3);
    buf[0] = mt | 25;
    buf[1] = (n >> 8) & 0xff;
    buf[2] = n & 0xff;
    return buf;
  } else if (n <= 0xffffffff) {
    const buf = new Uint8Array(5);
    buf[0] = mt | 26;
    buf[1] = (n >> 24) & 0xff;
    buf[2] = (n >> 16) & 0xff;
    buf[3] = (n >> 8) & 0xff;
    buf[4] = n & 0xff;
    return buf;
  } else {
    // For very large numbers (up to 2^53 - 1 in JS)
    const buf = new Uint8Array(9);
    buf[0] = mt | 27;
    const hi = Math.floor(n / 0x100000000);
    const lo = n >>> 0;
    buf[1] = (hi >> 24) & 0xff;
    buf[2] = (hi >> 16) & 0xff;
    buf[3] = (hi >> 8) & 0xff;
    buf[4] = hi & 0xff;
    buf[5] = (lo >> 24) & 0xff;
    buf[6] = (lo >> 16) & 0xff;
    buf[7] = (lo >> 8) & 0xff;
    buf[8] = lo & 0xff;
    return buf;
  }
}

/**
 * Encode a byte string.
 */
function encodeBytes(data: Uint8Array): Uint8Array {
  const header = encodeUint(MAJOR_BYTES, data.length);
  const result = new Uint8Array(header.length + data.length);
  result.set(header);
  result.set(data, header.length);
  return result;
}

/**
 * Encode a text string.
 */
function encodeText(s: string): Uint8Array {
  const utf8 = new TextEncoder().encode(s);
  const header = encodeUint(MAJOR_TEXT, utf8.length);
  const result = new Uint8Array(header.length + utf8.length);
  result.set(header);
  result.set(utf8, header.length);
  return result;
}

/**
 * Encode an array header.
 */
function encodeArrayHeader(count: number): Uint8Array {
  return encodeUint(MAJOR_ARRAY, count);
}

/**
 * Encode a map header.
 */
function encodeMapHeader(count: number): Uint8Array {
  return encodeUint(MAJOR_MAP, count);
}

/**
 * Concatenate multiple Uint8Arrays.
 */
function concat(...arrays: Uint8Array[]): Uint8Array {
  const totalLength = arrays.reduce((acc, arr) => acc + arr.length, 0);
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

/**
 * Encode receipt content to canonical CBOR bytes (for signing).
 *
 * Keys are sorted by CBOR-encoded bytes (RFC 8949 canonical):
 * "refs" (4) < "author" (6) < "schema" (6, 's' > 'a') < "payload" (7)
 */
export function canonicalContent(
  author: Uint8Array,
  schema: string,
  refs: Uint8Array[],
  payload: Uint8Array
): Uint8Array {
  // Map with 4 entries
  const mapHeader = encodeMapHeader(4);

  // Key order: refs, author, schema, payload (sorted by CBOR-encoded key bytes)

  // refs
  const refsKey = encodeText('refs');
  const refsArrayHeader = encodeArrayHeader(refs.length);
  const refsEncoded = refs.map((r) => encodeBytes(r));

  // author
  const authorKey = encodeText('author');
  const authorValue = encodeBytes(author);

  // schema
  const schemaKey = encodeText('schema');
  const schemaValue = encodeText(schema);

  // payload
  const payloadKey = encodeText('payload');
  const payloadValue = encodeBytes(payload);

  return concat(
    mapHeader,
    refsKey,
    refsArrayHeader,
    ...refsEncoded,
    authorKey,
    authorValue,
    schemaKey,
    schemaValue,
    payloadKey,
    payloadValue
  );
}

/**
 * Build the message to sign (with domain separation).
 */
export function signMessage(contentBytes: Uint8Array): Uint8Array {
  return concat(SIGN_DOMAIN, contentBytes);
}

/**
 * Encode full receipt to canonical CBOR bytes.
 *
 * Keys are sorted by CBOR-encoded bytes:
 * "refs" (4) < "author" (6) < "schema" (6) < "payload" (7) < "signature" (9)
 */
export function canonicalReceipt(
  author: Uint8Array,
  schema: string,
  refs: Uint8Array[],
  payload: Uint8Array,
  signature: Uint8Array
): Uint8Array {
  // Map with 5 entries
  const mapHeader = encodeMapHeader(5);

  // Key order: refs, author, schema, payload, signature

  // refs
  const refsKey = encodeText('refs');
  const refsArrayHeader = encodeArrayHeader(refs.length);
  const refsEncoded = refs.map((r) => encodeBytes(r));

  // author
  const authorKey = encodeText('author');
  const authorValue = encodeBytes(author);

  // schema
  const schemaKey = encodeText('schema');
  const schemaValue = encodeText(schema);

  // payload
  const payloadKey = encodeText('payload');
  const payloadValue = encodeBytes(payload);

  // signature
  const signatureKey = encodeText('signature');
  const signatureValue = encodeBytes(signature);

  return concat(
    mapHeader,
    refsKey,
    refsArrayHeader,
    ...refsEncoded,
    authorKey,
    authorValue,
    schemaKey,
    schemaValue,
    payloadKey,
    payloadValue,
    signatureKey,
    signatureValue
  );
}

// CBOR Decoding

interface DecodeState {
  data: Uint8Array;
  offset: number;
}

function readByte(state: DecodeState): number {
  if (state.offset >= state.data.length) {
    throw new DecodingError('unexpected end of input');
  }
  return state.data[state.offset++];
}

function readLength(state: DecodeState, additionalInfo: number): number {
  if (additionalInfo < 24) {
    return additionalInfo;
  } else if (additionalInfo === 24) {
    return readByte(state);
  } else if (additionalInfo === 25) {
    const b1 = readByte(state);
    const b2 = readByte(state);
    return (b1 << 8) | b2;
  } else if (additionalInfo === 26) {
    const b1 = readByte(state);
    const b2 = readByte(state);
    const b3 = readByte(state);
    const b4 = readByte(state);
    return (b1 << 24) | (b2 << 16) | (b3 << 8) | b4;
  } else {
    throw new DecodingError('unsupported length encoding');
  }
}

function readBytes(state: DecodeState): Uint8Array {
  const initial = readByte(state);
  const majorType = initial >> 5;
  const additionalInfo = initial & 0x1f;

  if (majorType !== MAJOR_BYTES) {
    throw new DecodingError(`expected byte string, got major type ${majorType}`);
  }

  const len = readLength(state, additionalInfo);
  if (state.offset + len > state.data.length) {
    throw new DecodingError('unexpected end of input');
  }

  const result = state.data.slice(state.offset, state.offset + len);
  state.offset += len;
  return result;
}

function readText(state: DecodeState): string {
  const initial = readByte(state);
  const majorType = initial >> 5;
  const additionalInfo = initial & 0x1f;

  if (majorType !== MAJOR_TEXT) {
    throw new DecodingError(`expected text string, got major type ${majorType}`);
  }

  const len = readLength(state, additionalInfo);
  if (state.offset + len > state.data.length) {
    throw new DecodingError('unexpected end of input');
  }

  const textData = state.data.slice(state.offset, state.offset + len);
  state.offset += len;

  return new TextDecoder().decode(textData);
}

function readMapHeader(state: DecodeState): number {
  const initial = readByte(state);
  const majorType = initial >> 5;
  const additionalInfo = initial & 0x1f;

  if (majorType !== MAJOR_MAP) {
    throw new MalformedReceiptError(`expected map, got major type ${majorType}`);
  }

  return readLength(state, additionalInfo);
}

function readArrayHeader(state: DecodeState): number {
  const initial = readByte(state);
  const majorType = initial >> 5;
  const additionalInfo = initial & 0x1f;

  if (majorType !== MAJOR_ARRAY) {
    throw new DecodingError(`expected array, got major type ${majorType}`);
  }

  return readLength(state, additionalInfo);
}

/**
 * Decode a receipt from canonical CBOR bytes.
 */
export function decodeReceipt(bytes: Uint8Array): {
  author: Uint8Array;
  schema: string;
  refs: Uint8Array[];
  payload: Uint8Array;
  signature: Uint8Array;
} {
  const state: DecodeState = { data: bytes, offset: 0 };

  const mapLen = readMapHeader(state);
  if (mapLen !== 5) {
    throw new MalformedReceiptError(`expected 5 fields, got ${mapLen}`);
  }

  let author: Uint8Array | undefined;
  let schema: string | undefined;
  let refs: Uint8Array[] | undefined;
  let payload: Uint8Array | undefined;
  let signature: Uint8Array | undefined;

  for (let i = 0; i < 5; i++) {
    const key = readText(state);

    switch (key) {
      case 'author':
        author = readBytes(state);
        break;
      case 'schema':
        schema = readText(state);
        break;
      case 'refs': {
        const refCount = readArrayHeader(state);
        refs = [];
        for (let j = 0; j < refCount; j++) {
          const refBytes = readBytes(state);
          if (refBytes.length !== 32) {
            throw new MalformedReceiptError('ref must be 32 bytes');
          }
          refs.push(refBytes);
        }
        break;
      }
      case 'payload':
        payload = readBytes(state);
        break;
      case 'signature':
        signature = readBytes(state);
        break;
      default:
        throw new MalformedReceiptError(`unknown key: ${key}`);
    }
  }

  if (!author || author.length !== 32) {
    throw new MalformedReceiptError('invalid author');
  }
  if (schema === undefined) {
    throw new MalformedReceiptError('missing schema');
  }
  if (!refs) {
    throw new MalformedReceiptError('missing refs');
  }
  if (!payload) {
    throw new MalformedReceiptError('missing payload');
  }
  if (!signature || signature.length !== 64) {
    throw new MalformedReceiptError('invalid signature');
  }

  return { author, schema, refs, payload, signature };
}
