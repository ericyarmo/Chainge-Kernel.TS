/**
 * Chainge Kernel Errors
 */

export class KernelError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KernelError';
  }
}

export class SchemaTooLongError extends KernelError {
  constructor(public readonly length: number) {
    super(`Schema too long: ${length} bytes (max 256)`);
    this.name = 'SchemaTooLongError';
  }
}

export class SchemaNotAsciiError extends KernelError {
  constructor() {
    super('Schema must contain only ASCII characters');
    this.name = 'SchemaNotAsciiError';
  }
}

export class TooManyRefsError extends KernelError {
  constructor(public readonly count: number) {
    super(`Too many refs: ${count} (max 128)`);
    this.name = 'TooManyRefsError';
  }
}

export class RefsDuplicateError extends KernelError {
  constructor() {
    super('Refs contain duplicates');
    this.name = 'RefsDuplicateError';
  }
}

export class RefsNotSortedError extends KernelError {
  constructor() {
    super('Refs are not in canonical sorted order');
    this.name = 'RefsNotSortedError';
  }
}

export class PayloadTooLargeError extends KernelError {
  constructor(public readonly size: number) {
    super(`Payload too large: ${size} bytes (max 65536)`);
    this.name = 'PayloadTooLargeError';
  }
}

export class InvalidSignatureError extends KernelError {
  constructor() {
    super('Invalid signature');
    this.name = 'InvalidSignatureError';
  }
}

export class InvalidPublicKeyError extends KernelError {
  constructor() {
    super('Invalid public key');
    this.name = 'InvalidPublicKeyError';
  }
}

export class MalformedReceiptError extends KernelError {
  constructor(public readonly reason: string) {
    super(`Malformed receipt: ${reason}`);
    this.name = 'MalformedReceiptError';
  }
}

export class DecodingError extends KernelError {
  constructor(public readonly reason: string) {
    super(`Decoding error: ${reason}`);
    this.name = 'DecodingError';
  }
}
