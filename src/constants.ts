/**
 * Chainge Kernel Constants
 *
 * These values must match across all language implementations
 * to ensure golden vector compatibility.
 */

/** Domain separation prefix for signing (22 bytes) */
export const SIGN_DOMAIN = new TextEncoder().encode('chainge/receipt-sig/v1');

/** Domain separation prefix for receipt ID (21 bytes) */
export const ID_DOMAIN = new TextEncoder().encode('chainge/receipt-id/v1');

/** Maximum schema length in bytes */
export const MAX_SCHEMA_LEN = 256;

/** Maximum number of refs */
export const MAX_REFS = 128;

/** Maximum payload length in bytes (64KB) */
export const MAX_PAYLOAD_LEN = 65536;

/** Kernel version */
export const KERNEL_VERSION = '1.0.0';
