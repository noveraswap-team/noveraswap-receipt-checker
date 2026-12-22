// @ts-check
/** Small helpers for bytes. */

const encoder = new TextEncoder();

/**
 * The UTF-8 bytes of a text.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function utf8(text) {
  return encoder.encode(text);
}

/**
 * Bytes as lower-case hex, two characters for each byte.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toHex(bytes) {
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

/**
 * Hex as bytes: every two characters are one byte.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function fromHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new TypeError('not hex');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

/**
 * Are the two byte strings the same?
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function sameBytes(a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** Crockford base32: the digits and the capital letters without I, L, O and U. */
const CROCKFORD32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * The number written by `hex` as `count` Crockford base32 characters (five bits each), most significant first.
 * @param {string} hex
 * @param {number} count
 * @returns {string}
 */
export function crockford32(hex, count) {
  let number = BigInt(`0x${hex}`);
  let text = '';
  for (let i = 0; i < count; i++) {
    text = CROCKFORD32[Number(number & 31n)] + text;
    number >>= 5n;
  }
  return text;
}
