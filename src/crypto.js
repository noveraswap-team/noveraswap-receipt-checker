/**
 * The three functions the checker takes from the two vendored libraries (vendor/README.md). Nothing else in `src/`
 * reads those libraries.
 */
import * as ed25519 from '../vendor/noble-ed25519/index.js';
import { sha256 as librarySha256, sha512 } from '../vendor/noble-hashes/sha2.js';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

// The Ed25519 library brings no hash function of its own: it is given SHA-512 here.
ed25519.hashes.sha512 = sha512;

/**
 * SHA-256.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array} 32 bytes
 */
export function sha256(bytes) {
  return librarySha256(bytes);
}

/**
 * Keccak-256, the checksum inside a Monero address (payout-target.js).
 * @param {Uint8Array} bytes
 * @returns {Uint8Array} 32 bytes
 */
export function keccak256(bytes) {
  return keccak_256(bytes);
}

/**
 * Is `signature` an Ed25519 signature of `message` made with the private half of `publicKey`?
 * @param {Uint8Array} publicKey 32 bytes
 * @param {Uint8Array} message
 * @param {Uint8Array} signature 64 bytes
 * @returns {boolean}
 */
export function ed25519Verify(publicKey, message, signature) {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
