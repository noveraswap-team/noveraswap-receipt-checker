// @ts-check
/**
 * What is hashed and what is signed.
 *
 * Every signed message starts with a tag that names its purpose, then a line feed, then the content. Because of the
 * tag, a signature made for one purpose never passes as a signature for another.
 *
 * In a receipt a hash is written `sha256:` + 64 hex characters and a signature `ed25519:` + 128 hex characters.
 */
import { fromHex, toHex, utf8 } from './bytes.js';
import { canonicalJson } from './canonical.js';
import { ed25519Verify, sha256 } from './crypto.js';

export const TAG = {
  commitment: 'noveraswap:guard:commitment:v1',
  routeReceipt: 'noveraswap:guard:route-receipt:v1',
  linkStatement: 'noveraswap:guard:link-statement:v1',
  keyList: 'noveraswap:guard:key-manifest:v1',
  linkCode: 'noveraswap:payment-link:v1',
};

/**
 * `sha256:` + the SHA-256 of the UTF-8 bytes of `text`, as hex.
 * @param {string} text
 * @returns {string}
 */
export function hashOf(text) {
  return `sha256:${toHex(sha256(utf8(text)))}`;
}

/**
 * The hash of a commitment: the hash of the canonical JSON of its `tuple`.
 * @param {object} tuple
 * @returns {string}
 */
export function tupleHash(tuple) {
  return hashOf(canonicalJson(tuple));
}

/**
 * `object` without the member `name`.
 * @param {object} object
 * @param {string} name
 * @returns {Record<string, unknown>}
 */
function without(object, name) {
  return Object.fromEntries(Object.entries(object).filter(([key]) => key !== name));
}

/**
 * The message signed for a commitment: the tag, a line feed, the hash as the receipt writes it.
 * @param {string} hash
 * @returns {string}
 */
export function commitmentMessage(hash) {
  return `${TAG.commitment}\n${hash}`;
}

/**
 * The message signed for a route receipt: the tag, a line feed, the canonical JSON of the receipt without its
 * `signature`.
 * @param {object} receipt
 * @returns {string}
 */
export function routeReceiptMessage(receipt) {
  return `${TAG.routeReceipt}\n${canonicalJson(without(receipt, 'signature'))}`;
}

/**
 * The message signed for a link statement: the tag, a line feed, the canonical JSON of the statement without its
 * `signature`.
 * @param {object} statement
 * @returns {string}
 */
export function linkStatementMessage(statement) {
  return `${TAG.linkStatement}\n${canonicalJson(without(statement, 'signature'))}`;
}

/**
 * The message the root key signs for a key list: the tag, a line feed, the canonical JSON of the list without its
 * `rootSignature`.
 * @param {object} keyList
 * @returns {string}
 */
export function keyListMessage(keyList) {
  return `${TAG.keyList}\n${canonicalJson(without(keyList, 'rootSignature'))}`;
}

/**
 * Did the key `publicKey` (64 hex characters) sign `message`? `signature` is written as in a receipt.
 * @param {string} publicKey
 * @param {string} message
 * @param {string} signature
 * @returns {boolean}
 */
export function isSignedBy(publicKey, message, signature) {
  const written = /^ed25519:([0-9a-f]{128})$/.exec(signature);
  if (!written || !/^[0-9a-f]{64}$/.test(publicKey)) return false;
  return ed25519Verify(fromHex(publicKey), utf8(message), fromHex(/** @type {string} */ (written[1])));
}
