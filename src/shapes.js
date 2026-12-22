// @ts-check
/**
 * Reading what was pasted.
 *
 * Each reader takes a value that came out of JSON.parse and gives it back with exactly the members the format names:
 * a member the format does not know is left out, spaces around an address or a memo are cut off, and a member that
 * is missing or has the wrong form makes the reader answer `null`. Everything after this step works on what the
 * readers return, never on the pasted text.
 */

/**
 * @typedef {{ address: string, extraId: string | null }} AddressAndMemo
 *
 * @typedef {object} Tuple What a commitment locks.
 * @property {string} orderId
 * @property {string} mode `private` or `standard`
 * @property {string} destAsset the receiving coin, `<symbol>-<network>`
 * @property {AddressAndMemo} destination where the order pays
 * @property {AddressAndMemo | null} refund
 * @property {AddressAndMemo | undefined} [xmrRefund] only on an order that was given one later
 * @property {{ code: string, nonce: string } | undefined} [link] only on an order made from a payment link
 * @property {string} secretHash
 * @property {string} createdAt
 *
 * @typedef {object} Commitment
 * @property {number} version
 * @property {Tuple} tuple
 * @property {string} hash
 * @property {string} signature
 * @property {string} guardKeyId
 *
 * @typedef {object} RouteReceipt
 * @property {string} orderId
 * @property {string} commitment the hash of the commitment this route pays
 * @property {string} depositAsset
 * @property {string} depositAddress
 * @property {string | null} depositExtraId
 * @property {string} verifiedAt
 * @property {string} guardKeyId
 * @property {string} signature
 *
 * @typedef {object} LinkStatement What the payer of a payment link gets in place of the commitment.
 * @property {string} orderId
 * @property {number} version
 * @property {string} mode
 * @property {string} destAsset
 * @property {string | null} linkCode
 * @property {AddressAndMemo | null} refund
 * @property {AddressAndMemo | undefined} [xmrRefund]
 * @property {string} secretHash
 * @property {string} createdAt
 * @property {string} commitment the hash of the commitment this statement stands for
 * @property {string} guardKeyId
 * @property {string} signature
 *
 * @typedef {object} Key One signing key of the key list.
 * @property {string} keyId
 * @property {string} publicKey 32 bytes as hex
 * @property {string} validFrom
 * @property {string | null} validUntil
 * @property {string} status `active`, `retiring` or `retired`
 *
 * @typedef {object} KeyList
 * @property {number} sequence
 * @property {string} issuedAt
 * @property {Key[]} keys
 * @property {string} rootKeyId
 * @property {string} rootSignature
 */

/** Ten or 24 Crockford base32 characters: digits and capital letters without I, L, O and U. */
const ORDER_ID = /^[0-9A-HJKMNP-TV-Z]{10}$/;
const LINK_CODE = /^[0-9A-HJKMNP-TV-Z]{24}$/;
const LINK_NONCE = /^[0-9a-f]{32}$/;
const ASSET_ID = /^[a-z0-9]{1,16}-[a-z0-9]{1,16}$/;
const HASH = /^sha256:[0-9a-f]{64}$/;
const SIGNATURE = /^ed25519:[0-9a-f]{128}$/;
const PUBLIC_KEY = /^[0-9a-f]{64}$/;
const SIGNING_KEY_ID = /^gk[0-9]{1,6}$/;
const ROOT_KEY_ID = /^root[0-9]{1,3}$/;
/** A time in UTC, to the second or finer: `2026-12-17T16:34:04.175Z`. */
const TIME = /^(\d{4})-(\d\d)-(\d\d)T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/;

class WrongForm extends Error {}

/** @returns {never} */
function refuse() {
  throw new WrongForm();
}

/**
 * @param {unknown} value
 * @returns {Record<string, unknown>}
 */
function object(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) refuse();
  return /** @type {Record<string, unknown>} */ (value);
}

/**
 * @param {unknown} value
 * @param {RegExp} form
 * @returns {string}
 */
function text(value, form) {
  if (typeof value !== 'string' || !form.test(value)) refuse();
  return /** @type {string} */ (value);
}

/**
 * @param {unknown} value
 * @param {string[]} words
 * @returns {string}
 */
function oneOf(value, words) {
  if (typeof value !== 'string' || !words.includes(value)) refuse();
  return /** @type {string} */ (value);
}

/**
 * @param {unknown} value
 * @param {number} least
 * @returns {number}
 */
function wholeNumber(value, least) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < least) refuse();
  return /** @type {number} */ (value);
}

/**
 * A time whose day exists in the calendar (no 30 February).
 * @param {unknown} value
 * @returns {string}
 */
function time(value) {
  const written = typeof value === 'string' ? TIME.exec(value) : null;
  if (!written) return refuse();
  const [year, month, day] = [Number(written[1]), Number(written[2]), Number(written[3])];
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  if (days === undefined || day < 1 || day > days) refuse();
  return /** @type {string} */ (value);
}

/**
 * A text without the spaces around it, between 1 and `longest` characters.
 * @param {unknown} value
 * @param {number} longest
 * @returns {string}
 */
function trimmed(value, longest) {
  if (typeof value !== 'string') return refuse();
  const cut = value.trim();
  if (cut.length < 1 || cut.length > longest) refuse();
  return cut;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function address(value) {
  const cut = trimmed(value, 256);
  if (/\s/.test(cut)) refuse();
  return cut;
}

/**
 * A memo, tag or payment id, or `null` for none.
 * @param {unknown} value
 * @returns {string | null}
 */
function memo(value) {
  return value === null ? null : trimmed(value, 128);
}

/**
 * @param {unknown} value
 * @returns {AddressAndMemo}
 */
function addressAndMemo(value) {
  const v = object(value);
  return { address: address(v.address), extraId: memo(v.extraId) };
}

/**
 * @param {unknown} value
 * @returns {Tuple}
 */
function tuple(value) {
  const v = object(value);
  const link = v.link === undefined ? undefined : object(v.link);
  return {
    orderId: text(v.orderId, ORDER_ID),
    mode: oneOf(v.mode, ['private', 'standard']),
    destAsset: text(v.destAsset, ASSET_ID),
    destination: addressAndMemo(v.destination),
    refund: v.refund === null ? null : addressAndMemo(v.refund),
    ...(v.xmrRefund === undefined ? {} : { xmrRefund: addressAndMemo(v.xmrRefund) }),
    ...(link === undefined ? {} : { link: { code: text(link.code, LINK_CODE), nonce: text(link.nonce, LINK_NONCE) } }),
    secretHash: text(v.secretHash, HASH),
    createdAt: time(v.createdAt),
  };
}

/**
 * @template T
 * @param {() => T} read
 * @returns {T | null}
 */
function orNull(read) {
  try {
    return read();
  } catch (error) {
    if (error instanceof WrongForm) return null;
    throw error;
  }
}

/**
 * @param {unknown} value
 * @returns {Commitment | null}
 */
export function readCommitment(value) {
  return orNull(() => {
    const v = object(value);
    return {
      version: wholeNumber(v.version, 1),
      tuple: tuple(v.tuple),
      hash: text(v.hash, HASH),
      signature: text(v.signature, SIGNATURE),
      guardKeyId: text(v.guardKeyId, SIGNING_KEY_ID),
    };
  });
}

/**
 * @param {unknown} value
 * @returns {RouteReceipt | null}
 */
export function readRouteReceipt(value) {
  return orNull(() => {
    const v = object(value);
    return {
      orderId: text(v.orderId, ORDER_ID),
      commitment: text(v.commitment, HASH),
      depositAsset: text(v.depositAsset, ASSET_ID),
      depositAddress: address(v.depositAddress),
      depositExtraId: memo(v.depositExtraId),
      verifiedAt: time(v.verifiedAt),
      guardKeyId: text(v.guardKeyId, SIGNING_KEY_ID),
      signature: text(v.signature, SIGNATURE),
    };
  });
}

/**
 * @param {unknown} value
 * @returns {LinkStatement | null}
 */
export function readLinkStatement(value) {
  return orNull(() => {
    const v = object(value);
    return {
      orderId: text(v.orderId, ORDER_ID),
      version: wholeNumber(v.version, 1),
      mode: oneOf(v.mode, ['private', 'standard']),
      destAsset: text(v.destAsset, ASSET_ID),
      linkCode: v.linkCode === null ? null : text(v.linkCode, LINK_CODE),
      refund: v.refund === null ? null : addressAndMemo(v.refund),
      ...(v.xmrRefund === undefined ? {} : { xmrRefund: addressAndMemo(v.xmrRefund) }),
      secretHash: text(v.secretHash, HASH),
      createdAt: time(v.createdAt),
      commitment: text(v.commitment, HASH),
      guardKeyId: text(v.guardKeyId, SIGNING_KEY_ID),
      signature: text(v.signature, SIGNATURE),
    };
  });
}

/**
 * @param {unknown} value
 * @returns {Key}
 */
function key(value) {
  const v = object(value);
  const status = oneOf(v.status, ['active', 'retiring', 'retired']);
  const validUntil = v.validUntil === null ? null : time(v.validUntil);
  // A retired key carries the time it was retired.
  if (status === 'retired' && validUntil === null) refuse();
  return { keyId: text(v.keyId, SIGNING_KEY_ID), publicKey: text(v.publicKey, PUBLIC_KEY), validFrom: time(v.validFrom), validUntil, status };
}

/**
 * @param {unknown} value
 * @returns {KeyList | null}
 */
export function readKeyList(value) {
  return orNull(() => {
    const v = object(value);
    if (!Array.isArray(v.keys) || v.keys.length < 1) refuse();
    return {
      sequence: wholeNumber(v.sequence, 0),
      issuedAt: time(v.issuedAt),
      keys: /** @type {unknown[]} */ (v.keys).map(key),
      rootKeyId: text(v.rootKeyId, ROOT_KEY_ID),
      rootSignature: text(v.rootSignature, SIGNATURE),
    };
  });
}

/**
 * The text as JSON, or `undefined` when it is not JSON.
 * @param {string} pasted
 * @returns {unknown}
 */
export function readJson(pasted) {
  try {
    return JSON.parse(pasted);
  } catch {
    return undefined;
  }
}

/**
 * The member `name` of a value that came out of JSON.parse, or `undefined`.
 * @param {unknown} value
 * @param {string} name
 * @returns {unknown}
 */
export function member(value, name) {
  return typeof value === 'object' && value !== null ? /** @type {Record<string, unknown>} */ (value)[name] : undefined;
}
