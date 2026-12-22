// @ts-check
/**
 * Orders made from a payment link.
 *
 * A payment link is a receiving coin and its owner's own address. Whoever pays through a link is never shown that
 * address. In place of the commitment the payer gets a link statement: the same facts without the destination, with
 * the link's code and the commitment's hash. The link's code is made from the destination, so the statement says
 * "the address locked for this order is the address of the link with this code".
 */
import { crockford32, toHex, utf8 } from './bytes.js';
import { canonicalJson } from './canonical.js';
import { sha256 } from './crypto.js';
import { ACCEPTED, keyAt, refused } from './keys.js';
import { isSignedBy, linkStatementMessage, TAG, tupleHash } from './messages.js';
import { canonicalPayoutTarget } from './payout-target.js';
import { verifyRouteReceipt } from './receipt.js';
import { member, readJson, readLinkStatement, readRouteReceipt } from './shapes.js';

/** @import { Verdict } from './keys.js' */
/** @import { KeyList, LinkStatement, RouteReceipt, Tuple } from './shapes.js' */

/**
 * A link statement is valid when the signing key it names was valid at `createdAt` and signed it. A statement whose
 * link code was erased (`null`) can no longer be checked.
 *
 * @param {LinkStatement} statement
 * @param {KeyList} keyList
 * @returns {Verdict}
 */
export function verifyLinkStatement(statement, keyList) {
  if (statement.linkCode === null) return refused('scrubbed');
  const key = keyAt(keyList, statement.guardKeyId, statement.createdAt);
  if (!key) return refused('key_not_valid');
  if (!isSignedBy(key.publicKey, linkStatementMessage(statement), statement.signature)) return refused('bad_signature');
  return ACCEPTED;
}

/**
 * @typedef {object} PastedLinkReceipt
 * @property {LinkStatement} statement
 * @property {RouteReceipt | null} receipt
 * @property {boolean} receiptUnreadable something stood in the place of the route receipt (or of the earlier
 *   statement) that is not one
 * @property {LinkStatement | null} receiptStatement the earlier statement the route receipt names, when the order
 *   was given a refund address after it was made
 */

/**
 * Reads `{ linkStatement, routeReceipt, receiptLinkStatement? }` as the page of a payment-link order copies it, or
 * a link statement alone. `null` when the text is neither.
 *
 * @param {string} pasted
 * @returns {PastedLinkReceipt | null}
 */
export function parseLinkReceipt(pasted) {
  const json = readJson(pasted);
  const statement = readLinkStatement(member(json, 'linkStatement') ?? json);
  if (!statement) return null;
  const receiptGiven = member(json, 'routeReceipt') ?? null;
  const receipt = receiptGiven === null ? null : readRouteReceipt(receiptGiven);
  const earlierGiven = member(json, 'receiptLinkStatement') ?? null;
  const earlier = earlierGiven === null ? null : readLinkStatement(earlierGiven);
  return {
    statement,
    receipt,
    receiptUnreadable: (receiptGiven !== null && !receipt) || (earlierGiven !== null && !earlier),
    receiptStatement: earlier,
  };
}

/**
 * An earlier statement may stand for the current one only when it is an earlier version of the same order with the
 * same secret, mode, receiving coin and link.
 *
 * @param {LinkStatement} earlier
 * @param {LinkStatement} current
 * @returns {boolean}
 */
export function sameLinkBinding(earlier, current) {
  return (
    earlier.version < current.version &&
    earlier.orderId === current.orderId &&
    earlier.secretHash === current.secretHash &&
    earlier.mode === current.mode &&
    earlier.destAsset === current.destAsset &&
    earlier.linkCode !== null &&
    earlier.linkCode === current.linkCode
  );
}

/**
 * Checks the pasted receipt of a payment-link order as a whole: the statement, then the route receipt. The route
 * receipt names the commitment hash the statement carries; after a refund address was added it names the hash of
 * the earlier statement, carried as `receiptLinkStatement`, which must be valid too and name the same order and
 * link.
 *
 * What is left to the payer: to compare `linkCode` with the code in the link they opened.
 *
 * @param {PastedLinkReceipt} pasted
 * @param {KeyList} keyList
 * @returns {{ ok: true, routeReceipt: 'valid' | 'none' } | { ok: false, reason: string }}
 */
export function verifyLinkReceiptBundle(pasted, keyList) {
  const current = verifyLinkStatement(pasted.statement, keyList);
  if (!current.ok) return current;
  if (pasted.receiptUnreadable) return refused('bad_signature');
  if (!pasted.receipt) return { ok: true, routeReceipt: 'none' };
  let named = pasted.statement;
  const earlier = pasted.receiptStatement;
  if (earlier && earlier.commitment !== pasted.statement.commitment) {
    const first = verifyLinkStatement(earlier, keyList);
    if (!first.ok) return first;
    if (!sameLinkBinding(earlier, pasted.statement)) return refused('commitment_mismatch');
    named = earlier;
  }
  const route = verifyRouteReceipt(pasted.receipt, { orderId: named.orderId, hash: named.commitment }, keyList);
  if (!route.ok) return route;
  return { ok: true, routeReceipt: 'valid' };
}

/**
 * The code of a payment link: the first 120 bits of the SHA-256 of the tag `noveraswap:payment-link:v1`, a line
 * feed and the canonical JSON of `{ destAsset, address, extraId, nonce }`, as 24 Crockford base32 characters.
 * `address` and `extraId` are the canonical payout target (payout-target.js). The nonce is 16 random bytes (32 hex
 * characters) that only the link's owner knows; without it a code could be used to test a guessed address.
 *
 * @param {{ destAsset: string, address: string, extraId: string | null, nonce: string }} link
 * @returns {string}
 */
export function linkCode({ destAsset, address, extraId, nonce }) {
  if (!/^[0-9a-f]{32}$/.test(nonce)) throw new TypeError('the nonce is 32 hex characters in small letters');
  const hash = sha256(utf8(`${TAG.linkCode}\n${canonicalJson({ destAsset, address, extraId, nonce })}`));
  return crockford32(toHex(hash.slice(0, 15)), 24);
}

/**
 * The code of the link for an address as typed, or `null` when the address and memo are not one payout target.
 *
 * @param {string} destAsset
 * @param {string} address
 * @param {string | null | undefined} memo
 * @param {string} nonce
 * @returns {string | null}
 */
export function linkCodeFor(destAsset, address, memo, nonce) {
  const target = canonicalPayoutTarget(destAsset, address, memo);
  return target === null ? null : linkCode({ destAsset, address: target.address, extraId: target.extraId, nonce });
}

/**
 * The link owner's own check. It needs no signature and no key list: with the address and memo exactly as the link
 * was made with them, and the link's nonce, the owner makes the link's code and the commitment's hash again and
 * compares both with a statement a payer handed over. `true` only when that statement is for a payment to that
 * address.
 *
 * @param {LinkStatement} statement
 * @param {{ address: string, extraId: string | null, nonce: string }} target
 * @returns {boolean}
 */
export function linkStatementPaysTarget(statement, target) {
  if (statement.linkCode === null) return false;
  let code;
  try {
    code = linkCodeFor(statement.destAsset, target.address, target.extraId, target.nonce);
  } catch {
    return false;
  }
  if (code === null || code !== statement.linkCode) return false;
  /** @type {Tuple} */
  const tuple = {
    orderId: statement.orderId,
    mode: statement.mode,
    destAsset: statement.destAsset,
    destination: { address: target.address, extraId: target.extraId },
    refund: statement.refund,
    ...(statement.xmrRefund ? { xmrRefund: statement.xmrRefund } : {}),
    link: { code, nonce: target.nonce },
    secretHash: statement.secretHash,
    createdAt: statement.createdAt,
  };
  return tupleHash(tuple) === statement.commitment;
}
