// @ts-check
/**
 * A receipt: the commitment (the destination that was locked for an order) and the route receipt (the deposit
 * address of the route that pays that destination).
 */
import { crockford32 } from './bytes.js';
import { ACCEPTED, keyAt, refused } from './keys.js';
import { commitmentMessage, isSignedBy, routeReceiptMessage, tupleHash } from './messages.js';
import { member, readCommitment, readJson, readRouteReceipt } from './shapes.js';

/** @import { Verdict } from './keys.js' */
/** @import { Commitment, KeyList, RouteReceipt } from './shapes.js' */

/**
 * A commitment is valid when its hash is the hash of its tuple, and the signing key it names was valid at the time
 * the tuple was made and signed that hash.
 *
 * @param {Commitment} commitment
 * @param {KeyList} keyList
 * @returns {Verdict}
 */
export function verifyCommitment(commitment, keyList) {
  if (tupleHash(commitment.tuple) !== commitment.hash) return refused('hash_mismatch');
  const key = keyAt(keyList, commitment.guardKeyId, commitment.tuple.createdAt);
  if (!key) return refused('key_not_valid');
  if (!isSignedBy(key.publicKey, commitmentMessage(commitment.hash), commitment.signature)) return refused('bad_signature');
  return ACCEPTED;
}

/**
 * A route receipt is valid for a commitment when it names the same order and that commitment's hash, and the
 * signing key it names was valid at `verifiedAt` and signed it.
 *
 * @param {RouteReceipt} receipt
 * @param {{ orderId: string, hash: string }} commitment the order and the hash the receipt must name
 * @param {KeyList} keyList
 * @returns {Verdict}
 */
export function verifyRouteReceipt(receipt, commitment, keyList) {
  if (receipt.orderId !== commitment.orderId) return refused('order_mismatch');
  if (receipt.commitment !== commitment.hash) return refused('commitment_mismatch');
  const key = keyAt(keyList, receipt.guardKeyId, receipt.verifiedAt);
  if (!key) return refused('key_not_valid');
  if (!isSignedBy(key.publicKey, routeReceiptMessage(receipt), receipt.signature)) return refused('bad_signature');
  return ACCEPTED;
}

/**
 * The verification code printed beside a deposit address: the first 60 bits of the commitment's hash as twelve
 * Crockford base32 characters in three groups, `NV-7K3M-9XQ2-4DPB`. Short enough to compare by eye.
 *
 * @param {string} hash `sha256:` + 64 hex characters
 * @returns {string}
 */
export function verificationCode(hash) {
  const code = crockford32(hash.slice('sha256:'.length, 'sha256:'.length + 15), 12);
  return `NV-${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8)}`;
}

/**
 * @typedef {object} PastedReceipt
 * @property {Commitment} commitment
 * @property {RouteReceipt | null} receipt
 * @property {boolean} receiptUnreadable something stood in the place of the route receipt (or of the earlier
 *   commitment) that is not one; it is reported, not passed over
 * @property {Commitment | null} receiptCommitment the earlier commitment the route receipt names, when the order
 *   was given a refund address after it was made
 */

/**
 * Reads `{ commitment, routeReceipt, receiptCommitment? }` as an order page copies it, or a commitment alone.
 * `null` when the text is neither.
 *
 * @param {string} pasted
 * @returns {PastedReceipt | null}
 */
export function parseReceipt(pasted) {
  const json = readJson(pasted);
  const commitment = readCommitment(member(json, 'commitment') ?? json);
  if (!commitment) return null;
  const receiptGiven = member(json, 'routeReceipt') ?? null;
  const receipt = receiptGiven === null ? null : readRouteReceipt(receiptGiven);
  const earlierGiven = member(json, 'receiptCommitment') ?? null;
  const earlier = earlierGiven === null ? null : readCommitment(earlierGiven);
  return {
    commitment,
    receipt,
    receiptUnreadable: (receiptGiven !== null && !receipt) || (earlierGiven !== null && !earlier),
    receiptCommitment: earlier,
  };
}

/**
 * Before the deposit only the refund address of an order can change. So an earlier commitment may stand for the
 * current one only when it is an earlier version of the same order with the same secret, mode, receiving coin and
 * destination.
 *
 * @param {Commitment} earlier
 * @param {Commitment} current
 * @returns {boolean}
 */
export function sameReceiptBinding(earlier, current) {
  const a = earlier.tuple;
  const b = current.tuple;
  return (
    earlier.version < current.version &&
    a.orderId === b.orderId &&
    a.secretHash === b.secretHash &&
    a.mode === b.mode &&
    a.destAsset === b.destAsset &&
    a.destination.address === b.destination.address &&
    a.destination.extraId === b.destination.extraId
  );
}

/**
 * @typedef {{ ok: true, routeReceipt: 'valid' | 'none' | 'earlier_destination' } | { ok: false, reason: string }} ReceiptVerdict
 * `valid`: the route receipt is valid for this destination. `none`: there is no route receipt, only the commitment
 * was checked. `earlier_destination`: the route receipt is valid, but for an earlier destination of the order and
 * not for the one in this commitment.
 */

/**
 * Checks a pasted receipt as a whole: the commitment, then the route receipt.
 *
 * When a refund address was added to an order after it was made, the order has a newer commitment, while the route
 * receipt still names the first one. The receipt then carries that first commitment as `receiptCommitment`; it must
 * be valid too and be an earlier version of the same order.
 *
 * @param {PastedReceipt} pasted
 * @param {KeyList} keyList
 * @returns {ReceiptVerdict}
 */
export function verifyReceiptBundle(pasted, keyList) {
  const current = verifyCommitment(pasted.commitment, keyList);
  if (!current.ok) return current;
  if (pasted.receiptUnreadable) return refused('bad_signature');
  if (!pasted.receipt) return { ok: true, routeReceipt: 'none' };
  let named = pasted.commitment;
  const earlier = pasted.receiptCommitment;
  if (earlier && earlier.hash !== pasted.commitment.hash) {
    const first = verifyCommitment(earlier, keyList);
    if (!first.ok) return first;
    if (earlier.tuple.orderId !== pasted.commitment.tuple.orderId || earlier.version >= pasted.commitment.version) return refused('commitment_mismatch');
    named = earlier;
  }
  const route = verifyRouteReceipt(pasted.receipt, { orderId: named.tuple.orderId, hash: named.hash }, keyList);
  if (!route.ok) return route;
  const sameDestination = named === pasted.commitment || sameReceiptBinding(named, pasted.commitment);
  return { ok: true, routeReceipt: sameDestination ? 'valid' : 'earlier_destination' };
}
