// @ts-check
/**
 * The whole check as the page and the command line use it: read what was pasted, check it against a key list, and
 * say in plain words what was found.
 */
import { checkKeyList, keyAt } from './keys.js';
import { linkStatementPaysTarget, parseLinkReceipt, verifyLinkReceiptBundle } from './payment-link.js';
import { parseReceipt, verificationCode, verifyReceiptBundle } from './receipt.js';
import { member, readJson, readKeyList } from './shapes.js';

/** @import { RootKey } from './keys.js' */
/** @import { AddressAndMemo, Key, KeyList, RouteReceipt } from './shapes.js' */

/**
 * @typedef {object} Route What the route receipt says.
 * @property {boolean} forThisDestination `false`: it belongs to an earlier destination of the order
 * @property {string} depositAsset
 * @property {string} depositAddress
 * @property {string | null} depositExtraId
 * @property {string} verifiedAt
 * @property {Key} signedWith
 *
 * @typedef {object} Covered What a valid receipt covers.
 * @property {true} valid
 * @property {'order' | 'link'} kind
 * @property {string} orderId
 * @property {string} mode
 * @property {string} destAsset
 * @property {AddressAndMemo | null} destination the destination, on an ordinary order
 * @property {string | null} linkCode the code of the payment link, on a payment-link order
 * @property {AddressAndMemo | null} refund
 * @property {string} hash the commitment's hash
 * @property {string} code the verification code
 * @property {string} signedAt
 * @property {Key} signedWith
 * @property {Route | null} route `null`: there is no route receipt
 *
 * @typedef {Covered | { valid: false, reason: string }} Report
 */

/**
 * The key list built into the checker. It is checked like any other, so a file that was put together wrongly says
 * so at once.
 *
 * @param {unknown} bundled the content of keys/key-list.json
 * @param {readonly RootKey[]} rootKeys the content of keys/root-keys.json
 * @returns {KeyList}
 */
export function bundledKeyList(bundled, rootKeys) {
  const keyList = readKeyList(bundled);
  if (!keyList || !checkKeyList(keyList, rootKeys).ok) throw new Error('the key list built into this checker is not signed by its root key');
  return keyList;
}

/**
 * A newer key list that was pasted or given as a file: the public status answer of the API, only its
 * `guard.keyManifest` part, or a key list by itself. It is accepted only when the root key signed it and it is not
 * older than `current`.
 *
 * @param {string} pasted
 * @param {readonly RootKey[]} rootKeys
 * @param {KeyList} current
 * @returns {{ ok: true, keyList: KeyList } | { ok: false, reason: string }}
 */
export function readNewerKeyList(pasted, rootKeys, current) {
  const json = readJson(pasted);
  const keyList = readKeyList(member(member(json, 'guard'), 'keyManifest') ?? member(json, 'keyManifest') ?? json);
  if (!keyList) return { ok: false, reason: 'not_a_key_list' };
  const verdict = checkKeyList(keyList, rootKeys, current.sequence);
  return verdict.ok ? { ok: true, keyList } : verdict;
}

/**
 * @param {RouteReceipt | null} receipt
 * @param {'valid' | 'none' | 'earlier_destination'} found
 * @param {KeyList} keyList
 * @returns {Route | null}
 */
function routeOf(receipt, found, keyList) {
  if (!receipt || found === 'none') return null;
  return {
    forThisDestination: found === 'valid',
    depositAsset: receipt.depositAsset,
    depositAddress: receipt.depositAddress,
    depositExtraId: receipt.depositExtraId,
    verifiedAt: receipt.verifiedAt,
    signedWith: /** @type {Key} */ (keyAt(keyList, receipt.guardKeyId, receipt.verifiedAt)),
  };
}

/**
 * Checks a pasted receipt: an ordinary one, the receipt of a payment-link order, or a commitment or link statement
 * alone.
 *
 * @param {string} pasted
 * @param {KeyList} keyList
 * @returns {Report}
 */
export function checkReceipt(pasted, keyList) {
  const ordinary = parseReceipt(pasted);
  if (ordinary) {
    const verdict = verifyReceiptBundle(ordinary, keyList);
    if (!verdict.ok) return { valid: false, reason: verdict.reason };
    const { tuple, hash, guardKeyId } = ordinary.commitment;
    return {
      valid: true,
      kind: 'order',
      orderId: tuple.orderId,
      mode: tuple.mode,
      destAsset: tuple.destAsset,
      destination: tuple.destination,
      linkCode: null,
      refund: tuple.refund,
      hash,
      code: verificationCode(hash),
      signedAt: tuple.createdAt,
      signedWith: /** @type {Key} */ (keyAt(keyList, guardKeyId, tuple.createdAt)),
      route: routeOf(ordinary.receipt, verdict.routeReceipt, keyList),
    };
  }
  const link = parseLinkReceipt(pasted);
  if (link) {
    const verdict = verifyLinkReceiptBundle(link, keyList);
    if (!verdict.ok) return { valid: false, reason: verdict.reason };
    const statement = link.statement;
    return {
      valid: true,
      kind: 'link',
      orderId: statement.orderId,
      mode: statement.mode,
      destAsset: statement.destAsset,
      destination: null,
      linkCode: statement.linkCode,
      refund: statement.refund,
      hash: statement.commitment,
      code: verificationCode(statement.commitment),
      signedAt: statement.createdAt,
      signedWith: /** @type {Key} */ (keyAt(keyList, statement.guardKeyId, statement.createdAt)),
      route: routeOf(link.receipt, verdict.routeReceipt, keyList),
    };
  }
  return { valid: false, reason: 'not_a_receipt' };
}

/**
 * The receiver's own check of the receipt of a payment-link order (payment-link.js, `linkStatementPaysTarget`).
 *
 * @param {string} pasted the receipt a payer handed over
 * @param {{ address: string, memo: string | null, nonce: string }} own the address and memo the link was made
 *   with, and the link's nonce
 * @returns {'yes' | 'no' | 'not_a_link_receipt'}
 */
export function checkReceiver(pasted, own) {
  const link = parseLinkReceipt(pasted);
  if (!link) return 'not_a_link_receipt';
  const memo = own.memo === null || own.memo.trim() === '' ? null : own.memo.trim();
  // The nonce in lower case, as the site's /verify reads it: a nonce pasted in capitals is the same nonce.
  return linkStatementPaysTarget(link.statement, { address: own.address.trim(), extraId: memo, nonce: own.nonce.trim().toLowerCase() }) ? 'yes' : 'no';
}

const WHY = /** @type {Record<string, string>} */ ({
  not_a_receipt: 'This is not a receipt. Paste the receipt copied from an order page.',
  hash_mismatch: 'The receipt was changed: its contents do not match its hash.',
  key_not_valid: 'It names a signing key that is not in the key list, or that was not valid at the time of signing.',
  bad_signature: 'A signature does not match.',
  order_mismatch: 'The route receipt belongs to another order.',
  commitment_mismatch: 'The route receipt belongs to another destination.',
  scrubbed: 'The code of the payment link was erased from this statement, so it can no longer be checked.',
  not_a_key_list: 'This is not a key list. Paste the status answer of the API, or its guard.keyManifest part.',
  unknown_root: 'This key list names a root key this checker does not know.',
  bad_root_signature: 'The root key did not sign this key list.',
  sequence_rollback: 'This key list is older than the one in use.',
  duplicate_key_id: 'This key list names one signing key twice.',
});

/**
 * @param {string} reason
 * @returns {string}
 */
export function explain(reason) {
  return WHY[reason] ?? 'The check failed.';
}

/**
 * @param {AddressAndMemo} target
 * @returns {string}
 */
function written(target) {
  return target.extraId === null ? target.address : `${target.address}, memo or tag ${target.extraId}`;
}

/**
 * @param {Key} key
 * @param {string} signedAt
 * @returns {string}
 */
function signing(key, signedAt) {
  const until = key.validUntil === null ? 'with no end date' : `until ${key.validUntil}`;
  return `key ${key.keyId} at ${signedAt}. The key list has that key as ${key.status}, valid from ${key.validFrom}, ${until}.`;
}

/**
 * @param {KeyList} keyList
 * @returns {string}
 */
export function describeKeyList(keyList) {
  return `key list number ${keyList.sequence}, issued ${keyList.issuedAt}, signed by the root key ${keyList.rootKeyId}`;
}

/**
 * What a report says, as lines of plain text. The first line is the answer.
 *
 * @param {Report} report
 * @returns {string[]}
 */
export function describe(report) {
  if (!report.valid) return ['This receipt did not verify.', explain(report.reason), `Reason: ${report.reason}`];
  const lines = [report.kind === 'link' ? 'Valid receipt of a payment-link order.' : 'Valid receipt.', `Order: ${report.orderId} (${report.mode})`];
  if (report.destination) lines.push(`It pays ${report.destAsset} to: ${written(report.destination)}`);
  if (report.linkCode) {
    lines.push(`It pays ${report.destAsset} to the address of the payment link with the code: ${report.linkCode}`);
    lines.push('Compare this code with the code in the link that was opened.');
  }
  lines.push(`Refund address: ${report.refund ? written(report.refund) : 'none'}`);
  lines.push(`Verification code: ${report.code}`);
  lines.push(`Commitment hash: ${report.hash}`);
  lines.push(`Signed with ${signing(report.signedWith, report.signedAt)}`);
  const route = report.route;
  if (!route) {
    lines.push('There is no route receipt here: only the destination was checked, no deposit address.');
  } else {
    const deposit = route.depositExtraId === null ? route.depositAddress : `${route.depositAddress}, memo or tag ${route.depositExtraId}`;
    lines.push(`Deposit address (${route.depositAsset}): ${deposit}`);
    lines.push(`The route receipt was signed with ${signing(route.signedWith, route.verifiedAt)}`);
    lines.push(route.forThisDestination ? 'The route receipt belongs to this destination.' : 'The route receipt belongs to an earlier destination of this order, not to the one above.');
  }
  return lines;
}
