// @ts-check
/**
 * The key list and the root key.
 *
 * Receipts are signed with a signing key. A signing key counts only while it stands in a key list that the root key
 * signed. The root key's public half is fixed in this checker (keys/root-keys.json); its private half is kept
 * offline and signs nothing but key lists. So a key list can come from anywhere: it is believed because of the root
 * signature, not because of where it was fetched.
 */
import { isSignedBy, keyListMessage } from './messages.js';

/** @import { Key, KeyList } from './shapes.js' */
/** @typedef {{ ok: false, reason: string }} Refusal */
/** @typedef {{ ok: true } | Refusal} Verdict */
/** @typedef {{ keyId: string, publicKey: string }} RootKey */

/** @type {Verdict} */
export const ACCEPTED = { ok: true };

/**
 * @param {string} reason
 * @returns {Refusal}
 */
export function refused(reason) {
  return { ok: false, reason };
}

/**
 * A key list is accepted when one of the root keys signed it and its sequence number is not lower than
 * `leastSequence` (so an old list cannot be played back in place of a newer one).
 *
 * @param {KeyList} keyList
 * @param {readonly RootKey[]} rootKeys
 * @param {number} [leastSequence]
 * @returns {Verdict}
 */
export function checkKeyList(keyList, rootKeys, leastSequence = 0) {
  const root = rootKeys.find((candidate) => candidate.keyId === keyList.rootKeyId);
  if (!root) return refused('unknown_root');
  if (!isSignedBy(root.publicKey, keyListMessage(keyList), keyList.rootSignature)) return refused('bad_root_signature');
  if (keyList.sequence < leastSequence) return refused('sequence_rollback');
  const ids = keyList.keys.map((key) => key.keyId);
  if (new Set(ids).size !== ids.length) return refused('duplicate_key_id');
  return ACCEPTED;
}

/**
 * The signing key `keyId` if it may have signed something at the time `signedAt`: it is in the list, the time is
 * not before its `validFrom`, and the time is before its `validUntil` (when it has one). A key that was replaced
 * stays in the list with its dates, so the receipts it signed can still be checked.
 *
 * @param {KeyList} keyList
 * @param {string} keyId
 * @param {string} signedAt
 * @returns {Key | null}
 */
export function keyAt(keyList, keyId, signedAt) {
  const key = keyList.keys.find((candidate) => candidate.keyId === keyId);
  if (!key) return null;
  const at = Date.parse(signedAt);
  if (!Number.isFinite(at)) return null;
  if (at < Date.parse(key.validFrom)) return null;
  if (key.validUntil !== null && at >= Date.parse(key.validUntil)) return null;
  return key;
}
