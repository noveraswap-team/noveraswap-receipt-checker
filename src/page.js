// @ts-check
/**
 * The page (checker.html): three buttons, and no network request anywhere. What the page shows is put in as plain
 * text, never as HTML.
 */
import keyListFile from '../keys/key-list.json' with { type: 'json' };
import rootKeys from '../keys/root-keys.json' with { type: 'json' };
import { bundledKeyList, checkReceipt, checkReceiver, describe, describeKeyList, explain, readNewerKeyList } from './check.js';

let keyList = bundledKeyList(keyListFile, rootKeys);
let keyListOrigin = 'built into this file';

/**
 * @param {string} id
 * @returns {HTMLElement}
 */
function element(id) {
  return /** @type {HTMLElement} */ (document.getElementById(id));
}

/**
 * @param {string} id
 * @returns {string}
 */
function typed(id) {
  return /** @type {HTMLInputElement | HTMLTextAreaElement} */ (element(id)).value;
}

/**
 * Shows an answer: its kind (for the colour of the first line) and its lines.
 * @param {string} id
 * @param {string} result
 * @param {string[]} lines
 */
function show(id, result, lines) {
  const box = element(id);
  box.dataset.result = result;
  box.replaceChildren(
    ...lines.map((line) => {
      const paragraph = document.createElement('p');
      paragraph.textContent = line;
      return paragraph;
    }),
  );
}

function showKeysInUse() {
  element('keys-in-use').textContent = `Checked against ${describeKeyList(keyList)} (${keyListOrigin}).`;
}

element('check').addEventListener('click', () => {
  const report = checkReceipt(typed('receipt'), keyList);
  show('result', report.valid ? 'valid' : 'invalid', describe(report));
});

element('use-keys').addEventListener('click', () => {
  const newer = readNewerKeyList(typed('keys'), rootKeys, keyList);
  if (!newer.ok) {
    show('keys-result', 'refused', ['This key list was not accepted.', explain(newer.reason), `Reason: ${newer.reason}`]);
    return;
  }
  keyList = newer.keyList;
  keyListOrigin = 'pasted, signed by the root key';
  show('keys-result', 'accepted', ['Key list accepted.', `Receipts are now checked against ${describeKeyList(keyList)}. Press Check again.`]);
  showKeysInUse();
});

element('check-receiver').addEventListener('click', () => {
  const answer = checkReceiver(typed('receipt'), { address: typed('address'), memo: typed('memo'), nonce: typed('nonce') });
  if (answer === 'yes') show('receiver-result', 'yes', ['Yes: this receipt is for a payment to that address.']);
  else if (answer === 'no') show('receiver-result', 'no', ['No: this receipt is not for a payment to that address with that nonce.']);
  else show('receiver-result', 'no', ['The receipt above is not the receipt of a payment-link order.']);
});

showKeysInUse();
