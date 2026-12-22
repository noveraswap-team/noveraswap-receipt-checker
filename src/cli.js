// @ts-check
/**
 * The check on the command line:
 *
 *   node checker.mjs receipt.json [--keys status.json] [--address ADDRESS [--memo MEMO] --nonce NONCE]
 *
 * It reads the files it is given and nothing else, and it makes no network request.
 * Exit code: 0 the receipt is valid, 1 it is not, 2 the command was not understood or a file could not be read.
 */
import { readFileSync } from 'node:fs';
import keyListFile from '../keys/key-list.json' with { type: 'json' };
import rootKeys from '../keys/root-keys.json' with { type: 'json' };
import { bundledKeyList, checkReceipt, checkReceiver, describe, describeKeyList, explain, readNewerKeyList } from './check.js';

const USAGE = `usage: node checker.mjs receipt.json [--keys status.json] [--address ADDRESS [--memo MEMO] --nonce NONCE]

  receipt.json   a receipt copied from an order page
  --keys         a newer key list: the public status answer of the API, or its guard.keyManifest part
  --address      for the receiver of a payment link: your address as the link was made with it,
  --memo         its memo or tag if it has one,
  --nonce        and the link's nonce. The answer says whether this receipt is for a payment to that address.

exit code: 0 valid, 1 not valid, 2 wrong usage`;

/**
 * @param {string[]} words
 * @returns {{ file: string, options: Record<string, string> } | null}
 */
function readArguments(words) {
  /** @type {string[]} */
  const files = [];
  /** @type {Record<string, string>} */
  const options = {};
  for (let i = 0; i < words.length; i++) {
    const word = /** @type {string} */ (words[i]);
    const name = /^--(keys|address|memo|nonce)$/.exec(word)?.[1];
    if (name === undefined) {
      if (word.startsWith('--')) return null;
      files.push(word);
      continue;
    }
    const value = words[++i];
    if (value === undefined || name in options) return null;
    options[name] = value;
  }
  const [file] = files;
  if (file === undefined || files.length !== 1) return null;
  // The receiver's check needs the address and the nonce together.
  if (('address' in options) !== ('nonce' in options) || ('memo' in options && !('address' in options))) return null;
  return { file, options };
}

/**
 * A file as text. Some editors put a byte order mark at the start of a file; it is not part of the JSON.
 * @param {string} path
 * @returns {string}
 */
function readText(path) {
  return readFileSync(path, 'utf8').replace(/^\uFEFF/, '');
}

/**
 * @param {string[]} words the words after `node checker.mjs`
 * @returns {{ code: number, lines: string[] }}
 */
function run(words) {
  if (words.includes('--help') || words.includes('-h')) return { code: 0, lines: [USAGE] };
  const given = readArguments(words);
  if (!given) return { code: 2, lines: [USAGE] };
  let receipt;
  let newerKeys;
  try {
    receipt = readText(given.file);
    if (given.options.keys !== undefined) newerKeys = readText(given.options.keys);
  } catch (error) {
    return { code: 2, lines: [`cannot read the file: ${error instanceof Error ? error.message : String(error)}`] };
  }

  let keyList = bundledKeyList(keyListFile, rootKeys);
  const lines = [];
  if (newerKeys !== undefined) {
    const newer = readNewerKeyList(newerKeys, rootKeys, keyList);
    if (!newer.ok) return { code: 1, lines: ['The key list was not accepted.', explain(newer.reason), `Reason: ${newer.reason}`] };
    keyList = newer.keyList;
  }
  const report = checkReceipt(receipt, keyList);
  lines.push(...describe(report), `Checked against ${describeKeyList(keyList)}.`);
  let valid = report.valid;

  const { address, memo, nonce } = given.options;
  if (address !== undefined && nonce !== undefined) {
    const answer = checkReceiver(receipt, { address, memo: memo ?? null, nonce });
    if (answer === 'not_a_link_receipt') return { code: 2, lines: ['--address and --nonce are for the receipt of a payment-link order; this is not one.'] };
    lines.push(answer === 'yes' ? 'Receiver: yes, this receipt is for a payment to that address.' : 'Receiver: no, this receipt is not for a payment to that address with that nonce.');
    valid &&= answer === 'yes';
  }
  return { code: valid ? 0 : 1, lines };
}

const result = run(process.argv.slice(2));
process.stdout.write(`${result.lines.join('\n')}\n`);
process.exitCode = result.code;
