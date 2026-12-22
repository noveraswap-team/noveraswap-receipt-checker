// @ts-check
/**
 * The canonical payout target: one spelling for each place a payment can go.
 *
 * Many coins allow several spellings of one address (capital and small letters, an old and a new format). A payment
 * link's code is made from the address, so the address is first brought into one fixed spelling; otherwise two
 * spellings of one address would give two codes. For Monero the payment id belongs to the target, wherever it was
 * written.
 *
 * The rule is frozen with the tag of the link code (`noveraswap:payment-link:v1`): it does not change, so the code
 * of an existing link never changes.
 */
import { sameBytes, toHex } from './bytes.js';
import { keccak256, sha256 } from './crypto.js';

/** @import { AddressAndMemo } from './shapes.js' */

const MONERO_NETWORK = 'xmr';
/** Networks whose addresses are `0x` + 40 hex characters. */
const HEX_ADDRESS_NETWORKS = ['eth', 'base', 'arb', 'op', 'bsc', 'matic', 'avax', 'ftm', 'zksync', 'linea', 'scroll', 'gnosis', 'celo', 'cronos', 'mantle', 'blast', 'opbnb'];
/** The other networks whose address formats are known here. On any network not named, a hex address counts as hex. */
const OTHER_KNOWN_NETWORKS = ['btc', 'ltc', 'doge', 'bch', 'sol', 'trx', MONERO_NETWORK, 'xrp', 'xlm', 'atom', 'ton', 'ada', 'dot'];

/**
 * @param {string} destAsset the receiving coin, `<symbol>-<network>`
 * @param {string} address as typed
 * @param {string | null | undefined} memo the memo, tag or payment id typed with it, if any
 * @returns {AddressAndMemo | null} `null` when this is not one target: an empty address, or a Monero address that
 *   holds a payment id given together with a different payment id
 */
export function canonicalPayoutTarget(destAsset, address, memo) {
  const typed = address.trim();
  if (typed === '') return null;
  const typedMemo = memo === undefined || memo === null || memo.trim() === '' ? null : memo.trim();
  const network = /^[a-z0-9]{1,16}-([a-z0-9]{1,16})$/.exec(destAsset)?.[1];
  if (network === undefined) throw new TypeError('the receiving coin is written <symbol>-<network>');
  if (network !== MONERO_NETWORK) return { address: canonicalAddress(network, typed), extraId: typedMemo };

  const monero = decodeMoneroAddress(typed);
  if (monero === null) return { address: typed, extraId: typedMemo };
  // A payment id is 8 bytes, written as 16 hex characters in small letters.
  const paymentId = typedMemo !== null && /^[0-9a-fA-F]{16}$/.test(typedMemo) ? typedMemo.toLowerCase() : typedMemo;
  if (monero.paymentId === null) return { address: monero.standard, extraId: paymentId };
  if (paymentId !== null && paymentId !== monero.paymentId) return null;
  return { address: monero.standard, extraId: monero.paymentId };
}

/**
 * The one spelling of an address on a network other than Monero. An address that does not pass its format's own
 * check is left as typed.
 *
 * @param {string} network
 * @param {string} typed
 * @returns {string}
 */
function canonicalAddress(network, typed) {
  const hexNetwork = HEX_ADDRESS_NETWORKS.includes(network) || !OTHER_KNOWN_NETWORKS.includes(network);
  if (hexNetwork && /^0x[0-9a-fA-F]{40}$/.test(typed)) return typed.toLowerCase();
  if (/\s/.test(typed) || typed.length > 256) return typed;
  switch (network) {
    case 'btc':
      return segwitAddress(typed, 'bc') ?? typed;
    case 'ltc':
      return segwitAddress(typed, 'ltc') ?? typed;
    case 'bch':
      return bitcoinCashAddress(typed) ?? typed;
    case 'atom':
      return cosmosAddress(typed) ?? typed;
    case 'ada':
      return cardanoAddress(typed) ?? typed;
    case 'ton':
      return tonAddress(typed) ?? typed;
    default:
      return typed;
  }
}

// --- Bech32 (Bitcoin and Litecoin segwit addresses, Cosmos, Cardano): small letters ------------------------------

const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CHECK = 1;
const BECH32M_CHECK = 0x2bc830a3;

/**
 * @param {number[]} values
 * @returns {number}
 */
function bech32Polymod(values) {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let check = 1;
  for (const value of values) {
    const top = check >>> 25;
    check = ((check & 0x1ffffff) << 5) ^ value;
    generators.forEach((generator, i) => {
      if ((top >> i) & 1) check ^= generator;
    });
  }
  return check;
}

/**
 * Splits a Bech32 text in small letters into its prefix and its 5-bit words and says which of the two checksums it
 * carries. `null` when it is not Bech32.
 *
 * @param {string} lower
 * @param {number | null} longest
 * @returns {{ prefix: string, words: number[], check: number } | null}
 */
function bech32Decode(lower, longest) {
  if (lower.length < 8 || (longest !== null && lower.length > longest)) return null;
  const split = lower.lastIndexOf('1');
  if (split < 1 || lower.length - split - 1 < 6) return null;
  const prefix = lower.slice(0, split);
  const codes = Array.from(prefix, (character) => character.charCodeAt(0));
  if (codes.some((code) => code < 33 || code > 126)) return null;
  const values = Array.from(lower.slice(split + 1), (character) => BECH32.indexOf(character));
  if (values.includes(-1)) return null;
  const check = bech32Polymod([...codes.map((code) => code >> 5), 0, ...codes.map((code) => code & 31), ...values]);
  if (check !== BECH32_CHECK && check !== BECH32M_CHECK) return null;
  return { prefix, words: values.slice(0, -6), check };
}

/**
 * 5-bit words as bytes, with no bits left over. `null` when they do not fit.
 * @param {number[]} words
 * @returns {Uint8Array | null}
 */
function bytesOfWords(words) {
  let held = 0;
  let bits = 0;
  const bytes = [];
  for (const word of words) {
    held = ((held << 5) | word) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((held >> bits) & 0xff);
    }
  }
  if (bits >= 5 || (held & ((1 << bits) - 1)) !== 0) return null;
  return Uint8Array.from(bytes);
}

/**
 * Bytes as 5-bit words, the last one filled up with zero bits.
 * @param {Uint8Array} bytes
 * @returns {number[]}
 */
function wordsOfBytes(bytes) {
  let held = 0;
  let bits = 0;
  const words = [];
  for (const byte of bytes) {
    held = ((held << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((held >> bits) & 31);
    }
  }
  if (bits > 0) words.push((held << (5 - bits)) & 31);
  return words;
}

/**
 * @param {string} typed
 * @returns {boolean}
 */
function inOneCase(typed) {
  return typed === typed.toLowerCase() || typed === typed.toUpperCase();
}

/**
 * A segwit address (`bc1…`, `ltc1…`) in small letters; `null` when `typed` is not a valid one on this network. An
 * older Base58 address has one spelling only and stays as typed.
 *
 * @param {string} typed
 * @param {string} prefix
 * @returns {string | null}
 */
function segwitAddress(typed, prefix) {
  const lower = typed.toLowerCase();
  if (!inOneCase(typed) || !/^[a-z]{1,12}1[ac-hj-np-z02-9]{6,}$/.test(lower)) return null;
  const decoded = bech32Decode(lower, 90);
  if (!decoded || decoded.prefix !== prefix) return null;
  const [version, ...rest] = decoded.words;
  const program = bytesOfWords(rest);
  if (version === undefined || program === null) return null;
  // Version 0 holds 20 or 32 bytes and carries the first checksum; version 1 holds 32 bytes and carries the second.
  const version0 = version === 0 && decoded.check === BECH32_CHECK && (program.length === 20 || program.length === 32);
  const version1 = version === 1 && decoded.check === BECH32M_CHECK && program.length === 32;
  return version0 || version1 ? lower : null;
}

/**
 * @param {string} typed
 * @returns {string | null}
 */
function cosmosAddress(typed) {
  const lower = typed.toLowerCase();
  if (!inOneCase(typed)) return null;
  const decoded = bech32Decode(lower, 90);
  if (!decoded || decoded.check !== BECH32_CHECK || decoded.prefix !== 'cosmos') return null;
  return bytesOfWords(decoded.words)?.length === 20 ? lower : null;
}

/**
 * A Cardano address of the current kind (`addr1…`) in small letters. The older Base58 kind stays as typed.
 * @param {string} typed
 * @returns {string | null}
 */
function cardanoAddress(typed) {
  const lower = typed.toLowerCase();
  if (!(lower.startsWith('addr') || lower.startsWith('stake')) || !inOneCase(typed)) return null;
  const decoded = bech32Decode(lower, null);
  if (!decoded || decoded.check !== BECH32_CHECK || decoded.prefix !== 'addr') return null;
  const bytes = bytesOfWords(decoded.words);
  if (!bytes || bytes.length < 29) return null;
  const kind = /** @type {number} */ (bytes[0]) >> 4;
  const mainNetwork = (/** @type {number} */ (bytes[0]) & 15) === 1;
  if (kind > 7 || !mainNetwork) return null;
  if ((kind <= 3 && bytes.length !== 57) || (kind >= 6 && bytes.length !== 29)) return null;
  return lower;
}

// --- Base58 ------------------------------------------------------------------------------------------------------

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * A Base58 number as `size` bytes; `null` on a character outside the alphabet or a number that does not fit.
 * @param {string} written
 * @param {number} size
 * @returns {number[] | null}
 */
function base58Number(written, size) {
  let number = 0n;
  for (const character of written) {
    const digit = BASE58.indexOf(character);
    if (digit < 0) return null;
    number = number * 58n + BigInt(digit);
  }
  if (number >= 1n << BigInt(8 * size)) return null;
  const bytes = [];
  for (let i = size - 1; i >= 0; i--) bytes.push(Number((number >> BigInt(8 * i)) & 0xffn));
  return bytes;
}

/**
 * The 21 bytes (a version byte and a 20-byte hash) of a Base58Check address, as Bitcoin writes its older
 * addresses: 25 bytes, of which the last four are the start of the double SHA-256 of the first 21.
 *
 * @param {string} typed
 * @returns {Uint8Array | null}
 */
function base58Check21(typed) {
  const zeros = /^1*/.exec(typed)?.[0].length ?? 0;
  if (zeros > 25) return null;
  const rest = base58Number(typed.slice(zeros), 25 - zeros);
  // The digits after the leading `1`s (each of which is one zero byte) must fill the remaining bytes exactly.
  if (rest === null || rest[0] === 0) return null;
  const bytes = Uint8Array.from([...new Array(zeros).fill(0), ...rest]);
  const payload = bytes.slice(0, 21);
  return sameBytes(sha256(sha256(payload)).slice(0, 4), bytes.slice(21)) ? payload : null;
}

// --- Bitcoin Cash: the CashAddr spelling with its prefix ---------------------------------------------------------

/**
 * @param {number[]} values
 * @returns {bigint}
 */
function cashAddrPolymod(values) {
  const generators = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];
  let check = 1n;
  for (const value of values) {
    const top = check >> 35n;
    check = ((check & 0x07ffffffffn) << 5n) ^ BigInt(value);
    generators.forEach((generator, i) => {
      if ((top >> BigInt(i)) & 1n) check ^= generator;
    });
  }
  return check ^ 1n;
}

const CASHADDR_PREFIX = 'bitcoincash';
const CASHADDR_PREFIX_WORDS = [...Array.from(CASHADDR_PREFIX, (character) => character.charCodeAt(0) & 31), 0];

/**
 * @param {0 | 1} kind 0 pays to a key, 1 pays to a script
 * @param {Uint8Array} hash 20 bytes
 * @returns {string}
 */
function cashAddr(kind, hash) {
  const words = wordsOfBytes(Uint8Array.from([kind << 3, ...hash]));
  const check = cashAddrPolymod([...CASHADDR_PREFIX_WORDS, ...words, 0, 0, 0, 0, 0, 0, 0, 0]);
  const checkWords = Array.from({ length: 8 }, (_, i) => Number((check >> BigInt(5 * (7 - i))) & 31n));
  return `${CASHADDR_PREFIX}:${[...words, ...checkWords].map((word) => BECH32[word]).join('')}`;
}

/**
 * A Bitcoin Cash address in any of its spellings (the older Base58 one, CashAddr with or without `bitcoincash:`) as
 * CashAddr with the prefix; `null` when `typed` is not a valid one.
 *
 * @param {string} typed
 * @returns {string | null}
 */
function bitcoinCashAddress(typed) {
  const lower = typed.toLowerCase();
  const parts = lower.split(':');
  if (parts.length > 2) return null;
  if (parts.length === 2 || /^[qp][a-z0-9]{41}$/.test(lower)) {
    const body = /** @type {string} */ (parts.at(-1));
    if (!inOneCase(typed) || (parts.length === 2 && parts[0] !== CASHADDR_PREFIX) || body.length !== 42) return null;
    const words = Array.from(body, (character) => BECH32.indexOf(character));
    if (words.includes(-1) || cashAddrPolymod([...CASHADDR_PREFIX_WORDS, ...words]) !== 0n) return null;
    const bytes = bytesOfWords(words.slice(0, -8));
    if (!bytes || bytes.length !== 21) return null;
    const kind = (/** @type {number} */ (bytes[0]) >> 3) & 15;
    return kind === 0 || kind === 1 ? cashAddr(kind, bytes.slice(1)) : null;
  }
  const older = base58Check21(typed);
  if (!older) return null;
  if (older[0] === 0x00) return cashAddr(0, older.slice(1));
  if (older[0] === 0x05) return cashAddr(1, older.slice(1));
  return null;
}

// --- TON: the raw form `<workchain>:<64 hex>` --------------------------------------------------------------------

/**
 * CRC-16 (XModem).
 * @param {Uint8Array} bytes
 * @returns {number}
 */
function crc16(bytes) {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

/**
 * @param {string} typed
 * @returns {string | null}
 */
function tonAddress(typed) {
  const raw = /^(-1|0):([0-9a-fA-F]{64})$/.exec(typed);
  if (raw) return `${raw[1]}:${/** @type {string} */ (raw[2]).toLowerCase()}`;
  // The friendly form: 36 bytes as 48 Base64 characters, in the usual alphabet or the one for web addresses.
  if (typed.length !== 48 || !/^[A-Za-z0-9+/_-]+$/.test(typed)) return null;
  const alphabet = `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789${/[-_]/.test(typed) ? '-_' : '+/'}`;
  const sextets = Array.from(typed, (character) => alphabet.indexOf(character));
  if (sextets.includes(-1)) return null;
  const bytes = new Uint8Array(36);
  for (let i = 0; i < 12; i++) {
    const [a, b, c, d] = /** @type {[number, number, number, number]} */ (sextets.slice(i * 4, i * 4 + 4));
    bytes.set([(a << 2) | (b >> 4), ((b & 15) << 4) | (c >> 2), ((c & 3) << 6) | d], i * 3);
  }
  // A flag byte, the workchain, the 32-byte account, and a CRC-16 of those 34 bytes.
  const [flags, workchain] = /** @type {[number, number]} */ ([bytes[0], bytes[1]]);
  if (crc16(bytes.slice(0, 34)) !== (/** @type {number} */ (bytes[34]) << 8) + /** @type {number} */ (bytes[35])) return null;
  if (flags & 0x80 || ((flags & 0x7f) !== 0x11 && (flags & 0x7f) !== 0x51)) return null;
  if (workchain !== 0x00 && workchain !== 0xff) return null;
  return `${workchain === 0xff ? -1 : 0}:${toHex(bytes.slice(2, 34))}`;
}

// --- Monero ------------------------------------------------------------------------------------------------------

/** The first byte of an address on Monero's three networks: an ordinary address, one that holds a payment id. */
const MONERO_FIRST_BYTES = [
  { ordinary: [18, 42], withPaymentId: 19 },
  { ordinary: [53, 63], withPaymentId: 54 },
  { ordinary: [24, 36], withPaymentId: 25 },
];
/** Monero writes 8 bytes as 11 Base58 characters; a shorter last block has one of these sizes (characters: bytes). */
const MONERO_BLOCKS = /** @type {Record<number, number>} */ ({ 11: 8, 10: 7, 9: 6, 7: 5, 6: 4, 5: 3, 3: 2, 2: 1 });

/**
 * @param {string} written
 * @returns {Uint8Array | null}
 */
function moneroBase58Decode(written) {
  const bytes = [];
  for (let i = 0; i < written.length; i += 11) {
    const block = written.slice(i, i + 11);
    const size = MONERO_BLOCKS[block.length];
    const decoded = size === undefined ? null : base58Number(block, size);
    if (decoded === null) return null;
    bytes.push(...decoded);
  }
  return Uint8Array.from(bytes);
}

/**
 * @param {Uint8Array} bytes a multiple of 8 bytes and a last block of 5
 * @returns {string}
 */
function moneroBase58Encode(bytes) {
  let written = '';
  for (let i = 0; i < bytes.length; i += 8) {
    const block = bytes.slice(i, i + 8);
    let number = BigInt(`0x${toHex(block)}`);
    let characters = '';
    for (let j = 0; j < (block.length === 8 ? 11 : 7); j++) {
      characters = BASE58[Number(number % 58n)] + characters;
      number /= 58n;
    }
    written += characters;
  }
  return written;
}

/**
 * A Monero address is a first byte, two 32-byte keys, for one kind an 8-byte payment id, and the first four bytes
 * of the Keccak-256 of all that. An address that holds a payment id is the same account as the ordinary address
 * with the same keys.
 *
 * @param {string} typed
 * @returns {{ standard: string, paymentId: string | null } | null} `null` when `typed` is not a Monero address
 */
function decodeMoneroAddress(typed) {
  if (typed.length !== 95 && typed.length !== 106) return null;
  const bytes = moneroBase58Decode(typed);
  if (bytes === null || bytes.length < 69) return null;
  const body = bytes.slice(0, -4);
  if (!sameBytes(keccak256(body).slice(0, 4), bytes.slice(-4))) return null;
  const first = /** @type {number} */ (body[0]);
  for (const network of MONERO_FIRST_BYTES) {
    if (network.ordinary.includes(first)) return body.length === 65 ? { standard: typed, paymentId: null } : null;
    if (network.withPaymentId !== first) continue;
    if (body.length !== 73) return null;
    const ordinary = Uint8Array.from([/** @type {number} */ (network.ordinary[0]), ...body.slice(1, 65)]);
    const standard = moneroBase58Encode(Uint8Array.from([...ordinary, ...keccak256(ordinary).slice(0, 4)]));
    return { standard, paymentId: toHex(body.slice(65, 73)) };
  }
  return null;
}
