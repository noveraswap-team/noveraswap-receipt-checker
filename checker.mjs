// NoveraSwap receipt checker, on the command line: node checker.mjs receipt.json
// It reads the files it is given and makes no network request. `node checker.mjs --help` shows the options.
// This file is made by src/build.mjs from src/, vendor/ and keys/. Do not edit it: change the source and build again.
import { readFileSync } from 'node:fs';

// ---- keys/key-list.json ----
const __keys_key_list_json = {
  "sequence": 1,
  "issuedAt": "2026-11-05T17:53:22.000Z",
  "keys": [
    {
      "keyId": "gk1",
      "publicKey": "019f0d1afada2b8e9bc8cdf2b02d0fefcd01d3cfbdd7a5b20963403634969498",
      "validFrom": "2026-11-05T17:53:22.000Z",
      "validUntil": null,
      "status": "active"
    }
  ],
  "rootKeyId": "root1",
  "rootSignature": "ed25519:1cfd043eab4e6e9dbd9476213acdafd4959b8aee96f1d0530c7e8060b89a4b664301c43879726035878d66d6fd2ca632960e5b9f142c045aec5457faf4054c07"
};

// ---- keys/root-keys.json ----
const __keys_root_keys_json = [
  {
    "keyId": "root1",
    "publicKey": "1a5062c811d59b5a85fcbc918f750bcf45c3ab7c32bc4aecbd4423099c69e708"
  }
];

// ---- src/bytes.js ----
const __src_bytes_js = (() => {
// @ts-check
/** Small helpers for bytes. */

const encoder = new TextEncoder();

/**
 * The UTF-8 bytes of a text.
 * @param {string} text
 * @returns {Uint8Array}
 */
function utf8(text) {
  return encoder.encode(text);
}

/**
 * Bytes as lower-case hex, two characters for each byte.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function toHex(bytes) {
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

/**
 * Hex as bytes: every two characters are one byte.
 * @param {string} hex
 * @returns {Uint8Array}
 */
function fromHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new TypeError('not hex');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

/**
 * Are the two byte strings the same?
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function sameBytes(a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** Crockford base32: the digits and the capital letters without I, L, O and U. */
const CROCKFORD32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * The number written by `hex` as `count` Crockford base32 characters (five bits each), most significant first.
 * @param {string} hex
 * @param {number} count
 * @returns {string}
 */
function crockford32(hex, count) {
  let number = BigInt(`0x${hex}`);
  let text = '';
  for (let i = 0; i < count; i++) {
    text = CROCKFORD32[Number(number & 31n)] + text;
    number >>= 5n;
  }
  return text;
}
return { utf8, toHex, fromHex, sameBytes, crockford32 };
})();

// ---- src/canonical.js ----
const __src_canonical_js = (() => {
// @ts-check
/**
 * Canonical JSON (RFC 8785, "JCS").
 *
 * Whatever is hashed or signed is first written in this one form, so that everybody hashes and signs the same bytes:
 *
 *   - no spaces and no line breaks;
 *   - the members of an object in sorted order (by UTF-16 code units, which is how JavaScript compares strings);
 *   - strings and numbers exactly as JSON.stringify writes them.
 *
 * The text is then encoded as UTF-8. A value JSON cannot hold is refused, never left out.
 *
 * @param {unknown} value
 * @returns {string}
 */
function canonicalJson(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical JSON cannot hold this number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object') {
    const members = /** @type {Record<string, unknown>} */ (value);
    const names = Object.keys(members).sort();
    return `{${names.map((name) => `${JSON.stringify(name)}:${canonicalJson(members[name])}`).join(',')}}`;
  }
  throw new TypeError(`canonical JSON cannot hold a value of type ${typeof value}`);
}
return { canonicalJson };
})();

// ---- vendor/noble-ed25519/index.js ----
const __vendor_noble_ed25519_index_js = (() => {
/*! noble-ed25519 - MIT License (c) 2019 Paul Miller (paulmillr.com) */
/**
 * 5KB JS implementation of ed25519 EdDSA signatures.
 * Targets RFC8032, FIPS 186-5, and ZIP215 behavior.
 * @module
 * @example
 * ```js
import * as ed from '@noble/ed25519';
(async () => {
  const secretKey = ed.utils.randomSecretKey();
  const message = Uint8Array.from([0xab, 0xbc, 0xcd, 0xde]);
  const pubKey = await ed.getPublicKeyAsync(secretKey); // Sync methods are also present
  const signature = await ed.signAsync(message, secretKey);
  const isValid = await ed.verifyAsync(signature, message, pubKey);
})();
```
 */
/**
 * Curve params. edwards25519 uses the RFC equation `-x² + y² = 1 + dx²y²`.
 * The stored `a` literal below is `p - 1`, i.e. the field-element encoding of RFC `a = -1`.
 * * P = `2n**255n - 19n` // field over which calculations are done
 * * N = `2n**252n + 27742317777372353535851937790883648493n` // prime-order subgroup order
 * * h = 8 // cofactor
 * * a = `Fp.create(BigInt(-1))` // equation param, stored here as `p - 1`
 * * d = -121665/121666 a.k.a. `Fp.neg(121665 * Fp.inv(121666))` // equation param
 * * Gx, Gy are coordinates of Generator / base point
 *
 * Mirror noble-curves: Point.CURVE() exposes shared params, but callers must not be able to mutate
 * that shared view and desynchronize it from the arithmetic constants captured below.
 */
const freeze = Object.freeze;
const P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn;
const N = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
const _d = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3n;
const Gx = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51an;
const Gy = 0x6666666666666666666666666666666666666666666666666666666666666658n;
const _a = P - 1n; // field-element encoding of RFC `a = -1`
const ed25519_CURVE = freeze({
    p: P,
    n: N,
    h: 8n,
    a: _a,
    d: _d,
    Gx,
    Gy,
});
// Shared 32-byte encoded width for Ed25519 points, scalars, signatures/2, and keys. Named LEN
// rather than RFC 8032's `L`, which names the group order (stored here as `N`).
const LEN = 32;
// Helpers and Precomputes sections are reused between libraries
// ## Helpers
// ----------
/** Checks if something is Uint8Array. Be careful: nodejs Buffer will return true. */
const isBytes = (a) => {
    // Plain `instanceof Uint8Array` is too strict for some Buffer / proxy / cross-realm cases.
    // The fallback still requires a real ArrayBuffer view, so plain
    // JSON-deserialized `{ constructor: ... }` spoofing is rejected, and
    // `BYTES_PER_ELEMENT === 1` keeps the fallback on byte-oriented views.
    return (a instanceof Uint8Array ||
        (ArrayBuffer.isView(a) &&
            a.constructor.name === 'Uint8Array' &&
            a.BYTES_PER_ELEMENT === 1));
};
/** Asserts something is Bytes. */
const abytes = (value, length, title = '') => {
    // Success path first: this runs at the start of every update() / digestInto(), and the
    // common `abytes(data)` form must not pay for length handling it does not use.
    if (isBytes(value) && (length === undefined || value.length === length))
        return value;
    // Error path: recompute freely to build the exact message.
    const bytes = isBytes(value);
    const ofLen = length !== undefined ? ` of length ${length}` : '';
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = (title ? `"${title}" ` : '') + 'expected Uint8Array' + ofLen + ', got ' + got;
    if (!bytes)
        throw new TypeError(message);
    throw new RangeError(message);
};
// Validate, then take one owned copy, so later caller mutation cannot be observed — e.g. cannot
// make sign()'s nonce derivation and challenge derivation see different messages.
const snapshotBytes = (value, title = '', length) => Uint8Array.from(abytes(value, length, title));
// Callers keep values non-negative and within the requested width; padStart() won't truncate over-wide inputs.
const padh = (n, pad) => n.toString(16).padStart(pad, '0');
/** Convert byte array to hex string. */
const bytesToHex = (bytes) => {
    let hex = '';
    for (const byte of abytes(bytes))
        hex += padh(byte, 2);
    return hex;
};
/** Convert hex string to byte array. */
const hexToBytes = (hex) => {
    const e = 'hex invalid'; // Strict ASCII hex only, with one generic error for parse failures.
    if (typeof hex !== 'string')
        throw new TypeError(e);
    if (hex.length % 2 || !/^[\da-f]*$/i.test(hex))
        throw new RangeError(e);
    const array = new Uint8Array(hex.length / 2);
    for (let ai = 0, hi = 0; ai < array.length; ai++, hi += 2) {
        const n1 = hex.charCodeAt(hi);
        const n2 = hex.charCodeAt(hi + 1);
        // Regex guarantees ASCII. For 0..9/A..F/a..f, this maps char codes to 0..15.
        array[ai] = ((n1 & 15) + (n1 >> 6) * 9) * 16 + (n2 & 15) + (n2 >> 6) * 9;
    }
    return array;
};
// WebCrypto is available in all modern environments
/** Copies several Uint8Arrays into one. */
const concatBytes = (...arrays) => {
    let sum = 0;
    for (const a of arrays)
        sum += abytes(a).length;
    const res = new Uint8Array(sum);
    let pad = 0;
    for (const a of arrays) {
        res.set(a, pad);
        pad += a.length;
    }
    return res;
};
/**
 * WebCrypto OS-level CSPRNG (random number generator).
 * Will throw when not available; large-request ceilings are delegated to getRandomValues().
 */
const randomBytes = (len = LEN) => {
    const c = globalThis?.crypto;
    if (typeof c?.getRandomValues !== 'function')
        throw new Error('crypto.getRandomValues must be defined, consider polyfill');
    return c.getRandomValues(new Uint8Array(len));
};
/** Inclusive-lower, exclusive-upper bigint range assertion. */
const arange = (n, min, max, msg = 'bad number: out of range') => {
    if (typeof n !== 'bigint')
        throw new TypeError(msg);
    if (min <= n && n < max)
        return n;
    throw new RangeError(msg);
};
/** Canonical modular reduction. Callers must provide a positive modulus. */
const mod = (a, b = P) => ((a %= b) >= 0n ? a : b + a);
// Low-255-bit mask used by the `2^255 - 19` fast reduction in `modP(...)`.
const P_MASK = (1n << 255n) - 1n;
// Fast reduction for the special prime `2^255 - 19`. This path assumes nonnegative inputs; the
// generic fallback would simply be `mod(num, P)`.
const modP = (num) => {
    if (num < 0n)
        throw new RangeError('negative coordinate');
    let r = (num >> 255n) * 19n + (num & P_MASK);
    r = (r >> 255n) * 19n + (r & P_MASK);
    return r % P;
};
// Reduce modulo the subgroup order stored in implementation constant `N` (RFC 8032's `L`).
const modN = (a) => mod(a, N);
/** Modular inversion using extended euclidean GCD. Variable-time (non-CT). */
const invert = (number, modulo) => {
    if (number === 0n)
        throw new Error('invert: expected non-zero number');
    // modulo = 1 is the zero ring: gcd(x, 1) = 1 makes the loop below "succeed" and return the
    // useless inverse 0. Reject it like pow() and invertCt() do.
    if (modulo <= 1n)
        throw new Error('invert: expected modulus > 1, got ' + modulo);
    // This is variable-time: the loop count depends on `number`.
    let a = mod(number, modulo);
    let b = modulo;
    // Only the Bézout coefficient of `number` (x/u chain) is tracked; the coefficient of `modulo`
    // never affects the output, so it is not computed.
    // prettier-ignore
    let x = 0n, u = 1n;
    while (a !== 0n) {
        const q = b / a;
        const r = b - a * q;
        const m = x - u * q;
        // prettier-ignore
        b = a, a = r, x = u, u = m;
    }
    const gcd = b;
    if (gcd !== 1n)
        throw new Error('invert: does not exist');
    return mod(x, modulo);
};
// Dynamic lookup keeps sync/async hash providers configurable at runtime. Both exported slots are
// caller-owned and may be unset; wrapper helpers use this lookup first and then enforce the digest
// contract instead of trusting provider output.
const _hash = (name) => {
    // @ts-ignore
    const fn = hashes[name];
    if (typeof fn !== 'function')
        throw new Error('hashes.' + name + ' not set');
    return fn;
};
// All exported provider slots are caller-configurable and may be unset or return arbitrary values,
// so wrapper helpers must enforce the exact 64-byte SHA-512 digest contract instead of trusting providers.
const callHash = (name, ...m) => abytes(_hash(name)(concatBytes(...m)), 64, 'digest');
const callHashAsync = async (name, ...m) => abytes(await _hash(name)(concatBytes(...m)), 64, 'digest');
/**
 * SHA-512 helper used by the synchronous API.
 * @param msg - Message bytes to hash.
 * @returns 64-byte SHA-512 digest.
 * @example
 * Hash message bytes after wiring the synchronous SHA-512 implementation.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 * import { sha512 } from '@noble/hashes/sha2.js';
 *
 * ed.hashes.sha512 = sha512;
 * const digest = ed.hash(new Uint8Array([1, 2, 3]));
 * ```
 */
// Public helper validates the message boundary explicitly; the configured provider is still looked
// up dynamically and its output is checked with `callHash(...)`.
const hash = (msg) => callHash('sha512', abytes(msg, undefined, 'message'));
// Runtime class guard: this is `instanceof Point`, so cross-realm / duplicate-bundle Point objects
// are rejected even if they are structurally identical.
const apoint = (p) => {
    if (p instanceof Point)
        return p;
    throw new TypeError('Point expected');
};
// ## End of Helpers
// -----------------
// Exclusive upper bound `2^256` used by 32-byte decode/serialization range checks.
const B256 = 2n ** 256n;
/**
 * Point in XYZT extended coordinates.
 * @param X - X coordinate.
 * @param Y - Y coordinate.
 * @param Z - Projective Z coordinate.
 * @param T - Cached cross-product term.
 * @example
 * Do point arithmetic with the built-in base point and encode the result as hex.
 *
 * ```ts
 * const hex = Point.BASE.double().toHex();
 * ```
 */
class Point {
    static BASE;
    static ZERO;
    X;
    Y;
    Z;
    T;
    // Constructor only bounds-checks and freezes XYZT coordinates; it does not prove the point is
    // on-curve or that T matches X*Y/Z.
    constructor(X, Y, Z, T) {
        const max = B256;
        this.X = arange(X, 0n, max);
        this.Y = arange(Y, 0n, max);
        this.Z = arange(Z, 1n, max);
        this.T = arange(T, 0n, max);
        freeze(this);
    }
    static CURVE() {
        return ed25519_CURVE;
    }
    static fromAffine(p) {
        return new Point(p.x, p.y, 1n, modP(p.x * p.y));
    }
    /** RFC8032 5.1.3: Uint8Array to Point. */
    static fromBytes(bytes, zip215 = false) {
        const normed = snapshotBytes(bytes, 'point', LEN); // owned copy: sign-bit mask below mutates it
        // adjust first LE byte = last BE byte
        const lastByte = normed[31];
        normed[31] = lastByte & ~0x80;
        const y = bytesToNumberLE(normed);
        // After clearing the sign bit, parsed `y` is always < 2^255. ZIP-215 still accepts the full
        // post-mask range here, while strict RFC8032 decoding further requires `y < p`.
        if (!zip215)
            arange(y, 0n, P);
        const y2 = modP(y * y); // y²
        const u = mod(y2 - 1n); // u=y²-1
        const v = modP(_d * y2 + 1n); // v=dy²+1
        let { isValid, value: x } = uvRatio(u, v); // (uv³)(uv⁷)^(p-5)/8; square root
        if (!isValid)
            throw new Error('bad point: y not sqrt'); // not square root: bad point
        const isLastByteOdd = !!(lastByte & 0x80); // x_0, last bit
        // ZIP-215-compatible decoding keeps the x=0 / sign-bit=1 encoding accepted; strict RFC 8032
        // rejects it, but the vendored ZIP-215 compliance vectors include this form in A/R bytes.
        if (!zip215 && x === 0n && isLastByteOdd)
            throw new Error('bad point: x==0, isLastByteOdd'); // x=0, x_0=1
        if (isLastByteOdd !== !!(x & 1n))
            x = mod(-x); // adjust sign of x coordinate
        return new Point(x, y, 1n, modP(x * y)); // Z=1, T=xy
    }
    static fromHex(hex, zip215) {
        return Point.fromBytes(hexToBytes(hex), zip215);
    }
    get x() {
        return this.toAffine().x;
    }
    get y() {
        return this.toAffine().y;
    }
    /** Checks if the point is valid and on-curve. */
    assertValidity() {
        const a = _a;
        const d = _d;
        const p = this;
        // Intentional stricter-than-on-curve policy: reject ZERO by default because many protocols
        // require a non-zero point, and silently accepting identity points is a common caller mistake.
        if (p.is0())
            throw new Error('bad point: ZERO');
        // Equation in affine coordinates: ax² + y² = 1 + dx²y²
        // Equation in projective coordinates (X/Z, Y/Z, Z):  (aX² + Y²)Z² = Z⁴ + dX²Y²
        const { X, Y, Z, T } = p;
        const X2 = modP(X * X); // X²
        const Y2 = modP(Y * Y); // Y²
        const Z2 = modP(Z * Z); // Z²
        const Z4 = modP(Z2 * Z2); // Z⁴
        const aX2 = modP(X2 * a); // aX²
        const left = modP(Z2 * (aX2 + Y2)); // (aX² + Y²)Z²
        const right = mod(Z4 + modP(d * modP(X2 * Y2))); // Z⁴ + dX²Y²
        if (left !== right)
            throw new Error('bad point: equation left != right (1)');
        // In Extended coordinates we also have T, which is x*y=T/Z: check X*Y == Z*T
        const XY = modP(X * Y);
        const ZT = modP(Z * T);
        if (XY !== ZT)
            throw new Error('bad point: equation left != right (2)');
        return this;
    }
    /** Equality check: compare points P&Q. */
    equals(other) {
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = apoint(other); // checks class equality
        return modP(X1 * Z2) === modP(X2 * Z1) && modP(Y1 * Z2) === modP(Y2 * Z1);
    }
    is0() {
        return this.equals(I);
    }
    /** Flip point over y coordinate. */
    negate() {
        return new Point(mod(-this.X), this.Y, this.Z, mod(-this.T));
    }
    /** Point doubling. Complete formula. Cost: `4M + 4S + 1*a + 6add + 1*2`. */
    double() {
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const a = _a;
        // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
        const A = modP(X1 * X1);
        const B = modP(Y1 * Y1);
        const C = modP(2n * Z1 * Z1);
        const D = modP(a * A);
        const x1y1 = mod(X1 + Y1);
        const E = mod(modP(x1y1 * x1y1) - A - B);
        const G = mod(D + B);
        const F = mod(G - C);
        const H = mod(D - B);
        const X3 = modP(E * F);
        const Y3 = modP(G * H);
        const T3 = modP(E * H);
        const Z3 = modP(F * G);
        return new Point(X3, Y3, Z3, T3);
    }
    /** Point addition. Complete formula. Cost: `9M + 1*a + 1*d + 7add`. */
    add(other) {
        const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
        const { X: X2, Y: Y2, Z: Z2, T: T2 } = apoint(other); // doesn't check if other on-curve
        const a = _a;
        const d = _d;
        // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
        const A = modP(X1 * X2);
        const B = modP(Y1 * Y2);
        const C = modP(modP(T1 * d) * T2);
        const D = modP(Z1 * Z2);
        const E = mod(modP(mod(X1 + Y1) * mod(X2 + Y2)) - A - B);
        const F = mod(D - C);
        const G = mod(D + C);
        const H = mod(B - modP(a * A));
        const X3 = modP(E * F);
        const Y3 = modP(G * H);
        const T3 = modP(E * H);
        const Z3 = modP(F * G);
        return new Point(X3, Y3, Z3, T3);
    }
    subtract(other) {
        return this.add(apoint(other).negate());
    }
    /**
     * Point-by-scalar multiplication. Safe mode requires `1 <= n < CURVE.n`.
     * Unsafe mode additionally permits `n = 0` and returns the identity point for that case.
     * Uses {@link wNAF} for base point.
     * Uses fake point to mitigate side-channel leakage.
     * @param n - scalar by which point is multiplied
     * @param safe - safe mode guards against timing attacks; unsafe mode is faster
     */
    multiply(n, safe = true) {
        // Mirror noble-curves: unsafe mode still validates scalar range first, but intentionally keeps
        // `n = 0` as the one extra accepted case used by verification-style callers.
        if (!safe && n === 0n)
            return I;
        arange(n, 1n, N);
        if (!safe && this.is0())
            return I;
        if (n === 1n)
            return this;
        if (this.equals(G))
            return wNAF(n).p;
        // init result point & fake point
        let p = I;
        let f = G;
        let d = this;
        // Safe mode always runs 256 iterations so ladder length can't leak the scalar's
        // leading zero bits; unsafe mode stops at the top set bit for speed.
        for (let i = 0; safe ? i < 256 : n > 0n; i++) {
            // if bit is present, add to point
            // if not present, add to fake, for timing safety
            if (n & 1n)
                p = p.add(d);
            else if (safe)
                f = f.add(d);
            d = d.double();
            n >>= 1n;
        }
        return p;
    }
    multiplyUnsafe(scalar) {
        return this.multiply(scalar, false);
    }
    /** Convert point to 2d xy affine point. (X, Y, Z) ∋ (x=X/Z, y=Y/Z) */
    toAffine() {
        const { X, Y, Z } = this;
        // Fast-path only for the identity point; all other inputs still go through inversion.
        if (this.equals(I))
            return { x: 0n, y: 1n };
        const iz = invert(Z, P);
        // (Z * Z^-1) must be 1, otherwise bad math
        if (modP(Z * iz) !== 1n)
            throw new Error('invalid inverse');
        // x = X*Z^-1; y = Y*Z^-1
        return { x: modP(X * iz), y: modP(Y * iz) };
    }
    toBytes() {
        const { x, y } = this.toAffine();
        const b = numTo32bLE(y);
        // store sign in first LE byte
        b[31] |= x & 1n ? 0x80 : 0;
        return b;
    }
    toHex() {
        return bytesToHex(this.toBytes());
    }
    clearCofactor() {
        return this.multiply(8n, false); // h = 8
    }
    isSmallOrder() {
        return this.clearCofactor().is0();
    }
    isTorsionFree() {
        // Multiply by big number N. We can't `mul(N)` because of checks. Instead, we `mul(N/2)*2+1`;
        // N is odd, so N/2 truncates and the final `add(this)` is always needed.
        return this.multiply(N / 2n, false)
            .double()
            .add(this)
            .is0();
    }
}
/** Generator / base point */
const G = new Point(Gx, Gy, 1n, mod(Gx * Gy));
/** Identity / zero point */
const I = new Point(0n, 1n, 1n, 0n);
// Static aliases
Point.BASE = G;
Point.ZERO = I;
const numTo32bLE = (num) => hexToBytes(padh(arange(num, 0n, B256), 64)).reverse();
// Caller-enforced width: some sites require 32-byte RFC encodings, while others intentionally feed
// wider SHA-512 output chunks through the same little-endian parser.
const bytesToNumberLE = (b) => BigInt('0x' + bytesToHex(Uint8Array.from(abytes(b)).reverse()));
const pow2 = (x, power) => {
    // pow2(x, 4) == x^(2^4)
    // Negative `power` values are not rejected here and currently leave `x` unchanged.
    let r = x;
    while (power-- > 0) {
        r = modP(r * r);
    }
    return r;
};
// prettier-ignore
const pow_2_252_3 = (x) => {
    const x2 = modP(x * x); // x^2,       bits 1
    const b2 = modP(x2 * x); // x^3,       bits 11
    const b4 = modP(pow2(b2, 2) * b2); // x^(2^4-1), bits 1111
    const b5 = modP(pow2(b4, 1) * x); // x^(2^5-1), bits 11111
    const b10 = modP(pow2(b5, 5) * b5); // x^(2^10-1)
    const b20 = modP(pow2(b10, 10) * b10); // x^(2^20-1)
    const b40 = modP(pow2(b20, 20) * b20); // x^(2^40-1)
    const b80 = modP(pow2(b40, 40) * b40); // x^(2^80-1)
    const b160 = modP(pow2(b80, 80) * b80); // x^(2^160-1)
    const b240 = modP(pow2(b160, 80) * b80); // x^(2^240-1)
    const b250 = modP(pow2(b240, 10) * b10); // x^(2^250-1)
    return modP(pow2(b250, 2) * x); // x^((p-5)/8), used by RFC8032 point decode
};
const RM1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0n; // 2^((p-1)/4) = sqrt(-1)
// RFC8032 §5.1.3 square-root helper for point decompression. `value` is only meaningful when
// `isValid` is true; callers are also expected to pass canonical field elements with non-zero `v`.
// prettier-ignore
const uvRatio = (u, v) => {
    const v3 = modP(v * modP(v * v)); // v³
    const v7 = modP(modP(v3 * v3) * v); // v⁷
    const pow = pow_2_252_3(modP(u * v7)); // (uv⁷)^(p-5)/8
    let x = modP(u * modP(v3 * pow)); // (uv³)(uv⁷)^(p-5)/8
    const vx2 = modP(v * modP(x * x)); // vx²
    const root1 = x; // First root candidate
    const root2 = modP(x * RM1); // Second root candidate; RM1 is √-1
    const useRoot1 = vx2 === u; // If vx² = u (mod p), x is a square root
    const useRoot2 = vx2 === mod(-u); // If vx² = -u, set x <-- x * 2^((p-1)/4)
    const noRoot = vx2 === mod(-u * RM1); // There is no valid root, vx² = -u√-1
    if (useRoot1)
        x = root1;
    if (useRoot2 || noRoot)
        x = root2; // We return root2 anyway, for const-time
    if ((mod(x) & 1n) === 1n)
        x = mod(-x); // edIsNegative
    return { isValid: useRoot1 || useRoot2, value: x };
};
// Reduce a little-endian byte string modulo the subgroup order `N` (RFC 8032's `L`); the `hash`
// param name reflects the common caller shape, not an input restriction.
const modL_LE = (hash) => modN(bytesToNumberLE(hash));
// RFC8032 5.1.5. Split the 64-byte hashed seed into the clamped scalar half and nonce prefix.
const hashedToExtK = (hashed) => {
    // slice creates a copy, unlike subarray
    const copy = snapshotBytes(hashed);
    const head = copy.slice(0, 32);
    head[0] &= 248; // Clamp bits: 0b1111_1000
    head[31] &= 127; // 0b0111_1111
    head[31] |= 64; // 0b0100_0000
    const prefix = copy.slice(32); // secret key "prefix"
    // RFC words this as `[s]B`; reducing the clamped little-endian scalar modulo `N` is equivalent
    // for base-point multiplication because `G` already has subgroup order `N`.
    const scalar = modL_LE(head);
    const point = G.multiply(scalar); // public key point
    const pointBytes = point.toBytes(); // point serialized to Uint8Array
    return { head, prefix, scalar, point, pointBytes };
};
// RFC8032 5.1.5; getPublicKey async, sync. Hash secret key and extract point.
const getExtendedPublicKeyAsync = (secretKey) => callHashAsync('sha512Async', abytes(secretKey, LEN, 'secretKey')).then(hashedToExtK);
const getExtendedPublicKey = (secretKey) => hashedToExtK(callHash('sha512', abytes(secretKey, LEN, 'secretKey')));
/**
 * Creates a 32-byte Ed25519 public key from the RFC 8032 32-byte secret-key seed. Async.
 * @param secretKey - 32-byte RFC 8032 secret-key seed, not a 64-byte expanded secret key.
 * @returns 32-byte public key.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Derive the public key bytes for a newly generated signer secret.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 *
 * const secretKey = ed.utils.randomSecretKey();
 * const publicKey = await ed.getPublicKeyAsync(secretKey);
 * ```
 */
const getPublicKeyAsync = (secretKey) => getExtendedPublicKeyAsync(secretKey).then((p) => p.pointBytes);
/**
 * Creates a 32-byte Ed25519 public key from the RFC 8032 32-byte secret-key seed.
 * To use, set `hashes.sha512` first.
 * @param secretKey - 32-byte RFC 8032 secret-key seed, not a 64-byte expanded secret key.
 * @returns 32-byte public key.
 * @throws If synchronous SHA-512 has not been configured in `hashes`. {@link Error}
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Derive the public key entirely through the synchronous API.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 * import { sha512 } from '@noble/hashes/sha2.js';
 *
 * ed.hashes.sha512 = sha512;
 * const secretKey = ed.utils.randomSecretKey();
 * const publicKey = ed.getPublicKey(secretKey);
 * ```
 */
const getPublicKey = (secretKey) => getExtendedPublicKey(secretKey).pointBytes;
const hashFinishAsync = async (res) => res[1](await callHashAsync('sha512Async', res[0]));
const hashFinishSync = (res) => res[1](callHash('sha512', res[0]));
// Code, shared between sync & async sign
const _sign = (e, rBytes, msg) => {
    const { pointBytes: A, scalar: s } = e;
    const r = modL_LE(rBytes); // r was created outside, reduce it modulo L
    // RFC 8032 5.1.6 allows r mod L = 0, and SUPERCOP ref10 accepts the resulting identity-point
    // signature.
    // We intentionally keep the safe multiply() rejection here so a miswired all-zero SHA-512 provider
    // fails loudly instead of silently producing a degenerate signature.
    const R = G.multiply(r).toBytes(); // R = [r]B
    const hashable = concatBytes(R, A, msg); // dom2(F, C) || R || A || PH(M)
    const finish = (hashed) => {
        // k = SHA512(dom2(F, C) || R || A || PH(M))
        const S = modN(r + modL_LE(hashed) * s); // S = (r + k * s) mod L; 0 <= s < l
        return abytes(concatBytes(R, numTo32bLE(S)), 64); // 64-byte sig: 32-byte encoded R point || 32-byte LE(S)
    };
    return [hashable, finish];
};
/**
 * Signs message using secret key. Async.
 * Follows RFC8032 5.1.6.
 * @param message - Message bytes to sign.
 * @param secretKey - 32-byte RFC 8032 secret-key seed, not a 64-byte expanded secret key.
 * @returns 64-byte Ed25519 signature.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Sign an arbitrary message with a fresh Ed25519 secret key.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 *
 * const secretKey = ed.utils.randomSecretKey();
 * const message = new Uint8Array([1, 2, 3]);
 * const signature = await ed.signAsync(message, secretKey);
 * ```
 */
const signAsync = async (message, secretKey) => {
    const m = snapshotBytes(message, 'message');
    const e = await getExtendedPublicKeyAsync(secretKey);
    // r = SHA512(dom2(F, C) || prefix || PH(M)); then generate R, k, S and the signature.
    return hashFinishAsync(_sign(e, await callHashAsync('sha512Async', e.prefix, m), m));
};
/**
 * Signs message using secret key. To use, set `hashes.sha512` first.
 * Follows RFC8032 5.1.6.
 * @param message - Message bytes to sign.
 * @param secretKey - 32-byte RFC 8032 secret-key seed, not a 64-byte expanded secret key.
 * @returns 64-byte Ed25519 signature.
 * @throws If synchronous SHA-512 has not been configured in `hashes`. {@link Error}
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Use the sync API when you've wired a SHA-512 implementation yourself.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 * import { sha512 } from '@noble/hashes/sha2.js';
 *
 * ed.hashes.sha512 = sha512;
 * const secretKey = ed.utils.randomSecretKey();
 * const signature = ed.sign(new Uint8Array([1, 2, 3]), secretKey);
 * ```
 */
const sign = (message, secretKey) => {
    const m = snapshotBytes(message, 'message');
    const e = getExtendedPublicKey(secretKey);
    // r = SHA512(dom2(F, C) || prefix || PH(M)); then generate R, k, S and the signature.
    return hashFinishSync(_sign(e, callHash('sha512', e.prefix, m), m));
};
// Exported defaults favor ZIP-215 interoperability semantics; callers must opt into the stricter
// branch with `{ zip215: false }`.
// Preserves the exported ZIP-215 default for `{}` / `{ zip215: undefined }`, not just omitted opts.
const getZip215 = (options) => {
    if (options === null || typeof options !== 'object')
        throw new TypeError('expected valid options object');
    return options.zip215 ?? true;
};
const _verify = (sig, msg, publicKey, options) => {
    sig = abytes(sig, 64, 'signature'); // Signature hex str/Bytes, must be 64 bytes
    msg = abytes(msg, undefined, 'message'); // Message hex str/Bytes
    publicKey = abytes(publicKey, LEN, 'publicKey');
    const zip215 = getZip215(options);
    // zip215=false keeps the library's stricter branch, which still canonicalizes `R` / `A` before
    // hashing and rejects small-order public keys earlier than pure RFC8032 text would require.
    const r = sig.subarray(0, LEN);
    const s = bytesToNumberLE(sig.subarray(LEN, 64)); // Decode second half as an integer S;
    let A, R, SB;
    let hashable = Uint8Array.of();
    let finished = false;
    try {
        // zip215=true is good for consensus-critical apps. =false follows RFC8032 / NIST186-5.
        // zip215=true:  0 <= y < MASK (2^256 for ed25519)
        // zip215=false: 0 <= y < P (2^255-19 for ed25519)
        A = Point.fromBytes(publicKey, zip215);
        R = Point.fromBytes(r, zip215);
        SB = G.multiply(s, false); // 0 <= s < l is done inside
        // ZIP-215 accepts noncanonical / unreduced point encodings, so the challenge hash must use the
        // exact signature/public-key bytes rather than canonicalized re-encodings of the decoded points.
        hashable = concatBytes(r, publicKey, msg); // dom2(F, C) || R || A || PH(M)
        finished = true;
    }
    catch (error) { }
    const finish = (hashed) => {
        if (!finished)
            return false;
        // Policy: strict mode intentionally rejects all small-order public keys, even though the raw RFC
        // equation text is looser here. This matches libsodium and avoids weak / ambiguous verification
        // outcomes where unusual low-order public keys can make distinct key/signature combinations verify.
        if (!zip215 && A.isSmallOrder())
            return false;
        // k = SHA512(dom2(F, C) || R || A || PH(M))
        const k = modL_LE(hashed);
        const RkA = R.add(A.multiply(k, false));
        // Extended group equation
        // [8][S]B = [8]R + [8][k]A'
        return RkA.subtract(SB).clearCofactor().is0();
    };
    return [hashable, finish];
};
/**
 * Verifies a signature on message and public key. Async.
 * The implementation is based on RFC8032 5.1.7, but default opts use ZIP-215 semantics; pass
 * `{ zip215: false }` for the library's stricter branch.
 * @param signature - 64-byte signature.
 * @param message - Signed message bytes.
 * @param publicKey - 32-byte public key.
 * @param opts - Verification options. Defaults to ZIP-215 semantics. See {@link EdDSAVerifyOpts}.
 * @returns `true` when the signature is valid.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Verify the signature against the same message and derived public key.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 *
 * const secretKey = ed.utils.randomSecretKey();
 * const message = new Uint8Array([1, 2, 3]);
 * const publicKey = await ed.getPublicKeyAsync(secretKey);
 * const signature = await ed.signAsync(message, secretKey);
 * const isValid = await ed.verifyAsync(signature, message, publicKey);
 * ```
 */
const verifyAsync = async (signature, message, publicKey, opts = {}) => hashFinishAsync(_verify(signature, message, publicKey, opts));
/**
 * Verifies a signature on message and public key using the synchronous hash path.
 * The implementation is based on RFC8032 5.1.7, but default opts use ZIP-215 semantics; pass
 * `{ zip215: false }` for the library's stricter branch.
 * @param signature - 64-byte signature.
 * @param message - Signed message bytes.
 * @param publicKey - 32-byte public key.
 * @param opts - Verification options. Defaults to ZIP-215 semantics. See {@link EdDSAVerifyOpts}.
 * @returns `true` when the signature is valid.
 * @throws If synchronous SHA-512 has not been configured in `hashes`. {@link Error}
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Verify a signature entirely through the synchronous API.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 * import { sha512 } from '@noble/hashes/sha2.js';
 *
 * ed.hashes.sha512 = sha512;
 * const secretKey = ed.utils.randomSecretKey();
 * const message = new Uint8Array([1, 2, 3]);
 * const publicKey = ed.getPublicKey(secretKey);
 * const signature = ed.sign(message, secretKey);
 * const isValid = ed.verify(signature, message, publicKey);
 * ```
 */
const verify = (signature, message, publicKey, opts = {}) => hashFinishSync(_verify(signature, message, publicKey, opts));
/**
 * Math, hex, byte helpers. Not in `utils` because utils share API with noble-curves.
 * Exposes the same low-level field-default `mod` reducer and non-CT `invert` helper used
 * internally.
 * @example
 * Convert bytes to a hex string with the low-level helper namespace.
 *
 * ```ts
 * const hex = etc.bytesToHex(new Uint8Array([1, 2, 3]));
 * ```
 */
const etc = /* @__PURE__ */ freeze({
    bytesToHex,
    hexToBytes,
    concatBytes,
    mod,
    invert,
    randomBytes,
});
/**
 * Hash implementations used by the synchronous API plus the default async WebCrypto provider.
 * Both slots are configurable API surface; wrapper helpers revalidate that providers still return
 * 64-byte SHA-512 digests.
 * @example
 * Provide a SHA-512 implementation before calling synchronous helpers.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 * import { sha512 } from '@noble/hashes/sha2.js';
 *
 * ed.hashes.sha512 = sha512;
 * const { publicKey } = ed.keygen();
 * ```
 */
const hashes = {
    sha512Async: async (message) => {
        const s = globalThis?.crypto?.subtle;
        if (!s)
            throw new Error('crypto.subtle must be defined, consider polyfill');
        return new Uint8Array(await s.digest('SHA-512', concatBytes(message)));
    },
    sha512: undefined,
};
// Returns the final 32-byte Ed25519 secret-key seed verbatim, generating fresh random bytes only
// when omitted.
const randomSecretKey = (seed) => {
    return abytes(seed === undefined ? randomBytes() : seed, LEN, 'seed');
};
/**
 * Generates a secret/public keypair.
 * @param seed - Optional 32-byte Ed25519 secret-key seed, returned verbatim as `secretKey`.
 * @returns Keypair with `secretKey` and `publicKey`.
 * @throws If synchronous SHA-512 has not been configured in `hashes`. {@link Error}
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Generate a new keypair through the synchronous API after wiring SHA-512.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 * import { sha512 } from '@noble/hashes/sha2.js';
 *
 * ed.hashes.sha512 = sha512;
 * const { secretKey, publicKey } = ed.keygen();
 * ```
 */
const keygen = (seed) => {
    const secretKey = randomSecretKey(seed);
    const publicKey = getPublicKey(secretKey);
    return { secretKey, publicKey };
};
/**
 * Generates a secret/public keypair asynchronously.
 * @param seed - Optional 32-byte Ed25519 secret-key seed, returned verbatim as `secretKey`.
 * @returns Keypair with `secretKey` and `publicKey`.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Generate a new keypair through the asynchronous WebCrypto-backed path.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 *
 * const { secretKey, publicKey } = await ed.keygenAsync();
 * ```
 */
const keygenAsync = async (seed) => {
    const secretKey = randomSecretKey(seed);
    const publicKey = await getPublicKeyAsync(secretKey);
    return { secretKey, publicKey };
};
/**
 * Ed25519-specific key utilities.
 * `utils.getExtendedPublicKey*` expose secret-derived internals (`head`, `prefix`, `scalar`, and
 * point objects), not just public-key bytes.
 * @example
 * Generate a new Ed25519 secret key and derive the matching public key.
 *
 * ```ts
 * import * as ed from '@noble/ed25519';
 *
 * const secretKey = ed.utils.randomSecretKey();
 * const publicKey = await ed.getPublicKeyAsync(secretKey);
 * ```
 */
const utils = /* @__PURE__ */ freeze({
    getExtendedPublicKeyAsync,
    getExtendedPublicKey,
    randomSecretKey,
});
// ## Precomputes
// --------------
// Fixed W=8 window: 33 windows (ceil(256/8) + 1, NOT 32 - see wNAF loop), 128 points per window.
// Layout is grouped by window: each block stores the positive multiples `1*base .. 128*base` for
// that window, and the extra `+1` window absorbs carries from signed-digit recoding.
const precompute = () => {
    const points = [];
    let p = G;
    let b;
    for (let w = 0; w < 33; w++) {
        b = p;
        points.push(b);
        for (let i = 1; i < 128; i++) {
            b = b.add(p);
            points.push(b);
        } // i=1, bc we skip 0
        p = b.double();
    }
    return points;
};
let Gpows = undefined; // shared process-wide cache of base-point precomputes
// Branch-based negate helper used for JS/JIT mitigation symmetry, not a strict constant-time claim.
const ctneg = (cnd, p) => {
    const n = p.negate();
    return cnd ? n : p;
};
/**
 * Precomputes give 12x faster getPublicKey(), 10x sign(), 2x verify() by
 * caching multiples of G (base point). Cache is stored in 32MB of RAM.
 * Any time `G.multiply` is done, precomputes are used.
 * Not used for getSharedSecret, which instead multiplies random pubkey `P.multiply`.
 *
 * w-ary non-adjacent form (wNAF) precomputation method is 10% slower than windowed method,
 * but takes 2x less RAM. RAM reduction is possible by utilizing `.subtract`.
 * Returns the real accumulator `p` plus a fake accumulator `f`; callers only care about `p`, while
 * `f` exists to keep similar work in zero-digit branches as a JS/JIT side-channel mitigation.
 *
 * !! Precomputes can be disabled by commenting-out call of the wNAF() inside Point#multiply().
 */
const wNAF = (n) => {
    const comp = Gpows || (Gpows = precompute());
    let p = I;
    let f = G; // f must be G, or could become I in the end
    for (let w = 0; w < 33; w++) {
        let wbits = Number(n & 255n); // extract W=8 bits.
        n >>= 8n; // shift number by W=8 bits.
        // We use negative indexes to reduce size of precomputed table by 2x.
        // Instead of needing precomputes 0..256, we only calculate them for 0..128.
        // If an index > 128 is found, we do (256-index) - where 256 is next window.
        // Naive: index +127 => 127, +224 => 224
        // Optimized: index +127 => 127, +224 => 256-32
        if (wbits > 128) {
            wbits -= 256;
            n += 1n;
        }
        const off = w * 128; // offset of this window's block; also the fake-add index
        const offP = off + Math.abs(wbits) - 1; // real-add index; both offsets always evaluated
        const isOddW = w % 2 !== 0; // conditions, evaluate both; alternates fake-add sign per window
        const isNeg = wbits < 0;
        if (wbits === 0) {
            // wbits == 0 means the real index would be I: can't add it. Add window offset `off` instead.
            f = f.add(ctneg(isOddW, comp[off])); // bits are 0: add garbage to fake point
        }
        else {
            p = p.add(ctneg(isNeg, comp[offP])); // bits are 1: add to result point
        }
    }
    if (n !== 0n)
        throw new Error('invalid wnaf');
    return { p, f }; // return both real and fake points for JIT/leakage-shape symmetry
};
// !! Remove the export to easily use in REPL / browser console
return { etc, getPublicKey, getPublicKeyAsync, hash, hashes, keygen, keygenAsync, Point, sign, signAsync, utils, verify, verifyAsync };
})();

// ---- vendor/noble-hashes/_u64.js ----
const __vendor_noble_hashes__u64_js = (() => {
const U32_MASK64 = /* @__PURE__ */ (() => BigInt(2 ** 32 - 1))();
const _32n = /* @__PURE__ */ BigInt(32);
// Split bigint into two 32-bit halves. With `le=true`, returned fields become `{ h: low, l: high
// }` to match little-endian word order rather than the property names.
function fromBig(n, le = false) {
    if (le)
        return { h: Number(n & U32_MASK64), l: Number((n >> _32n) & U32_MASK64) };
    return { h: Number((n >> _32n) & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
// Split bigint list into `[highWords, lowWords]` when `le=false`; with `le=true`, the first array
// holds the low halves because `fromBig(...)` swaps the semantic meaning of `h` and `l`.
function split(lst, le = false) {
    const len = lst.length;
    let Ah = new Uint32Array(len);
    let Al = new Uint32Array(len);
    for (let i = 0; i < len; i++) {
        const { h, l } = fromBig(lst[i], le);
        [Ah[i], Al[i]] = [h, l];
    }
    return [Ah, Al];
}
// Combine explicit `(high, low)` 32-bit halves into a bigint; `>>> 0` normalizes signed JS
// bitwise results back to uint32 first, and little-endian callers must swap.
const toBig = (h, l) => (BigInt(h >>> 0) << _32n) | BigInt(l >>> 0);
// Split a JS number into u32 halves without a BigInt allocation. Exact only for integers
// `0 <= n < 2**53`; callers use it on byte / bit counters, which JS length math caps far below
// that (an ArrayBuffer cannot exceed 2**53 - 1 bytes).
const fromNumH = (n) => (n / 2 ** 32) | 0;
const fromNumL = (n) => n >>> 0;
// Drop-in replacement for `view.setBigUint64(byteOffset, BigInt(n), isLE)` without the per-call
// BigInt allocation. Same `n < 2**53` precondition as `fromNumH`/`fromNumL`.
function setU64FromNum(view, byteOffset, n, isLE) {
    const h = fromNumH(n);
    const l = fromNumL(n);
    view.setUint32(byteOffset, isLE ? l : h, isLE);
    view.setUint32(byteOffset + 4, isLE ? h : l, isLE);
}
// High 32-bit half of a 64-bit logical right shift for `s` in `0..31`.
const shrSH = (h, _l, s) => h >>> s;
// Low 32-bit half of a 64-bit logical right shift, valid for `s` in `1..31`.
const shrSL = (h, l, s) => (h << (32 - s)) | (l >>> s);
// High 32-bit half of a 64-bit right rotate, valid for `s` in `1..31`.
const rotrSH = (h, l, s) => (h >>> s) | (l << (32 - s));
// Low 32-bit half of a 64-bit right rotate, valid for `s` in `1..31`.
const rotrSL = (h, l, s) => (h << (32 - s)) | (l >>> s);
// High 32-bit half of a 64-bit right rotate, valid for `s` in `33..63`; `32` uses `rotr32*`.
const rotrBH = (h, l, s) => (h << (64 - s)) | (l >>> (s - 32));
// Low 32-bit half of a 64-bit right rotate, valid for `s` in `33..63`; `32` uses `rotr32*`.
const rotrBL = (h, l, s) => (h >>> (s - 32)) | (l << (64 - s));
// High 32-bit half of a 64-bit right rotate for `s === 32`; this is just the swapped low half.
const rotr32H = (_h, l) => l;
// Low 32-bit half of a 64-bit right rotate for `s === 32`; this is just the swapped high half.
const rotr32L = (h, _l) => h;
// 64-bit left rotates (rotl*) are not defined here: sha3.ts, their only consumer, keeps
// local copies so V8 inlines them into keccakP.
// Add two split 64-bit words and return the split `{ h, l }` sum.
// JS uses 32-bit signed integers for bitwise operations, so we cannot simply shift the carry out
// of the low sum and instead use division.
function add(Ah, Al, Bh, Bl) {
    const l = (Al >>> 0) + (Bl >>> 0);
    return { h: (Ah + Bh + ((l / 2 ** 32) | 0)) | 0, l: l | 0 };
}
// Addition with more than 2 elements
// Unmasked low-word accumulator for 3-way addition; pass the raw result into `add3H(...)`.
const add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
// High-word finalize step for 3-way addition; `low` must be the untruncated output of `add3L(...)`.
const add3H = (low, Ah, Bh, Ch) => (Ah + Bh + Ch + ((low / 2 ** 32) | 0)) | 0;
// Unmasked low-word accumulator for 4-way addition; pass the raw result into `add4H(...)`.
const add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
// High-word finalize step for 4-way addition; `low` must be the untruncated output of `add4L(...)`.
const add4H = (low, Ah, Bh, Ch, Dh) => (Ah + Bh + Ch + Dh + ((low / 2 ** 32) | 0)) | 0;
// Unmasked low-word accumulator for 5-way addition; pass the raw result into `add5H(...)`.
const add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
// High-word finalize step for 5-way addition; `low` must be the untruncated output of `add5L(...)`.
const add5H = (low, Ah, Bh, Ch, Dh, Eh) => (Ah + Bh + Ch + Dh + Eh + ((low / 2 ** 32) | 0)) | 0;
// prettier-ignore
return { add, add3H, add3L, add4H, add4L, add5H, add5L, fromBig, fromNumH, fromNumL, rotr32H, rotr32L, rotrBH, rotrBL, rotrSH, rotrSL, setU64FromNum, shrSH, shrSL, split, toBig };
})();

// ---- vendor/noble-hashes/utils.js ----
const __vendor_noble_hashes_utils_js = (() => {
/**
 * Checks if something is Uint8Array. Be careful: nodejs Buffer will return true.
 * @param a - value to test
 * @returns `true` when the value is a Uint8Array-compatible view.
 * @example
 * Check whether a value is a Uint8Array-compatible view.
 * ```ts
 * isBytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function isBytes(a) {
    // Plain `instanceof Uint8Array` is too strict for some Buffer / proxy / cross-realm cases.
    // The fallback still requires a real ArrayBuffer view, so plain
    // JSON-deserialized `{ constructor: ... }` spoofing is rejected, and
    // `BYTES_PER_ELEMENT === 1` keeps the fallback on byte-oriented views.
    return (a instanceof Uint8Array ||
        (ArrayBuffer.isView(a) &&
            a.constructor.name === 'Uint8Array' &&
            'BYTES_PER_ELEMENT' in a &&
            a.BYTES_PER_ELEMENT === 1));
}
// Shared error-message prefix builder. Only called on throw paths, so assert
// success paths never pay for the string concatenation.
const atitle = (title) => (title ? `"${title}" ` : '');
/**
 * Asserts something is a non-negative integer.
 * @param n - number to validate
 * @param title - label included in thrown errors
 * @returns The validated number.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate a non-negative integer option.
 * ```ts
 * anumber(32, 'length');
 * ```
 */
function anumber(n, title = '') {
    if (typeof n !== 'number')
        throw new TypeError(atitle(title) + 'expected number, got ' + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
        throw new RangeError(atitle(title) + 'expected integer >= 0, got ' + n);
    return n;
}
/**
 * Asserts something is a boolean.
 * @param value - value to validate
 * @param title - label included in thrown errors
 * @returns The validated boolean.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Validate a boolean option.
 * ```ts
 * abool(true, 'enableXOF');
 * ```
 */
function abool(value, title = '') {
    if (typeof value !== 'boolean')
        throw new TypeError(atitle(title) + 'expected boolean, got type=' + typeof value);
    return value;
}
/**
 * Asserts something is Uint8Array.
 * @param value - value to validate
 * @param length - optional exact length constraint
 * @param title - label included in thrown errors
 * @returns The validated byte array.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate that a value is a byte array.
 * ```ts
 * abytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function abytes(value, length, title = '') {
    // Success path first: this runs at the start of every update() / digestInto(), and the
    // common `abytes(data)` form must not pay for length handling it does not use.
    if (isBytes(value) && (length === undefined || value.length === length))
        return value;
    // Error path: recompute freely to build the exact message.
    if (length !== undefined)
        anumber(length, 'length');
    const bytes = isBytes(value);
    const ofLen = length !== undefined ? ` of length ${length}` : '';
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + 'expected Uint8Array' + ofLen + ', got ' + got;
    if (!bytes)
        throw new TypeError(message);
    throw new RangeError(message);
}
/**
 * Copies bytes into a fresh Uint8Array.
 * Buffer-style slices can alias the same backing store, so callers that need ownership should copy.
 * @param bytes - source bytes to clone
 * @returns Freshly allocated copy of `bytes`.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Clone a byte array before mutating it.
 * ```ts
 * const copy = copyBytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function copyBytes(bytes) {
    // `Uint8Array.from(...)` would also accept arrays / other typed arrays. Keep this helper strict
    // because callers use it at byte-validation boundaries before mutating the detached copy.
    return Uint8Array.from(abytes(bytes));
}
/**
 * Asserts something is a wrapped hash constructor.
 * @param h - hash constructor to validate
 * @throws On wrong argument types or invalid hash wrapper shape. {@link TypeError}
 * @throws On invalid hash metadata ranges or values. {@link RangeError}
 * @throws If the hash metadata allows empty outputs or block sizes. {@link Error}
 * @example
 * Validate a callable hash wrapper.
 * ```ts
 * import { ahash } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * ahash(sha256);
 * ```
 */
function ahash(h) {
    if (typeof h !== 'function' || typeof h.create !== 'function')
        throw new TypeError('expected hash wrapped by utils.createHasher');
    anumber(h.outputLen);
    anumber(h.blockLen);
    // HMAC and KDF callers treat these as real byte lengths; allowing zero lets fake wrappers pass
    // validation and can produce empty outputs instead of failing fast.
    if (h.outputLen < 1 || h.blockLen < 1)
        throw new Error('hash blockLen / outputLen must be >= 1');
}
const aobject = (value, label) => {
    if (value === null || typeof value !== 'object' || Array.isArray(value))
        throw new TypeError((label === 'object' ? '' : `"${label}" `) + 'expected object, got type=' + typeof value);
};
const aopts = (value, label) => {
    aobject(value, label);
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null)
        throw new TypeError(`"${label}" expected plain object`);
    // Object.assign() treats an own "__proto__" source key as a write to the target's legacy
    // prototype setter. Reject it before merging so inherited option values cannot be injected.
    if (Object.hasOwn(value, '__proto__'))
        throw new TypeError(`"${label}.__proto__" is not allowed`);
};
/**
 * Asserts a hash instance has not been destroyed or finished.
 * @param instance - hash instance to validate
 * @param checkFinished - whether to reject finalized instances
 * @throws If the hash instance has already been destroyed or finalized. {@link Error}
 * @example
 * Validate that a hash instance is still usable.
 * ```ts
 * import { aexists } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const hash = sha256.create();
 * aexists(hash);
 * ```
 */
function aexists(instance, checkFinished = true) {
    // Runs on every update()/digestInto(); the flags are library-owned booleans, so only their
    // truthiness is checked - re-validating their type per call was pure hot-path overhead.
    if (instance.destroyed)
        throw new Error('hash was destroyed');
    if (checkFinished && instance.finished)
        throw new Error('digest() was already called');
}
/**
 * Asserts output is a sufficiently-sized byte array.
 * @param out - destination buffer
 * @param instance - hash instance providing output length
 * Oversized buffers are allowed; downstream code only promises to fill the first `outputLen` bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate a caller-provided digest buffer.
 * ```ts
 * import { aoutput } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const hash = sha256.create();
 * aoutput(new Uint8Array(hash.outputLen), hash);
 * ```
 */
function aoutput(out, instance) {
    abytes(out, undefined, 'output');
    // `outputLen` is a library-owned readonly number; the negated comparison keeps failing fast
    // when it is missing/NaN (comparisons with undefined/NaN are false) without an anumber() call.
    const min = instance.outputLen;
    if (!(out.length >= min)) {
        throw new RangeError('"output" expected length >= ' + min);
    }
}
/**
 * Casts a typed array view to Uint8Array.
 * @param arr - source typed array
 * @returns Uint8Array view over the same buffer.
 * @example
 * Reinterpret a typed array as bytes.
 * ```ts
 * u8(new Uint32Array([1, 2]));
 * ```
 */
function u8(arr) {
    return new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
}
/**
 * Casts a typed array view to Uint32Array.
 * `arr.byteOffset` must already be 4-byte aligned or the platform
 * Uint32Array constructor will throw.
 * @param arr - source typed array
 * @returns Uint32Array view over the same buffer.
 * @example
 * Reinterpret a byte array as 32-bit words.
 * ```ts
 * u32(new Uint8Array(8));
 * ```
 */
function u32(arr) {
    return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
/**
 * Zeroizes typed arrays in place. Warning: JS provides no guarantees.
 * @param arrays - arrays to overwrite with zeros
 * @example
 * Zeroize sensitive buffers in place.
 * ```ts
 * clean(new Uint8Array([1, 2, 3]));
 * ```
 */
function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
        arrays[i].fill(0);
    }
}
/**
 * Creates a DataView for byte-level manipulation.
 * @param arr - source typed array
 * @returns DataView over the same buffer region.
 * @example
 * Create a DataView over an existing buffer.
 * ```ts
 * createView(new Uint8Array(4));
 * ```
 */
function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
/**
 * Rotate-right operation for uint32 values.
 * @param word - source word
 * @param shift - shift amount in bits
 * @returns Rotated word.
 * @example
 * Rotate a 32-bit word to the right.
 * ```ts
 * rotr(0x12345678, 8);
 * ```
 */
function rotr(word, shift) {
    return (word << (32 - shift)) | (word >>> shift);
}
/**
 * Rotate-left operation for uint32 values.
 * @param word - source word
 * @param shift - shift amount in bits
 * @returns Rotated word.
 * @example
 * Rotate a 32-bit word to the left.
 * ```ts
 * rotl(0x12345678, 8);
 * ```
 */
function rotl(word, shift) {
    return (word << shift) | ((word >>> (32 - shift)) >>> 0);
}
/** Whether the current platform is little-endian. */
const isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();
/**
 * Byte-swap operation for uint32 values.
 * @param word - source word
 * @returns Word with reversed byte order.
 * @example
 * Reverse the byte order of a 32-bit word.
 * ```ts
 * byteSwap(0x11223344);
 * ```
 */
function byteSwap(word) {
    return (((word << 24) & 0xff000000) |
        ((word << 8) & 0xff0000) |
        ((word >>> 8) & 0xff00) |
        ((word >>> 24) & 0xff));
}
/**
 * Conditionally byte-swaps one 32-bit word on big-endian platforms.
 * @param n - source word
 * @returns Original or byte-swapped word depending on platform endianness.
 * @example
 * Normalize a 32-bit word for host endianness.
 * ```ts
 * swap8IfBE(0x11223344);
 * ```
 */
const swap8IfBE = isLE
    ? (n) => n
    : (n) => byteSwap(n) >>> 0;
/**
 * Byte-swaps every word of a Uint32Array in place.
 * @param arr - array to mutate
 * @returns The same array after mutation; callers pass live state arrays here.
 * @example
 * Reverse the byte order of every word in place.
 * ```ts
 * byteSwap32(new Uint32Array([0x11223344]));
 * ```
 */
function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
        arr[i] = byteSwap(arr[i]);
    }
    return arr;
}
/**
 * Conditionally byte-swaps a Uint32Array on big-endian platforms.
 * @param u - array to normalize for host endianness
 * @returns Original or byte-swapped array depending on platform endianness.
 *   On big-endian runtimes this mutates `u` in place via `byteSwap32(...)`.
 * @example
 * Normalize a word array for host endianness.
 * ```ts
 * swap32IfBE(new Uint32Array([0x11223344]));
 * ```
 */
const swap32IfBE = isLE
    ? (u) => u
    : byteSwap32;
// Built-in hex conversion https://caniuse.com/mdn-javascript_builtins_uint8array_fromhex
const hasHexBuiltin = /* @__PURE__ */ (() => 
// @ts-ignore
typeof Uint8Array.from([]).toHex === 'function' && typeof Uint8Array.fromHex === 'function')();
// Array where index 0xf0 (240) is mapped to string 'f0'
const hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
/**
 * Convert byte array to hex string.
 * Uses the built-in function when available and assumes it matches the tested
 * fallback semantics.
 * @param bytes - bytes to encode
 * @returns Lowercase hexadecimal string.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Convert bytes to lowercase hexadecimal.
 * ```ts
 * bytesToHex(Uint8Array.from([0xca, 0xfe, 0x01, 0x23])); // 'cafe0123'
 * ```
 */
function bytesToHex(bytes) {
    abytes(bytes);
    // @ts-ignore
    if (hasHexBuiltin)
        return bytes.toHex();
    // pre-caching improves the speed 6x
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
        hex += hexes[bytes[i]];
    }
    return hex;
}
// Strict ASCII nibble parser: non-ASCII hex lookalikes are rejected as undefined.
// ASCII codes: '0'..'9' = 48..57, 'A'..'F' = 65..70, 'a'..'f' = 97..102.
// prettier-ignore
function asciiToBase16(ch) {
    return ch >= 48 && ch <= 57 ? ch - 48 // '2' => 50-48
        : ch >= 65 && ch <= 70 ? ch - (65 - 10) // 'B' => 66-(65-10)
            : ch >= 97 && ch <= 102 ? ch - (97 - 10) // 'b' => 98-(97-10)
                : undefined;
}
/**
 * Convert hex string to byte array. Uses built-in function, when available.
 * @param hex - hexadecimal string to decode
 * @returns Decoded bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Decode lowercase hexadecimal into bytes.
 * ```ts
 * hexToBytes('cafe0123'); // Uint8Array.from([0xca, 0xfe, 0x01, 0x23])
 * ```
 */
function hexToBytes(hex) {
    if (typeof hex !== 'string')
        throw new TypeError('hex string expected, got ' + typeof hex);
    if (hasHexBuiltin) {
        try {
            return Uint8Array.fromHex(hex);
        }
        catch (error) {
            if (error instanceof SyntaxError)
                throw new RangeError(error.message);
            throw error;
        }
    }
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
        throw new RangeError('hex string expected, got unpadded hex of length ' + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
        const n1 = asciiToBase16(hex.charCodeAt(hi)); // parse first char, multiply it by 16
        const n2 = asciiToBase16(hex.charCodeAt(hi + 1)); // parse second char
        if (n1 === undefined || n2 === undefined) {
            const char = hex[hi] + hex[hi + 1];
            throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
        }
        array[ai] = n1 * 16 + n2; // example: 'A9' => 10*16 + 9
    }
    return array;
}
/**
 * Yields to the host task scheduler so timers, I/O, and rendering can make progress.
 * Uses the Web Scheduling API when available or `setTimeout` as a cross-platform fallback.
 * Host-task yields are much slower than microtasks (roughly 1ms with the timer fallback), so
 * async loops should use `asyncTick >= 10` to amortize scheduling overhead to about 10% while
 * still allowing other event-loop work to proceed.
 * @param onReject - optional cleanup invoked only if the host yield fails
 * @example
 * Yield to the next scheduler tick.
 * ```ts
 * await nextTick();
 * ```
 */
function nextTick(onReject) {
    const host = globalThis;
    if (typeof host.scheduler?.yield === 'function') {
        const promise = host.scheduler.yield();
        // Keep the original scheduler rejection; this handler exists only for cleanup.
        if (onReject)
            promise.catch(onReject);
        return promise;
    }
    return new Promise((resolve) => host.setTimeout(resolve, 0));
}
/**
 * Returns control to the host event loop every `tick` milliseconds to avoid blocking long loops.
 * @param iters - number of loop iterations to run
 * @param tick - maximum time slice in milliseconds
 * @param cb - callback executed on each iteration
 * @param onReject - optional cleanup invoked only if a host yield fails
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Run a loop that periodically yields back to the event loop.
 * ```ts
 * await asyncLoop(2, 0, () => {});
 * ```
 */
async function asyncLoop(iters, tick, cb, onReject) {
    anumber(iters, 'iters');
    anumber(tick, 'tick');
    if (typeof cb !== 'function')
        throw new TypeError('callback must be a function');
    // Callback is synchronous by contract; asyncLoop only yields between sync work windows.
    let ts = Date.now();
    for (let i = 0; i < iters; i++) {
        cb(i);
        // Date.now() is not monotonic, so in case if clock goes backwards we return return control too
        const diff = Date.now() - ts;
        if (diff >= 0 && diff < tick)
            continue;
        await nextTick(onReject);
        // Track only synchronous work time; scheduler delay after yielding is outside our budget.
        ts = Date.now();
    }
}
/**
 * Converts string to bytes using UTF8 encoding.
 * Built-in doesn't validate input to be string: we do the check.
 * Non-ASCII details are delegated to the platform `TextEncoder`.
 * @param str - string to encode
 * @returns UTF-8 encoded bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Encode a string as UTF-8 bytes.
 * ```ts
 * utf8ToBytes('abc'); // Uint8Array.from([97, 98, 99])
 * ```
 */
function utf8ToBytes(str) {
    if (typeof str !== 'string')
        throw new TypeError('string expected');
    const encoded = new TextEncoder().encode(str);
    try {
        // Copy into the current realm for Firefox extension contexts. Callers that own the returned
        // buffer can then wipe it independently of TextEncoder's temporary result.
        return new Uint8Array(encoded); // https://bugzil.la/1681809
    }
    finally {
        clean(encoded);
    }
}
/**
 * Helper for KDFs: consumes Uint8Array or string.
 * String inputs are UTF-8 encoded; byte-array inputs stay aliased to the caller buffer.
 * @param data - user-provided KDF input
 * @param errorTitle - label included in thrown errors
 * @returns Byte representation of the input.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Normalize KDF input to bytes.
 * ```ts
 * kdfInputToBytes('password');
 * ```
 */
function kdfInputToBytes(data, errorTitle = '') {
    if (typeof data === 'string')
        return utf8ToBytes(data);
    return abytes(data, undefined, errorTitle);
}
/**
 * Copies several Uint8Arrays into one.
 * @param arrays - arrays to concatenate
 * @returns Concatenated byte array.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Concatenate multiple byte arrays.
 * ```ts
 * concatBytes(new Uint8Array([1]), new Uint8Array([2]));
 * ```
 */
function concatBytes(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
        const a = arrays[i];
        abytes(a);
        sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
        const a = arrays[i];
        res.set(a, pad);
        pad += a.length;
    }
    return res;
}
/**
 * Validates declared required and optional field types on a plain object.
 * This walks field schemas and formats detailed errors, so avoid it on hot paths; use direct
 * one-line guards such as `abytes()`, `abool()`, or `anumber()` instead.
 * @param object - object to validate
 * @param fields - map of required field names to expected types
 * @param optFields - map of optional field names to expected types
 * @param title - label included in thrown errors
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Validate required and optional option fields.
 * ```ts
 * validateObject({ N: 1024, dkLen: 32 }, { N: 'number' }, { dkLen: 'number' });
 * ```
 */
const validateObject = (object, fields = {}, optFields = {}, title = 'object') => {
    aobject(object, title);
    aobject(fields, 'fields');
    aobject(optFields, 'optFields');
    function checkField(fieldName, expectedType, isOpt) {
        const label = title === 'object' ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
        // Config fields must be explicit own properties. Optional inherited values are rejected too
        // because callers keep reading the same options object after validation.
        const val = object[fieldName];
        // Runtime objects such as Field instances intentionally satisfy required method slots
        // via their shared prototype.
        if (!Object.hasOwn(object, fieldName) &&
            (isOpt ? val !== undefined : expectedType !== 'function')) {
            throw new TypeError(`${label} is invalid: expected own property`);
        }
        if (isOpt && val === undefined)
            return;
        const current = typeof val;
        if (current !== expectedType || val === null)
            throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
    }
    const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
    iter(fields, false);
    iter(optFields, true);
};
/**
 * Merges default options and passed options.
 * @param defaults - base option object
 * @param opts - user overrides
 * @param title - label included in thrown override errors
 * @returns Fresh merged option object with a null prototype.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Merge user overrides onto default options.
 * ```ts
 * checkOpts({ dkLen: 32 }, { asyncTick: 10 });
 * ```
 */
function checkOpts(defaults, opts, title = 'opts') {
    aopts(defaults, 'defaults');
    if (opts !== undefined)
        aopts(opts, title);
    // Callers read optional fields directly, so omitted values must not fall through to ambient
    // Object.prototype pollution (for example a forged `dkLen` changing SHAKE's default output).
    const merged = Object.assign(Object.create(null), defaults, opts);
    return merged;
}
/**
 * Creates a callable hash function from a stateful class constructor.
 * @param hashCons - hash constructor or factory
 * @param info - optional metadata such as DER OID
 * @returns Frozen callable hash wrapper with `.create()`.
 *   Wrapper construction eagerly calls `hashCons(undefined)` once to read
 *   `outputLen` / `blockLen`, so constructor side effects happen at module
 *   init time.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Wrap a stateful hash constructor into a callable helper.
 * ```ts
 * import { createHasher } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const wrapped = createHasher(sha256.create, { oid: sha256.oid });
 * wrapped(new Uint8Array([1]));
 * ```
 */
function createHasher(hashCons, info = {}) {
    if (typeof hashCons !== 'function')
        throw new TypeError('"hashCons" expected function, got type=' + typeof hashCons);
    info = checkOpts({}, info, 'info');
    const hashC = (msg, opts) => hashCons(opts)
        .update(msg)
        .digest();
    const tmp = hashCons(undefined);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    Object.assign(hashC, info);
    return Object.freeze(hashC);
}
/**
 * Cryptographically secure PRNG backed by `crypto.getRandomValues`.
 * @param bytesLength - number of random bytes to generate
 * @returns Random bytes.
 * The platform `getRandomValues()` implementation still defines any
 * single-call length cap, and this helper rejects oversize requests
 * with a stable library `RangeError` instead of host-specific errors.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @throws If the current runtime does not provide `crypto.getRandomValues`. {@link Error}
 * @example
 * Generate a fresh random key or nonce.
 * ```ts
 * const key = randomBytes(16);
 * ```
 */
function randomBytes(bytesLength = 32) {
    // Match the repo's other length-taking helpers instead of relying on Uint8Array coercion.
    anumber(bytesLength, 'bytesLength');
    const cr = typeof globalThis === 'object' ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== 'function')
        throw new Error('crypto.getRandomValues must be defined');
    // Web Cryptography API Level 2 §10.1.1:
    // if `byteLength > 65536`, throw `QuotaExceededError`.
    // Keep the guard explicit so callers can see the quota in code
    // instead of discovering it by reading the spec or host errors.
    // This wrapper surfaces the same quota as a stable library RangeError.
    if (bytesLength > 65536)
        throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
}
/**
 * Creates OID metadata for NIST hashes with prefix `06 09 60 86 48 01 65 03 04 02`.
 * @param suffix - final OID byte for the selected hash.
 *   The helper accepts any byte even though only the documented NIST hash
 *   suffixes are meaningful downstream.
 * @returns Object containing the DER-encoded OID.
 * @example
 * Build OID metadata for a NIST hash.
 * ```ts
 * oidNist(0x01);
 * ```
 */
const oidNist = (suffix) => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, suffix]),
});
return { isBytes, anumber, abool, abytes, copyBytes, ahash, aexists, aoutput, u8, u32, clean, createView, rotr, rotl, isLE, byteSwap, swap8IfBE, byteSwap32, swap32IfBE, bytesToHex, hexToBytes, nextTick, asyncLoop, utf8ToBytes, kdfInputToBytes, concatBytes, validateObject, checkOpts, createHasher, randomBytes, oidNist };
})();

// ---- vendor/noble-hashes/_md.js ----
const __vendor_noble_hashes__md_js = (() => {
/**
 * Internal Merkle-Damgard hash utils.
 * @module
 */
const { setU64FromNum } = __vendor_noble_hashes__u64_js;
const { abytes, aexists, aoutput, createView } = __vendor_noble_hashes_utils_js;
/**
 * Shared 32-bit conditional boolean primitive reused by SHA-256, SHA-1, and MD5 `F`.
 * Returns bits from `b` when `a` is set, otherwise from `c`.
 * The XOR form is equivalent to MD5's `F(X,Y,Z) = XY v not(X)Z` because the masked terms never
 * set the same bit.
 * @param a - selector word
 * @param b - word chosen when selector bit is set
 * @param c - word chosen when selector bit is clear
 * @returns Mixed 32-bit word.
 * @example
 * Combine three words with the shared 32-bit choice primitive.
 * ```ts
 * Chi(0xffffffff, 0x12345678, 0x87654321);
 * ```
 */
function Chi(a, b, c) {
    return (a & b) ^ (~a & c);
}
/**
 * Shared 32-bit majority primitive reused by SHA-256 and SHA-1.
 * Returns bits shared by at least two inputs.
 * @param a - first input word
 * @param b - second input word
 * @param c - third input word
 * @returns Mixed 32-bit word.
 * @example
 * Combine three words with the shared 32-bit majority primitive.
 * ```ts
 * Maj(0xffffffff, 0x12345678, 0x87654321);
 * ```
 */
function Maj(a, b, c) {
    return (a & b) ^ (a & c) ^ (b & c);
}
/**
 * Merkle-Damgard hash construction base class.
 * Could be used to create MD5, RIPEMD, SHA1, SHA2.
 * Accepts only byte-aligned `Uint8Array` input, even when the underlying spec describes bit
 * strings with partial-byte tails.
 * @param blockLen - internal block size in bytes
 * @param outputLen - digest size in bytes
 * @param padOffset - trailing length field size in bytes
 * @param isLE - whether length and state words are encoded in little-endian
 * @example
 * Use a concrete subclass to get the shared Merkle-Damgard update/digest flow.
 * ```ts
 * import { _SHA1 } from '@noble/hashes/legacy.js';
 * const hash = new _SHA1();
 * hash.update(new Uint8Array([97, 98, 99]));
 * hash.digest();
 * ```
 */
class HashMD {
    blockLen;
    outputLen;
    canXOF = false;
    padOffset;
    isLE;
    // For partial updates less than block size
    buffer;
    view;
    finished = false;
    length = 0;
    pos = 0;
    destroyed = false;
    constructor(blockLen, outputLen, padOffset, isLE) {
        this.blockLen = blockLen;
        this.outputLen = outputLen;
        this.padOffset = padOffset;
        this.isLE = isLE;
        this.buffer = new Uint8Array(blockLen);
        this.view = createView(this.buffer);
    }
    update(data) {
        aexists(this);
        abytes(data);
        const { view, buffer, blockLen } = this;
        const len = data.length;
        let processed = false;
        for (let pos = 0; pos < len;) {
            const take = Math.min(blockLen - this.pos, len - pos);
            // Fast path only when there is no buffered partial block: `take === blockLen` implies
            // `this.pos === 0`, so we can process full blocks directly from the input view.
            if (take === blockLen) {
                const dataView = createView(data);
                for (; blockLen <= len - pos; pos += blockLen)
                    this.process(dataView, pos);
                processed = true;
                continue;
            }
            // When the whole input is buffered in one go (common for short messages), passing `data`
            // directly avoids allocating a subarray view.
            buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
            this.pos += take;
            pos += take;
            if (this.pos === blockLen) {
                this.process(view, 0);
                this.pos = 0;
                processed = true;
            }
        }
        this.length += data.length;
        // Shared schedule buffers only pick up input-derived words inside process(); if everything
        // was buffered without processing, there is nothing to zero.
        if (processed)
            this.roundClean();
        return this;
    }
    digestInto(out) {
        aexists(this);
        aoutput(out, this);
        this.finished = true;
        // Padding
        // We can avoid allocation of buffer for padding completely if it
        // was previously not allocated here. But it won't change performance.
        const { buffer, view, blockLen, isLE } = this;
        let { pos } = this;
        // append the bit '1' to the message, then zero-pad the rest of the block
        buffer[pos++] = 0b10000000;
        buffer.fill(0, pos);
        // we have less than padOffset left in buffer, so we cannot put length in
        // current block, need process it and pad again
        if (this.padOffset > blockLen - pos) {
            this.process(view, 0);
            buffer.fill(0);
        }
        // `padOffset` reserves the whole length field. For SHA-384/512 the high 64 bits stay zero from
        // the padding fill above, and JS will overflow before user input can make that half non-zero.
        // So we only need to write the low 64 bits here (`length * 8` only scales the exponent of an
        // integer below 2**53, so the split inside the helper stays exact).
        setU64FromNum(view, blockLen - 8, this.length * 8, isLE);
        this.process(view, 0);
        // The final block above is processed outside update(), so the shared message-schedule
        // buffers (e.g. SHA256_W) would otherwise retain input-derived words after digest().
        this.roundClean();
        // digest() passes our own `buffer` as `out`; reuse its cached view instead of allocating one.
        const oview = out === buffer ? view : createView(out);
        const len = this.outputLen;
        // NOTE: we do division by 4 later, which must be fused in single op with modulo by JIT
        const outLen = len / 4;
        const state = this.get();
        // Subclass-misconfiguration invariant: outputLen must be 32-bit aligned and fit the state.
        if (len % 4 || outLen > state.length)
            throw new Error('invalid outputLen');
        for (let i = 0; i < outLen; i++)
            oview.setUint32(4 * i, state[i], isLE);
    }
    digest() {
        const { buffer, outputLen } = this;
        this.digestInto(buffer);
        // Copy before destroy(): subclasses wipe `buffer` during cleanup, but `digest()` must return
        // fresh bytes to the caller.
        const res = buffer.slice(0, outputLen);
        this.destroy();
        return res;
    }
    _cloneIntoMeta(to) {
        const { buffer, length, finished, destroyed, pos } = this;
        to.destroyed = destroyed;
        to.finished = finished;
        to.length = length;
        to.pos = pos;
        // Only partial-block bytes need copying: when `length % blockLen === 0`, `pos === 0` and
        // later `update()` / `digestInto()` overwrite `to.buffer` from the start before reading it.
        if (pos)
            to.buffer.set(buffer); // Avoid a hot modulo guard.
        return to;
    }
    clone() {
        return this._cloneInto();
    }
}
/**
 * Initial SHA-2 state: fractional parts of square roots of first 16 primes 2..53.
 * Check out `test/misc/sha2-gen-iv.js` for recomputation guide.
 */
/** Initial SHA256 state from RFC 6234 §6.1: the first 32 bits of the fractional parts of the
 * square roots of the first eight prime numbers. Exported as a shared table; callers must treat
 * it as read-only because constructors copy words from it by index. */
const SHA256_IV = /* @__PURE__ */ Uint32Array.from([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
/** Initial SHA224 state `H(0)` from RFC 6234 §6.1. Exported as a shared table; callers must
 * treat it as read-only because constructors copy words from it by index. */
const SHA224_IV = /* @__PURE__ */ Uint32Array.from([
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
]);
/** Initial SHA384 state from RFC 6234 §6.3: eight RFC 64-bit `H(0)` words stored as sixteen
 * big-endian 32-bit halves. Derived from the fractional parts of the square roots of the ninth
 * through sixteenth prime numbers. Exported as a shared table; callers must treat it as read-only
 * because constructors copy halves from it by index. */
const SHA384_IV = /* @__PURE__ */ Uint32Array.from([
    0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, 0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939,
    0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511, 0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4,
]);
/** Initial SHA512 state from RFC 6234 §6.3: eight RFC 64-bit `H(0)` words stored as sixteen
 * big-endian 32-bit halves. Derived from the fractional parts of the square roots of the first
 * eight prime numbers. Exported as a shared table; callers must treat it as read-only because
 * constructors copy halves from it by index. */
const SHA512_IV = /* @__PURE__ */ Uint32Array.from([
    0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
    0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
]);
return { Chi, Maj, HashMD, SHA256_IV, SHA224_IV, SHA384_IV, SHA512_IV };
})();

// ---- vendor/noble-hashes/sha2.js ----
const __vendor_noble_hashes_sha2_js = (() => {
/**
 * SHA2 hash function. A.k.a. sha256, sha384, sha512, sha512_224, sha512_256.
 * SHA256 is the fastest hash implementable in JS, even faster than Blake3.
 * Check out {@link https://www.rfc-editor.org/rfc/rfc4634 | RFC 4634} and
 * {@link https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf | FIPS 180-4}.
 * @module
 */
const { Chi, HashMD, Maj, SHA224_IV, SHA256_IV, SHA384_IV, SHA512_IV } = __vendor_noble_hashes__md_js;
const u64 = __vendor_noble_hashes__u64_js;
const { clean, createHasher, oidNist, rotr } = __vendor_noble_hashes_utils_js;
/**
 * SHA-224 / SHA-256 round constants from RFC 6234 §5.1: the first 32 bits
 * of the cube roots of the first 64 primes (2..311).
 */
// prettier-ignore
const SHA256_K = /* @__PURE__ */ Uint32Array.from([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);
/** Reusable SHA-224 / SHA-256 message schedule buffer `W_t` from RFC 6234 §6.2 step 1. */
const SHA256_W = /* @__PURE__ */ new Uint32Array(64);
/** Internal SHA-224 / SHA-256 compression engine from RFC 6234 §6.2. */
class SHA2_32B extends HashMD {
    // We cannot use array here since array allows indexing by variable
    // which means optimizer/compiler cannot use registers.
    // Numeric initializers matter: starting the fields as `undefined` changes
    // V8's field representation and makes sha256 3x slower (measured).
    A = 0;
    B = 0;
    C = 0;
    D = 0;
    E = 0;
    F = 0;
    G = 0;
    H = 0;
    constructor(outputLen, IV) {
        super(64, outputLen, 8, false);
        this.A = IV[0] | 0;
        this.B = IV[1] | 0;
        this.C = IV[2] | 0;
        this.D = IV[3] | 0;
        this.E = IV[4] | 0;
        this.F = IV[5] | 0;
        this.G = IV[6] | 0;
        this.H = IV[7] | 0;
    }
    get() {
        const { A, B, C, D, E, F, G, H } = this;
        return [A, B, C, D, E, F, G, H];
    }
    // prettier-ignore
    set(A, B, C, D, E, F, G, H) {
        this.A = A | 0;
        this.B = B | 0;
        this.C = C | 0;
        this.D = D | 0;
        this.E = E | 0;
        this.F = F | 0;
        this.G = G | 0;
        this.H = H | 0;
    }
    _cloneInto(to) {
        (to ||= new this.constructor()).set(...this.get());
        return this._cloneIntoMeta(to);
    }
    process(view, offset) {
        // Extend the first 16 words into the remaining 48 words w[16..63] of the message schedule array
        for (let i = 0; i < 16; i++, offset += 4)
            SHA256_W[i] = view.getUint32(offset, false);
        for (let i = 16; i < 64; i++) {
            const W15 = SHA256_W[i - 15];
            const W2 = SHA256_W[i - 2];
            const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ (W15 >>> 3);
            const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ (W2 >>> 10);
            SHA256_W[i] = (s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16]) | 0;
        }
        // Compression function main loop, 64 rounds
        let { A, B, C, D, E, F, G, H } = this;
        for (let i = 0; i < 64; i++) {
            const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
            const T1 = (H + sigma1 + Chi(E, F, G) + SHA256_K[i] + SHA256_W[i]) | 0;
            const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
            const T2 = (sigma0 + Maj(A, B, C)) | 0;
            H = G;
            G = F;
            F = E;
            E = (D + T1) | 0;
            D = C;
            C = B;
            B = A;
            A = (T1 + T2) | 0;
        }
        // Add the compressed chunk to the current hash value
        A = (A + this.A) | 0;
        B = (B + this.B) | 0;
        C = (C + this.C) | 0;
        D = (D + this.D) | 0;
        E = (E + this.E) | 0;
        F = (F + this.F) | 0;
        G = (G + this.G) | 0;
        H = (H + this.H) | 0;
        this.set(A, B, C, D, E, F, G, H);
    }
    roundClean() {
        clean(SHA256_W);
    }
    destroy() {
        // HashMD callers route post-destroy usability through `destroyed`; zeroizing alone still leaves
        // update()/digest() callable on reused instances.
        this.destroyed = true;
        this.set(0, 0, 0, 0, 0, 0, 0, 0);
        clean(this.buffer);
    }
}
/** Internal SHA-256 hash class grounded in RFC 6234 §6.2. */
class _SHA256 extends SHA2_32B {
    constructor() {
        super(32, SHA256_IV);
    }
}
/** Internal SHA-224 hash class grounded in RFC 6234 §6.2 and §8.5. */
class _SHA224 extends SHA2_32B {
    constructor() {
        super(28, SHA224_IV);
    }
}
// SHA2-512 is slower than sha256 in js because u64 operations are slow.
// SHA-384 / SHA-512 round constants from RFC 6234 §5.2:
// 80 full 64-bit words split into high/low halves.
// prettier-ignore
const K512 = /* @__PURE__ */ (() => u64.split([
    '0x428a2f98d728ae22', '0x7137449123ef65cd', '0xb5c0fbcfec4d3b2f', '0xe9b5dba58189dbbc',
    '0x3956c25bf348b538', '0x59f111f1b605d019', '0x923f82a4af194f9b', '0xab1c5ed5da6d8118',
    '0xd807aa98a3030242', '0x12835b0145706fbe', '0x243185be4ee4b28c', '0x550c7dc3d5ffb4e2',
    '0x72be5d74f27b896f', '0x80deb1fe3b1696b1', '0x9bdc06a725c71235', '0xc19bf174cf692694',
    '0xe49b69c19ef14ad2', '0xefbe4786384f25e3', '0x0fc19dc68b8cd5b5', '0x240ca1cc77ac9c65',
    '0x2de92c6f592b0275', '0x4a7484aa6ea6e483', '0x5cb0a9dcbd41fbd4', '0x76f988da831153b5',
    '0x983e5152ee66dfab', '0xa831c66d2db43210', '0xb00327c898fb213f', '0xbf597fc7beef0ee4',
    '0xc6e00bf33da88fc2', '0xd5a79147930aa725', '0x06ca6351e003826f', '0x142929670a0e6e70',
    '0x27b70a8546d22ffc', '0x2e1b21385c26c926', '0x4d2c6dfc5ac42aed', '0x53380d139d95b3df',
    '0x650a73548baf63de', '0x766a0abb3c77b2a8', '0x81c2c92e47edaee6', '0x92722c851482353b',
    '0xa2bfe8a14cf10364', '0xa81a664bbc423001', '0xc24b8b70d0f89791', '0xc76c51a30654be30',
    '0xd192e819d6ef5218', '0xd69906245565a910', '0xf40e35855771202a', '0x106aa07032bbd1b8',
    '0x19a4c116b8d2d0c8', '0x1e376c085141ab53', '0x2748774cdf8eeb99', '0x34b0bcb5e19b48a8',
    '0x391c0cb3c5c95a63', '0x4ed8aa4ae3418acb', '0x5b9cca4f7763e373', '0x682e6ff3d6b2b8a3',
    '0x748f82ee5defb2fc', '0x78a5636f43172f60', '0x84c87814a1f0ab72', '0x8cc702081a6439ec',
    '0x90befffa23631e28', '0xa4506cebde82bde9', '0xbef9a3f7b2c67915', '0xc67178f2e372532b',
    '0xca273eceea26619c', '0xd186b8c721c0c207', '0xeada7dd6cde0eb1e', '0xf57d4f7fee6ed178',
    '0x06f067aa72176fba', '0x0a637dc5a2c898a6', '0x113f9804bef90dae', '0x1b710b35131c471b',
    '0x28db77f523047d84', '0x32caab7b40c72493', '0x3c9ebe0a15c9bebc', '0x431d67c49c100d4c',
    '0x4cc5d4becb3e42b6', '0x597f299cfc657e2a', '0x5fcb6fab3ad6faec', '0x6c44198c4a475817'
].map(n => BigInt(n))))();
const SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
const SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
// Reusable high-half schedule buffer for the RFC 6234 §6.4 64-bit `W_t` words.
const SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
// Reusable low-half schedule buffer for the RFC 6234 §6.4 64-bit `W_t` words.
const SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
/** Internal SHA-384 / SHA-512 compression engine from RFC 6234 §6.4. */
class SHA2_64B extends HashMD {
    // We cannot use array here since array allows indexing by variable
    // which means optimizer/compiler cannot use registers.
    // h -- high 32 bits, l -- low 32 bits
    // Numeric initializers matter: starting the fields as `undefined` changes
    // V8's field representation and slows hashing down (measured on sha256).
    Ah = 0;
    Al = 0;
    Bh = 0;
    Bl = 0;
    Ch = 0;
    Cl = 0;
    Dh = 0;
    Dl = 0;
    Eh = 0;
    El = 0;
    Fh = 0;
    Fl = 0;
    Gh = 0;
    Gl = 0;
    Hh = 0;
    Hl = 0;
    constructor(outputLen, IV) {
        super(128, outputLen, 16, false);
        this.Ah = IV[0] | 0;
        this.Al = IV[1] | 0;
        this.Bh = IV[2] | 0;
        this.Bl = IV[3] | 0;
        this.Ch = IV[4] | 0;
        this.Cl = IV[5] | 0;
        this.Dh = IV[6] | 0;
        this.Dl = IV[7] | 0;
        this.Eh = IV[8] | 0;
        this.El = IV[9] | 0;
        this.Fh = IV[10] | 0;
        this.Fl = IV[11] | 0;
        this.Gh = IV[12] | 0;
        this.Gl = IV[13] | 0;
        this.Hh = IV[14] | 0;
        this.Hl = IV[15] | 0;
    }
    // prettier-ignore
    get() {
        const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
    }
    // prettier-ignore
    set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
        this.Ah = Ah | 0;
        this.Al = Al | 0;
        this.Bh = Bh | 0;
        this.Bl = Bl | 0;
        this.Ch = Ch | 0;
        this.Cl = Cl | 0;
        this.Dh = Dh | 0;
        this.Dl = Dl | 0;
        this.Eh = Eh | 0;
        this.El = El | 0;
        this.Fh = Fh | 0;
        this.Fl = Fl | 0;
        this.Gh = Gh | 0;
        this.Gl = Gl | 0;
        this.Hh = Hh | 0;
        this.Hl = Hl | 0;
    }
    _cloneInto(to) {
        (to ||= new this.constructor()).set(...this.get());
        return this._cloneIntoMeta(to);
    }
    process(view, offset) {
        // Extend the first 16 words into the remaining 64 words w[16..79] of the message schedule array
        for (let i = 0; i < 16; i++, offset += 4) {
            SHA512_W_H[i] = view.getUint32(offset);
            SHA512_W_L[i] = view.getUint32((offset += 4));
        }
        for (let i = 16; i < 80; i++) {
            // s0 := (w[i-15] rightrotate 1) xor (w[i-15] rightrotate 8) xor (w[i-15] rightshift 7)
            const W15h = SHA512_W_H[i - 15] | 0;
            const W15l = SHA512_W_L[i - 15] | 0;
            const s0h = u64.rotrSH(W15h, W15l, 1) ^ u64.rotrSH(W15h, W15l, 8) ^ u64.shrSH(W15h, W15l, 7);
            const s0l = u64.rotrSL(W15h, W15l, 1) ^ u64.rotrSL(W15h, W15l, 8) ^ u64.shrSL(W15h, W15l, 7);
            // s1 := (w[i-2] rightrotate 19) xor (w[i-2] rightrotate 61) xor (w[i-2] rightshift 6)
            const W2h = SHA512_W_H[i - 2] | 0;
            const W2l = SHA512_W_L[i - 2] | 0;
            const s1h = u64.rotrSH(W2h, W2l, 19) ^ u64.rotrBH(W2h, W2l, 61) ^ u64.shrSH(W2h, W2l, 6);
            const s1l = u64.rotrSL(W2h, W2l, 19) ^ u64.rotrBL(W2h, W2l, 61) ^ u64.shrSL(W2h, W2l, 6);
            // SHA512_W[i] = s0 + s1 + SHA512_W[i - 7] + SHA512_W[i - 16];
            const SUMl = u64.add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
            const SUMh = u64.add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
            SHA512_W_H[i] = SUMh | 0;
            SHA512_W_L[i] = SUMl | 0;
        }
        let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        // Compression function main loop, 80 rounds
        for (let i = 0; i < 80; i++) {
            // S1 := (e rightrotate 14) xor (e rightrotate 18) xor (e rightrotate 41)
            const sigma1h = u64.rotrSH(Eh, El, 14) ^ u64.rotrSH(Eh, El, 18) ^ u64.rotrBH(Eh, El, 41);
            const sigma1l = u64.rotrSL(Eh, El, 14) ^ u64.rotrSL(Eh, El, 18) ^ u64.rotrBL(Eh, El, 41);
            //const T1 = (H + sigma1 + Chi(E, F, G) + SHA256_K[i] + SHA256_W[i]) | 0;
            const CHIh = (Eh & Fh) ^ (~Eh & Gh);
            const CHIl = (El & Fl) ^ (~El & Gl);
            // T1 = H + sigma1 + Chi(E, F, G) + SHA512_K[i] + SHA512_W[i]
            // prettier-ignore
            const T1ll = u64.add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
            const T1h = u64.add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
            const T1l = T1ll | 0;
            // S0 := (a rightrotate 28) xor (a rightrotate 34) xor (a rightrotate 39)
            const sigma0h = u64.rotrSH(Ah, Al, 28) ^ u64.rotrBH(Ah, Al, 34) ^ u64.rotrBH(Ah, Al, 39);
            const sigma0l = u64.rotrSL(Ah, Al, 28) ^ u64.rotrBL(Ah, Al, 34) ^ u64.rotrBL(Ah, Al, 39);
            const MAJh = (Ah & Bh) ^ (Ah & Ch) ^ (Bh & Ch);
            const MAJl = (Al & Bl) ^ (Al & Cl) ^ (Bl & Cl);
            Hh = Gh | 0;
            Hl = Gl | 0;
            Gh = Fh | 0;
            Gl = Fl | 0;
            Fh = Eh | 0;
            Fl = El | 0;
            ({ h: Eh, l: El } = u64.add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
            Dh = Ch | 0;
            Dl = Cl | 0;
            Ch = Bh | 0;
            Cl = Bl | 0;
            Bh = Ah | 0;
            Bl = Al | 0;
            const All = u64.add3L(T1l, sigma0l, MAJl);
            Ah = u64.add3H(All, T1h, sigma0h, MAJh);
            Al = All | 0;
        }
        // Add the compressed chunk to the current hash value
        ({ h: Ah, l: Al } = u64.add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
        ({ h: Bh, l: Bl } = u64.add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
        ({ h: Ch, l: Cl } = u64.add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
        ({ h: Dh, l: Dl } = u64.add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
        ({ h: Eh, l: El } = u64.add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
        ({ h: Fh, l: Fl } = u64.add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
        ({ h: Gh, l: Gl } = u64.add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
        ({ h: Hh, l: Hl } = u64.add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
        this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
    }
    roundClean() {
        clean(SHA512_W_H, SHA512_W_L);
    }
    destroy() {
        // HashMD callers route post-destroy usability through `destroyed`; zeroizing alone still leaves
        // update()/digest() callable on reused instances.
        this.destroyed = true;
        clean(this.buffer);
        this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
}
/** Internal SHA-512 hash class grounded in RFC 6234 §6.3 and §6.4. */
class _SHA512 extends SHA2_64B {
    constructor() {
        super(64, SHA512_IV);
    }
}
/** Internal SHA-384 hash class grounded in RFC 6234 §6.3 and §6.4. */
class _SHA384 extends SHA2_64B {
    constructor() {
        super(48, SHA384_IV);
    }
}
/**
 * Truncated SHA512/256 and SHA512/224.
 * SHA512_IV is XORed with 0xa5a5a5a5a5a5a5a5, then used as "intermediary" IV of SHA512/t.
 * Then t hashes string to produce result IV.
 * See the repo-side derivation recipe in `test/misc/sha2-gen-iv.js`.
 * These IV literals are checked against that script rather than a dedicated
 * local RFC section.
 */
/** SHA-512/224 IV derived by the SHA-512/t recipe in `test/misc/sha2-gen-iv.js` and
 * stored as sixteen big-endian 32-bit halves. */
const T224_IV = /* @__PURE__ */ Uint32Array.from([
    0x8c3d37c8, 0x19544da2, 0x73e19966, 0x89dcd4d6, 0x1dfab7ae, 0x32ff9c82, 0x679dd514, 0x582f9fcf,
    0x0f6d2b69, 0x7bd44da8, 0x77e36f73, 0x04c48942, 0x3f9d85a8, 0x6a1d36c8, 0x1112e6ad, 0x91d692a1,
]);
/** SHA-512/256 IV derived by the SHA-512/t recipe in `test/misc/sha2-gen-iv.js` and
 * stored as sixteen big-endian 32-bit halves. */
const T256_IV = /* @__PURE__ */ Uint32Array.from([
    0x22312194, 0xfc2bf72c, 0x9f555fa3, 0xc84c64c2, 0x2393b86b, 0x6f53b151, 0x96387719, 0x5940eabd,
    0x96283ee2, 0xa88effe3, 0xbe5e1e25, 0x53863992, 0x2b0199fc, 0x2c85b8aa, 0x0eb72ddc, 0x81c52ca2,
]);
/** Internal SHA-512/224 hash class using the derived `T224_IV` and the shared
 * RFC 6234 §6.4 compression engine. */
class _SHA512_224 extends SHA2_64B {
    constructor() {
        super(28, T224_IV);
    }
}
/** Internal SHA-512/256 hash class using the derived `T256_IV` and the shared
 * RFC 6234 §6.4 compression engine. */
class _SHA512_256 extends SHA2_64B {
    constructor() {
        super(32, T256_IV);
    }
}
/**
 * SHA2-256 hash function from RFC 4634. In JS it's the fastest: even faster than Blake3. Some info:
 *
 * - Trying 2^128 hashes would get 50% chance of collision, using birthday attack.
 * - BTC network is doing 2^70 hashes/sec (2^95 hashes/year) as per 2025.
 * - Each sha256 hash is executing 2^18 bit operations.
 * - Good 2024 ASICs can do 200Th/sec with 3500 watts of power, corresponding to 2^36 hashes/joule.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-256.
 * ```ts
 * sha256(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha256 = /* @__PURE__ */ createHasher(() => new _SHA256(), 
/* @__PURE__ */ oidNist(0x01));
/**
 * SHA2-224 hash function from RFC 4634.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-224.
 * ```ts
 * sha224(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha224 = /* @__PURE__ */ createHasher(() => new _SHA224(), 
/* @__PURE__ */ oidNist(0x04));
/**
 * SHA2-512 hash function from RFC 4634.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-512.
 * ```ts
 * sha512(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha512 = /* @__PURE__ */ createHasher(() => new _SHA512(), 
/* @__PURE__ */ oidNist(0x03));
/**
 * SHA2-384 hash function from RFC 4634.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-384.
 * ```ts
 * sha384(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha384 = /* @__PURE__ */ createHasher(() => new _SHA384(), 
/* @__PURE__ */ oidNist(0x02));
/**
 * SHA2-512/256 "truncated" hash function, with improved resistance to length extension attacks.
 * See the paper on {@link https://eprint.iacr.org/2010/548.pdf | truncated SHA512}.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-512/256.
 * ```ts
 * sha512_256(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha512_256 = /* @__PURE__ */ createHasher(() => new _SHA512_256(), 
/* @__PURE__ */ oidNist(0x06));
/**
 * SHA2-512/224 "truncated" hash function, with improved resistance to length extension attacks.
 * See the paper on {@link https://eprint.iacr.org/2010/548.pdf | truncated SHA512}.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-512/224.
 * ```ts
 * sha512_224(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha512_224 = /* @__PURE__ */ createHasher(() => new _SHA512_224(), 
/* @__PURE__ */ oidNist(0x05));
return { _SHA256, _SHA224, _SHA512, _SHA384, _SHA512_224, _SHA512_256, sha256, sha224, sha512, sha384, sha512_256, sha512_224 };
})();

// ---- vendor/noble-hashes/sha3.js ----
const __vendor_noble_hashes_sha3_js = (() => {
/**
 * SHA3 (keccak) hash function, based on a new "Sponge function" design.
 * Different from older hashes, the internal state is bigger than output size.
 *
 * Check out
 * {@link https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf | FIPS-202},
 * {@link https://keccak.team/keccak.html | Website}, and
 * {@link https://crypto.stackexchange.com/q/15727 | the differences between
 * SHA-3 and Keccak}.
 *
 * Check out `sha3-addons` module for cSHAKE, k12, and others.
 * @module
 */
const { split } = __vendor_noble_hashes__u64_js;
// prettier-ignore
const { abool, abytes, aexists, anumber, aoutput, checkOpts, clean, createHasher, oidNist, swap32IfBE, u32 } = __vendor_noble_hashes_utils_js;
// No __PURE__ annotations in sha3 header:
// EVERYTHING is in fact used on every export.
// Various per round constants calculations
const _0n = BigInt(0);
const _1n = BigInt(1);
const _2n = BigInt(2);
const _7n = BigInt(7);
const _256n = BigInt(256);
// FIPS 202 Algorithm 5 rc(): when the outgoing bit is 1, the 8-bit LFSR xors
// taps 0, 4, 5, and 6, which compresses to the feedback mask `0x71`.
const _0x71n = BigInt(0x71);
const SHA3_PI = [];
const SHA3_ROTL = [];
const _SHA3_IOTA = []; // no pure annotation: var is always used
for (let round = 0, R = _1n, x = 1, y = 0; round < 24; round++) {
    // Pi
    [x, y] = [y, (2 * x + 3 * y) % 5];
    SHA3_PI.push(2 * (5 * y + x));
    // Rotational
    SHA3_ROTL.push((((round + 1) * (round + 2)) / 2) % 64);
    // Iota
    let t = _0n;
    for (let j = 0; j < 7; j++) {
        R = ((R << _1n) ^ ((R >> _7n) * _0x71n)) % _256n;
        if (R & _2n)
            t ^= _1n << ((_1n << BigInt(j)) - _1n);
    }
    _SHA3_IOTA.push(t);
}
const IOTAS = split(_SHA3_IOTA, true);
// `split(..., true)` keeps the local little-endian lane-word layout used by
// `state32`, so these `H` / `L` tables follow the file's first-word /
// second-word lane slots rather than `_u64.ts`'s usual high/low naming.
const SHA3_IOTA_H = IOTAS[0];
const SHA3_IOTA_L = IOTAS[1];
// 64-bit left rotates as u32 pairs. Inlined here (not imported from _u64) so V8 can
// inline them into keccakP — the import path costs ~24% on sha3_256. SHA3 is the only
// consumer of left-rotates; other hashes use right-rotates from _u64.
// Valid for s in 1..31 (SH/SL) and 33..63 (BH/BL); keccak never rotates by 0/32/64.
const rotlSH = (h, l, s) => (h << s) | (l >>> (32 - s));
const rotlSL = (h, l, s) => (l << s) | (h >>> (32 - s));
const rotlBH = (h, l, s) => (l << (s - 32)) | (h >>> (64 - s));
const rotlBL = (h, l, s) => (h << (s - 32)) | (l >>> (64 - s));
const rotlH = (h, l, s) => (s > 32 ? rotlBH(h, l, s) : rotlSH(h, l, s));
const rotlL = (h, l, s) => (s > 32 ? rotlBL(h, l, s) : rotlSL(h, l, s));
// Reused Theta scratch buffer (column parities), same pattern as SHA256_W in sha2.
// keccakP never calls user code, so the shared buffer cannot be observed mid-permutation.
const B = new Uint32Array(5 * 2);
/**
 * `keccakf1600` internal permutation, additionally allows adjusting the round count.
 * @param s - 5x5 Keccak state encoded as 25 lanes split into 50 uint32 words
 *   in this file's local little-endian lane-word order
 * @param rounds - number of rounds to execute
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @throws If `rounds` is outside the supported `1..24` range. {@link Error}
 * @example
 * Permute a Keccak state with the default 24 rounds.
 * ```ts
 * keccakP(new Uint32Array(50));
 * ```
 */
function keccakP(s, rounds = 24) {
    if (!(s instanceof Uint32Array))
        throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
    if (s.length !== 50)
        throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
    anumber(rounds, 'rounds');
    // This implementation precomputes only the standard Keccak-f[1600] 24-round Iota table.
    if (rounds < 1 || rounds > 24)
        throw new Error('"rounds" expected integer 1..24');
    // NOTE: all indices are x2 since we store state as u32 instead of u64 (bigints to slow in js)
    for (let round = 24 - rounds; round < 24; round++) {
        // Theta θ
        for (let x = 0; x < 10; x++)
            B[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
        for (let x = 0; x < 10; x += 2) {
            const idx1 = (x + 8) % 10;
            const idx0 = (x + 2) % 10;
            const B0 = B[idx0];
            const B1 = B[idx0 + 1];
            const Th = rotlH(B0, B1, 1) ^ B[idx1];
            const Tl = rotlL(B0, B1, 1) ^ B[idx1 + 1];
            for (let y = 0; y < 50; y += 10) {
                s[x + y] ^= Th;
                s[x + y + 1] ^= Tl;
            }
        }
        // Rho (ρ) and Pi (π)
        let curH = s[2];
        let curL = s[3];
        for (let t = 0; t < 24; t++) {
            const shift = SHA3_ROTL[t];
            const Th = rotlH(curH, curL, shift);
            const Tl = rotlL(curH, curL, shift);
            const PI = SHA3_PI[t];
            curH = s[PI];
            curL = s[PI + 1];
            s[PI] = Th;
            s[PI + 1] = Tl;
        }
        // Chi (χ)
        // Same as:
        // for (let x = 0; x < 10; x++) B[x] = s[y + x];
        // for (let x = 0; x < 10; x++) s[y + x] ^= ~B[(x + 2) % 10] & B[(x + 4) % 10];
        for (let y = 0; y < 50; y += 10) {
            const b0 = s[y], b1 = s[y + 1], b2 = s[y + 2], b3 = s[y + 3];
            s[y] ^= ~s[y + 2] & s[y + 4];
            s[y + 1] ^= ~s[y + 3] & s[y + 5];
            s[y + 2] ^= ~s[y + 4] & s[y + 6];
            s[y + 3] ^= ~s[y + 5] & s[y + 7];
            s[y + 4] ^= ~s[y + 6] & s[y + 8];
            s[y + 5] ^= ~s[y + 7] & s[y + 9];
            s[y + 6] ^= ~s[y + 8] & b0;
            s[y + 7] ^= ~s[y + 9] & b1;
            s[y + 8] ^= ~b0 & b2;
            s[y + 9] ^= ~b1 & b3;
        }
        // Iota (ι)
        s[0] ^= SHA3_IOTA_H[round];
        s[1] ^= SHA3_IOTA_L[round];
    }
    clean(B);
}
/**
 * Keccak sponge function.
 * @param blockLen - absorb/squeeze rate in bytes
 * @param suffix - domain separation suffix byte
 * @param outputLen - default digest length in bytes. This base sponge only
 *   requires a non-negative integer; wrappers that need positive output
 *   lengths must enforce that themselves.
 * @param enableXOF - whether XOF output is allowed
 * @param rounds - number of Keccak-f rounds
 * @example
 * Build a sponge state, absorb bytes, then finalize a digest.
 * ```ts
 * const hash = new Keccak(136, 0x06, 32);
 * hash.update(new Uint8Array([1, 2, 3]));
 * hash.digest();
 * ```
 */
class Keccak {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF;
    enableXOF = false;
    rounds;
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
        anumber(blockLen, 'blockLen');
        anumber(suffix, 'suffix');
        anumber(rounds, 'rounds');
        abool(enableXOF, 'enableXOF');
        this.blockLen = blockLen;
        this.suffix = suffix;
        this.outputLen = outputLen;
        this.enableXOF = enableXOF;
        this.canXOF = enableXOF;
        this.rounds = rounds;
        // Can be passed from user as dkLen
        anumber(outputLen, 'outputLen');
        // Only keccak-f1600 is supported: 1600 bits (5x5 matrix of 64bit) === 200 bytes of state.
        if (!(0 < blockLen && blockLen < 200))
            throw new Error('"blockLen" must be 1..199');
        this.state = new Uint8Array(200);
        this.state32 = u32(this.state);
    }
    clone() {
        return this._cloneInto();
    }
    keccak() {
        swap32IfBE(this.state32);
        keccakP(this.state32, this.rounds);
        swap32IfBE(this.state32);
        this.posOut = 0;
        this.pos = 0;
    }
    update(data) {
        aexists(this);
        abytes(data);
        const { blockLen, state, state32 } = this;
        const len = data.length;
        // Absorb full blocks with u32 XORs when both sides are 4-byte aligned.
        // XOR of same-position words equals XOR of same-position bytes, so this is endianness-safe.
        const canUseU32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
        const blockLen32 = blockLen / 4;
        const data32 = canUseU32 && len >= blockLen ? u32(data) : undefined;
        for (let pos = 0; pos < len;) {
            if (data32 !== undefined && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
                for (let i = 0, o = pos / 4; i < blockLen32; i++)
                    state32[i] ^= data32[o + i];
                pos += blockLen;
                // Subclasses (_KeccakPRG) read `this.pos` inside their `keccak()` override,
                // so it must reflect the fully-absorbed block before the permutation fires.
                this.pos = blockLen;
                this.keccak();
                continue;
            }
            const take = Math.min(blockLen - this.pos, len - pos);
            for (let i = 0; i < take; i++)
                state[this.pos++] ^= data[pos++];
            if (this.pos === blockLen)
                this.keccak();
        }
        return this;
    }
    finish() {
        if (this.finished)
            return;
        this.finished = true;
        const { state, suffix, pos, blockLen } = this;
        // FIPS 202 appends the SHA3/SHAKE domain-separation suffix before pad10*1.
        // These byte values already include the first padding bit, while the
        // final `0x80` below supplies the closing `1` bit in the last rate byte.
        state[pos] ^= suffix;
        // If that combined suffix lands in the last rate byte and already sets
        // bit 7, absorb it first so the final pad10*1 bit can be xored into a
        // fresh block.
        if ((suffix & 0x80) !== 0 && pos === blockLen - 1)
            this.keccak();
        state[blockLen - 1] ^= 0x80;
        this.keccak();
    }
    writeInto(out) {
        aexists(this, false);
        abytes(out);
        this.finish();
        const bufferOut = this.state;
        const { blockLen } = this;
        for (let pos = 0, len = out.length; pos < len;) {
            if (this.posOut >= blockLen)
                this.keccak();
            const take = Math.min(blockLen - this.posOut, len - pos);
            out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
            this.posOut += take;
            pos += take;
        }
        return out;
    }
    xofInto(out) {
        // Plain SHA3/Keccak usage with XOF is probably a mistake, but this base
        // class is also reused by SHAKE/cSHAKE/KMAC/TupleHash/ParallelHash/
        // TurboSHAKE/KangarooTwelve wrappers that intentionally enable XOF.
        if (!this.enableXOF)
            throw new Error('XOF is not enabled');
        return this.writeInto(out);
    }
    xof(bytes) {
        anumber(bytes);
        return this.xofInto(new Uint8Array(bytes));
    }
    digestInto(out) {
        aoutput(out, this);
        if (this.finished)
            throw new Error('digest() was already called');
        // `aoutput(...)` allows oversized buffers; digestInto() must fill only the advertised digest.
        this.writeInto(out.length === this.outputLen ? out : out.subarray(0, this.outputLen));
        this.destroy();
    }
    digest() {
        const out = new Uint8Array(this.outputLen);
        this.digestInto(out);
        return out;
    }
    destroy() {
        this.destroyed = true;
        clean(this.state);
    }
    _cloneInto(to) {
        const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
        to ||= new Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
        // Reused destinations can come from a different rate/capacity variant, so clone must rewrite
        // the sponge geometry as well as the state words.
        to.blockLen = blockLen;
        to.state32.set(this.state32);
        // Sponge padding and XOF output are positional, so both offsets are part of the clone state.
        to.pos = this.pos;
        to.posOut = this.posOut;
        to.finished = this.finished;
        to.rounds = rounds;
        // Suffix can change in cSHAKE
        to.suffix = suffix;
        to.outputLen = outputLen;
        to.enableXOF = enableXOF;
        // Clones must preserve the public capability bit too; `_KMAC` reuses this path and deep clone
        // tests compare instance fields directly, so leaving `canXOF` behind makes the clone lie.
        to.canXOF = this.canXOF;
        to.destroyed = this.destroyed;
        return to;
    }
}
const genKeccak = (suffix, blockLen, outputLen, info = {}) => createHasher(() => new Keccak(blockLen, suffix, outputLen), info);
/**
 * SHA3-224 hash function.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA3-224.
 * ```ts
 * sha3_224(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha3_224 = /* @__PURE__ */ genKeccak(0x06, 144, 28, 
/* @__PURE__ */ oidNist(0x07));
/**
 * SHA3-256 hash function. Different from keccak-256.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA3-256.
 * ```ts
 * sha3_256(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha3_256 = /* @__PURE__ */ genKeccak(0x06, 136, 32, 
/* @__PURE__ */ oidNist(0x08));
/**
 * SHA3-384 hash function.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA3-384.
 * ```ts
 * sha3_384(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha3_384 = /* @__PURE__ */ genKeccak(0x06, 104, 48, 
/* @__PURE__ */ oidNist(0x09));
/**
 * SHA3-512 hash function.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA3-512.
 * ```ts
 * sha3_512(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha3_512 = /* @__PURE__ */ genKeccak(0x06, 72, 64, 
/* @__PURE__ */ oidNist(0x0a));
/**
 * Keccak-224 hash function.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with Keccak-224.
 * ```ts
 * keccak_224(new Uint8Array([97, 98, 99]));
 * ```
 */
const keccak_224 = /* @__PURE__ */ genKeccak(0x01, 144, 28);
/**
 * Keccak-256 hash function. Different from SHA3-256.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with Keccak-256.
 * ```ts
 * keccak_256(new Uint8Array([97, 98, 99]));
 * ```
 */
const keccak_256 = /* @__PURE__ */ genKeccak(0x01, 136, 32);
/**
 * Keccak-384 hash function.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with Keccak-384.
 * ```ts
 * keccak_384(new Uint8Array([97, 98, 99]));
 * ```
 */
const keccak_384 = /* @__PURE__ */ genKeccak(0x01, 104, 48);
/**
 * Keccak-512 hash function.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with Keccak-512.
 * ```ts
 * keccak_512(new Uint8Array([97, 98, 99]));
 * ```
 */
const keccak_512 = /* @__PURE__ */ genKeccak(0x01, 72, 64);
const genShake = (suffix, blockLen, outputLen, info = {}) => createHasher((opts = {}) => {
    opts = checkOpts({}, opts);
    return new Keccak(blockLen, suffix, opts.dkLen === undefined ? outputLen : opts.dkLen, true);
}, info);
/**
 * SHAKE128 XOF with 128-bit security and a 16-byte default output.
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE128.
 * ```ts
 * shake128(new Uint8Array([97, 98, 99]), { dkLen: 32 });
 * ```
 */
const shake128 = 
/* @__PURE__ */
genShake(0x1f, 168, 16, /* @__PURE__ */ oidNist(0x0b));
/**
 * SHAKE256 XOF with 256-bit security and a 32-byte default output.
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE256.
 * ```ts
 * shake256(new Uint8Array([97, 98, 99]), { dkLen: 64 });
 * ```
 */
const shake256 = 
/* @__PURE__ */
genShake(0x1f, 136, 32, /* @__PURE__ */ oidNist(0x0c));
/**
 * SHAKE128 XOF with 256-bit output (NIST version).
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE128 using a 32-byte default output.
 * ```ts
 * shake128_32(new Uint8Array([97, 98, 99]), { dkLen: 32 });
 * ```
 */
const shake128_32 = 
/* @__PURE__ */
genShake(0x1f, 168, 32, /* @__PURE__ */ oidNist(0x0b));
/**
 * SHAKE256 XOF with 512-bit output (NIST version).
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE256 using a 64-byte default output.
 * ```ts
 * shake256_64(new Uint8Array([97, 98, 99]), { dkLen: 64 });
 * ```
 */
const shake256_64 = 
/* @__PURE__ */
genShake(0x1f, 136, 64, /* @__PURE__ */ oidNist(0x0c));
return { keccakP, Keccak, sha3_224, sha3_256, sha3_384, sha3_512, keccak_224, keccak_256, keccak_384, keccak_512, shake128, shake256, shake128_32, shake256_64 };
})();

// ---- src/crypto.js ----
const __src_crypto_js = (() => {
/**
 * The three functions the checker takes from the two vendored libraries (vendor/README.md). Nothing else in `src/`
 * reads those libraries.
 */
const ed25519 = __vendor_noble_ed25519_index_js;
const { sha256: librarySha256, sha512 } = __vendor_noble_hashes_sha2_js;
const { keccak_256 } = __vendor_noble_hashes_sha3_js;

// The Ed25519 library brings no hash function of its own: it is given SHA-512 here.
ed25519.hashes.sha512 = sha512;

/**
 * SHA-256.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array} 32 bytes
 */
function sha256(bytes) {
  return librarySha256(bytes);
}

/**
 * Keccak-256, the checksum inside a Monero address (payout-target.js).
 * @param {Uint8Array} bytes
 * @returns {Uint8Array} 32 bytes
 */
function keccak256(bytes) {
  return keccak_256(bytes);
}

/**
 * Is `signature` an Ed25519 signature of `message` made with the private half of `publicKey`?
 * @param {Uint8Array} publicKey 32 bytes
 * @param {Uint8Array} message
 * @param {Uint8Array} signature 64 bytes
 * @returns {boolean}
 */
function ed25519Verify(publicKey, message, signature) {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
return { sha256, keccak256, ed25519Verify };
})();

// ---- src/messages.js ----
const __src_messages_js = (() => {
// @ts-check
/**
 * What is hashed and what is signed.
 *
 * Every signed message starts with a tag that names its purpose, then a line feed, then the content. Because of the
 * tag, a signature made for one purpose never passes as a signature for another.
 *
 * In a receipt a hash is written `sha256:` + 64 hex characters and a signature `ed25519:` + 128 hex characters.
 */
const { fromHex, toHex, utf8 } = __src_bytes_js;
const { canonicalJson } = __src_canonical_js;
const { ed25519Verify, sha256 } = __src_crypto_js;

const TAG = {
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
function hashOf(text) {
  return `sha256:${toHex(sha256(utf8(text)))}`;
}

/**
 * The hash of a commitment: the hash of the canonical JSON of its `tuple`.
 * @param {object} tuple
 * @returns {string}
 */
function tupleHash(tuple) {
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
function commitmentMessage(hash) {
  return `${TAG.commitment}\n${hash}`;
}

/**
 * The message signed for a route receipt: the tag, a line feed, the canonical JSON of the receipt without its
 * `signature`.
 * @param {object} receipt
 * @returns {string}
 */
function routeReceiptMessage(receipt) {
  return `${TAG.routeReceipt}\n${canonicalJson(without(receipt, 'signature'))}`;
}

/**
 * The message signed for a link statement: the tag, a line feed, the canonical JSON of the statement without its
 * `signature`.
 * @param {object} statement
 * @returns {string}
 */
function linkStatementMessage(statement) {
  return `${TAG.linkStatement}\n${canonicalJson(without(statement, 'signature'))}`;
}

/**
 * The message the root key signs for a key list: the tag, a line feed, the canonical JSON of the list without its
 * `rootSignature`.
 * @param {object} keyList
 * @returns {string}
 */
function keyListMessage(keyList) {
  return `${TAG.keyList}\n${canonicalJson(without(keyList, 'rootSignature'))}`;
}

/**
 * Did the key `publicKey` (64 hex characters) sign `message`? `signature` is written as in a receipt.
 * @param {string} publicKey
 * @param {string} message
 * @param {string} signature
 * @returns {boolean}
 */
function isSignedBy(publicKey, message, signature) {
  const written = /^ed25519:([0-9a-f]{128})$/.exec(signature);
  if (!written || !/^[0-9a-f]{64}$/.test(publicKey)) return false;
  return ed25519Verify(fromHex(publicKey), utf8(message), fromHex(/** @type {string} */ (written[1])));
}
return { TAG, hashOf, tupleHash, commitmentMessage, routeReceiptMessage, linkStatementMessage, keyListMessage, isSignedBy };
})();

// ---- src/keys.js ----
const __src_keys_js = (() => {
// @ts-check
/**
 * The key list and the root key.
 *
 * Receipts are signed with a signing key. A signing key counts only while it stands in a key list that the root key
 * signed. The root key's public half is fixed in this checker (keys/root-keys.json); its private half is kept
 * offline and signs nothing but key lists. So a key list can come from anywhere: it is believed because of the root
 * signature, not because of where it was fetched.
 */
const { isSignedBy, keyListMessage } = __src_messages_js;

/** @import { Key, KeyList } from './shapes.js' */
/** @typedef {{ ok: false, reason: string }} Refusal */
/** @typedef {{ ok: true } | Refusal} Verdict */
/** @typedef {{ keyId: string, publicKey: string }} RootKey */

/** @type {Verdict} */
const ACCEPTED = { ok: true };

/**
 * @param {string} reason
 * @returns {Refusal}
 */
function refused(reason) {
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
function checkKeyList(keyList, rootKeys, leastSequence = 0) {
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
function keyAt(keyList, keyId, signedAt) {
  const key = keyList.keys.find((candidate) => candidate.keyId === keyId);
  if (!key) return null;
  const at = Date.parse(signedAt);
  if (!Number.isFinite(at)) return null;
  if (at < Date.parse(key.validFrom)) return null;
  if (key.validUntil !== null && at >= Date.parse(key.validUntil)) return null;
  return key;
}
return { ACCEPTED, refused, checkKeyList, keyAt };
})();

// ---- src/payout-target.js ----
const __src_payout_target_js = (() => {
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
const { sameBytes, toHex } = __src_bytes_js;
const { keccak256, sha256 } = __src_crypto_js;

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
function canonicalPayoutTarget(destAsset, address, memo) {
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
return { canonicalPayoutTarget };
})();

// ---- src/shapes.js ----
const __src_shapes_js = (() => {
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
function readCommitment(value) {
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
function readRouteReceipt(value) {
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
function readLinkStatement(value) {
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
function readKeyList(value) {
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
function readJson(pasted) {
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
function member(value, name) {
  return typeof value === 'object' && value !== null ? /** @type {Record<string, unknown>} */ (value)[name] : undefined;
}
return { readCommitment, readRouteReceipt, readLinkStatement, readKeyList, readJson, member };
})();

// ---- src/receipt.js ----
const __src_receipt_js = (() => {
// @ts-check
/**
 * A receipt: the commitment (the destination that was locked for an order) and the route receipt (the deposit
 * address of the route that pays that destination).
 */
const { crockford32 } = __src_bytes_js;
const { ACCEPTED, keyAt, refused } = __src_keys_js;
const { commitmentMessage, isSignedBy, routeReceiptMessage, tupleHash } = __src_messages_js;
const { member, readCommitment, readJson, readRouteReceipt } = __src_shapes_js;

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
function verifyCommitment(commitment, keyList) {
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
function verifyRouteReceipt(receipt, commitment, keyList) {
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
function verificationCode(hash) {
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
function parseReceipt(pasted) {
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
function sameReceiptBinding(earlier, current) {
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
function verifyReceiptBundle(pasted, keyList) {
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
return { verifyCommitment, verifyRouteReceipt, verificationCode, parseReceipt, sameReceiptBinding, verifyReceiptBundle };
})();

// ---- src/payment-link.js ----
const __src_payment_link_js = (() => {
// @ts-check
/**
 * Orders made from a payment link.
 *
 * A payment link is a receiving coin and its owner's own address. Whoever pays through a link is never shown that
 * address. In place of the commitment the payer gets a link statement: the same facts without the destination, with
 * the link's code and the commitment's hash. The link's code is made from the destination, so the statement says
 * "the address locked for this order is the address of the link with this code".
 */
const { crockford32, toHex, utf8 } = __src_bytes_js;
const { canonicalJson } = __src_canonical_js;
const { sha256 } = __src_crypto_js;
const { ACCEPTED, keyAt, refused } = __src_keys_js;
const { isSignedBy, linkStatementMessage, TAG, tupleHash } = __src_messages_js;
const { canonicalPayoutTarget } = __src_payout_target_js;
const { verifyRouteReceipt } = __src_receipt_js;
const { member, readJson, readLinkStatement, readRouteReceipt } = __src_shapes_js;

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
function verifyLinkStatement(statement, keyList) {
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
function parseLinkReceipt(pasted) {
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
function sameLinkBinding(earlier, current) {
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
function verifyLinkReceiptBundle(pasted, keyList) {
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
function linkCode({ destAsset, address, extraId, nonce }) {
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
function linkCodeFor(destAsset, address, memo, nonce) {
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
function linkStatementPaysTarget(statement, target) {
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
return { verifyLinkStatement, parseLinkReceipt, sameLinkBinding, verifyLinkReceiptBundle, linkCode, linkCodeFor, linkStatementPaysTarget };
})();

// ---- src/check.js ----
const __src_check_js = (() => {
// @ts-check
/**
 * The whole check as the page and the command line use it: read what was pasted, check it against a key list, and
 * say in plain words what was found.
 */
const { checkKeyList, keyAt } = __src_keys_js;
const { linkStatementPaysTarget, parseLinkReceipt, verifyLinkReceiptBundle } = __src_payment_link_js;
const { parseReceipt, verificationCode, verifyReceiptBundle } = __src_receipt_js;
const { member, readJson, readKeyList } = __src_shapes_js;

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
function bundledKeyList(bundled, rootKeys) {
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
function readNewerKeyList(pasted, rootKeys, current) {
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
function checkReceipt(pasted, keyList) {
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
function checkReceiver(pasted, own) {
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
function explain(reason) {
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
function describeKeyList(keyList) {
  return `key list number ${keyList.sequence}, issued ${keyList.issuedAt}, signed by the root key ${keyList.rootKeyId}`;
}

/**
 * What a report says, as lines of plain text. The first line is the answer.
 *
 * @param {Report} report
 * @returns {string[]}
 */
function describe(report) {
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
return { bundledKeyList, readNewerKeyList, checkReceipt, checkReceiver, explain, describeKeyList, describe };
})();

// ---- src/cli.js ----
const __src_cli_js = (() => {
// @ts-check
/**
 * The check on the command line:
 *
 *   node checker.mjs receipt.json [--keys status.json] [--address ADDRESS [--memo MEMO] --nonce NONCE]
 *
 * It reads the files it is given and nothing else, and it makes no network request.
 * Exit code: 0 the receipt is valid, 1 it is not, 2 the command was not understood or a file could not be read.
 */

const keyListFile = __keys_key_list_json;
const rootKeys = __keys_root_keys_json;
const { bundledKeyList, checkReceipt, checkReceiver, describe, describeKeyList, explain, readNewerKeyList } = __src_check_js;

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
return {  };
})();
