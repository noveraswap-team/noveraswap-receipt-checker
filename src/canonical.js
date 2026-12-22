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
export function canonicalJson(value) {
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
