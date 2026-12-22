# Test vectors

Receipts to test a checker with, ours or your own.

- `sample.json` is the sample receipt the site shows on its verify page: a real order to an address nobody holds a key for. It was never paid. **Never send coins to a deposit address in this folder.**
- `sample.commitment-only.json` is its commitment alone. It is valid too.
- Each `sample.changed-….json` is a copy with one thing changed. Every one of them must fail.
- `index.json` lists every file with the answer a checker must give for it: valid, or the reason it fails. For a valid file it also holds what the receipt covers.
- `steps.json` holds the values on the way for every file: the canonical JSON, the hash, each signed message as hex, the keys and the signatures. With it you can compare each step of your own check, or of a check by hand (`FORMATS.md`).

The answers hold under the key list in `keys/key-list.json`.

Run our checker over one file:

    node checker.mjs vectors/sample.json
