# The receipt formats

This file describes the receipts of NoveraSwap in words. You do not need it to use the checker. It is for anyone who wants to confirm the checker without trusting our code: with it you can check a receipt by hand with standard tools (the last part), or write a checker in another language. `src/` is our own checker; it follows this file.

Contents:

1. [Writing conventions](#1-writing-conventions)
2. [Canonical JSON](#2-canonical-json)
3. [Signed messages](#3-signed-messages)
4. [The key list and the root key](#4-the-key-list-and-the-root-key)
5. [The commitment](#5-the-commitment)
6. [The route receipt](#6-the-route-receipt)
7. [A receipt as it is copied](#7-a-receipt-as-it-is-copied)
8. [The verification code](#8-the-verification-code)
9. [Payment links](#9-payment-links)
10. [Reading rules](#10-reading-rules)
11. [Check a receipt by hand](#11-check-a-receipt-by-hand)

## 1. Writing conventions

- A receipt is JSON.
- **Hex** means two characters for each byte, `0`-`9` and `a`-`f`, in small letters. `0a1f` is the two bytes 10 and 31.
- A **hash** is SHA-256. It is written `sha256:` followed by 64 hex characters.
- A **signature** is Ed25519 (RFC 8032). It is 64 bytes, written `ed25519:` followed by 128 hex characters.
- A **public key** is an Ed25519 public key: 32 bytes, written as 64 hex characters.
- A **time** is UTC, written like `2026-12-17T16:34:04.175Z`: date, `T`, time to the second or finer, `Z`.
- A **coin** is written `<symbol>-<network>` in small letters and digits, for example `usdt-eth` or `btc-btc`. The part after the dash is the network.
- **Crockford base32** uses the 32 characters `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (no I, L, O, U). Each character stands for five bits.

## 2. Canonical JSON

Whatever is hashed or signed is first written as canonical JSON (RFC 8785), so that everybody hashes and signs the same bytes. The rules:

- No spaces and no line breaks anywhere.
- An object is `{`, its members separated by `,`, `}`. A member is its name in double quotes, `:`, its value. **The members are sorted by name.** All names in these formats are plain letters, so the order is the order of their character codes: a capital letter comes before every small letter, and otherwise it is alphabetical (`depositAddress`, `depositAsset`, `depositExtraId`).
- An array is `[`, its values in their own order separated by `,`, `]`.
- A text is in double quotes. Inside it, `"` is written `\"` and `\` is written `\\`. The control characters are written `\b`, `\t`, `\n`, `\f`, `\r`, and any other character below code 32 as `\u00` and two hex characters. Every other character is written as it is, not escaped.
- A number is written as JavaScript writes it. These formats use whole numbers only (`version`, `sequence`): plain digits.
- `null`, `true` and `false` are written so.
- The result is encoded as UTF-8.

Example: the object `{ "sequence": 1, "issuedAt": "2026-11-04T15:32:37.000Z" }` becomes the 52 bytes

    {"issuedAt":"2026-11-04T15:32:37.000Z","sequence":1}

## 3. Signed messages

Every signed message is a **tag**, one line feed (the single byte `0a`) and the **content**, as UTF-8 bytes. The tag names the purpose, so a signature made for one purpose never passes for another.

| What is signed | Tag | Content | Signed by |
|---|---|---|---|
| Commitment | `noveraswap:guard:commitment:v1` | the `hash` as the receipt writes it, `sha256:` included | a signing key |
| Route receipt | `noveraswap:guard:route-receipt:v1` | the canonical JSON of the route receipt without its `signature` | a signing key |
| Link statement | `noveraswap:guard:link-statement:v1` | the canonical JSON of the link statement without its `signature` | a signing key |
| Key list | `noveraswap:guard:key-manifest:v1` | the canonical JSON of the key list without its `rootSignature` | the root key |

The signature is a plain Ed25519 signature of these bytes. The message is not hashed first.

## 4. The key list and the root key

Receipts are signed with a **signing key**. A signing key counts as long as it stands in a **key list** that the **root key** signed. The root key is kept offline and signs nothing but key lists. Its public half is in `keys/root-keys.json`:

    [ { "keyId": "root1", "publicKey": "<64 hex>" } ]

A key list:

    {
      "sequence": 1,
      "issuedAt": "<time>",
      "keys": [
        { "keyId": "gk1", "publicKey": "<64 hex>", "validFrom": "<time>", "validUntil": null, "status": "active" }
      ],
      "rootKeyId": "root1",
      "rootSignature": "ed25519:<128 hex>"
    }

- `sequence` goes up by one with every new list.
- `status` is `active`, `retiring` (replaced, kept so that the receipts it signed can still be checked) or `retired` (no longer trusted from the time in `validUntil`).
- `validUntil` is a time or `null` for no end. A `retired` key has a time there.

The current key list is in `keys/key-list.json` and inside both checker files. A newer one is in the public status answer of the API, as its member `guard.keyManifest`.

**A key list is accepted when**

1. its `rootKeyId` names a root key you hold,
2. `rootSignature` is that root key's signature of the key list message (part 3),
3. its `sequence` is not lower than the highest you have accepted before (so an old list cannot be played back), and
4. no `keyId` stands in it twice.

Where the list was fetched from does not matter: it is believed because of the root signature.

**A signing key was valid at a time `t` when** it stands in the accepted key list under the `keyId` the receipt names, `t` is not before its `validFrom`, and `t` is before its `validUntil` (if that is not `null`).

## 5. The commitment

The commitment locks the destination of an order.

    {
      "version": 1,
      "tuple": {
        "orderId": "GNJGCEGJFQ",
        "mode": "private",
        "destAsset": "usdt-eth",
        "destination": { "address": "<address>", "extraId": null },
        "refund": null,
        "secretHash": "sha256:<64 hex>",
        "createdAt": "<time>"
      },
      "hash": "sha256:<64 hex>",
      "signature": "ed25519:<128 hex>",
      "guardKeyId": "gk1"
    }

The members of `tuple`:

| Member | What it is |
|---|---|
| `orderId` | the order: 10 Crockford base32 characters |
| `mode` | `private` or `standard` |
| `destAsset` | the coin the order pays out |
| `destination` | where it pays: `address`, and `extraId` (the memo, tag or payment id, or `null`) |
| `refund` | the refund address in the same form, or `null` |
| `xmrRefund` | a second refund address in the same form. This member is absent unless the order was given one later |
| `link` | `{ "code", "nonce" }`. This member is absent unless the order was made from a payment link (part 9) |
| `secretHash` | the hash of the UTF-8 bytes of the order's secret |
| `createdAt` | when this version of the tuple was made |

**A commitment is valid when**

1. `hash` is the SHA-256 of the canonical JSON of `tuple`,
2. the signing key named by `guardKeyId` was valid at `tuple.createdAt` (part 4), and
3. `signature` is that key's signature of the commitment message (part 3).

`version` counts the versions of an order's commitment. A later version is the earlier tuple with one member changed and a new `createdAt`. Before the deposit, the refund address is the one thing that can change. The number itself is outside the hash: what is signed is the tuple.

## 6. The route receipt

The route receipt names the deposit address of the route that pays the committed destination.

    {
      "orderId": "GNJGCEGJFQ",
      "commitment": "sha256:<64 hex>",
      "depositAsset": "usdt-eth",
      "depositAddress": "<address>",
      "depositExtraId": null,
      "verifiedAt": "<time>",
      "guardKeyId": "gk1",
      "signature": "ed25519:<128 hex>"
    }

**A route receipt is valid for a commitment when**

1. its `orderId` is the commitment's `tuple.orderId`,
2. its `commitment` is the commitment's `hash`,
3. the signing key named by `guardKeyId` was valid at `verifiedAt`, and
4. `signature` is that key's signature of the route receipt message (part 3).

The deposit address to pay is `depositAddress`, with `depositExtraId` as its memo or tag when that is not `null`. No other member of any answer is a deposit address.

## 7. A receipt as it is copied

An order page copies a receipt as

    { "commitment": { … }, "routeReceipt": { … }, "receiptCommitment": { … } }

`routeReceipt` and `receiptCommitment` can be absent or `null`. A commitment alone, without the outer object, is accepted too.

Check it in this order. The first failure is the answer, with the reason our checker gives in brackets:

1. The commitment must be valid (`hash_mismatch`, `key_not_valid`, `bad_signature`).
2. If something stands in the place of `routeReceipt` or `receiptCommitment` that does not have the form of one, the receipt fails (`bad_signature`).
3. If there is no route receipt, the answer is: valid, the destination was checked, there is no deposit address.
4. If there is a `receiptCommitment` and its `hash` differs from the commitment's: it must be a valid commitment itself (reasons as in step 1), for the same `orderId`, with a lower `version` (`commitment_mismatch`). The route receipt is then checked against this earlier commitment. This is the case of an order that was given a refund address after it was made: the order has a newer commitment, and the route receipt still names the earlier one.
5. The route receipt must be valid for the commitment of step 4, or else for the commitment itself (`order_mismatch`, `commitment_mismatch`, `key_not_valid`, `bad_signature`).
6. The answer is valid. The route receipt belongs to the destination shown if it was checked against the commitment itself, or against an earlier one with the same `orderId`, `secretHash`, `mode`, `destAsset` and `destination`. Otherwise it belongs to an earlier destination of the order, and the checker says so.

A text that is not a receipt at all gives `not_a_receipt`.

## 8. The verification code

The short code printed beside a deposit address, for example `NV-7K3M-9XQ2-4DPB`: take the first 15 hex characters of the commitment's hash (60 bits), read them as one number, and write it as 12 Crockford base32 characters, most significant first. Put `NV-` in front and a dash after the fourth and the eighth character.

## 9. Payment links

A payment link is a receiving coin and its owner's own address. Whoever pays through a link is not shown that address. Two things make this checkable.

### 9.1 The link's code

The code is made from the destination, so nobody can hand out a link with the same code that pays another address.

    code = the first 15 bytes (120 bits) of
           SHA-256( "noveraswap:payment-link:v1" + line feed + canonical JSON of
                    { "destAsset", "address", "extraId", "nonce" } )
           written as 24 Crockford base32 characters, most significant first

- `nonce` is 16 random bytes as 32 hex characters. The link's owner keeps it secret. Without it, anyone could test a guessed address against a code.
- `address` and `extraId` are the **canonical payout target**: one fixed spelling for each place a payment can go, so that two spellings of one address give one code.

**The canonical payout target** of a coin, an address and a memo, as typed:

1. Cut the white space off both ends of the address and of the memo (as in part 10). An empty address is no target. An empty or absent memo is `null`.
2. If the address is `0x` and 40 hex characters, and the network is `eth`, `base`, `arb`, `op`, `bsc`, `matic`, `avax`, `ftm`, `zksync`, `linea`, `scroll`, `gnosis`, `celo`, `cronos`, `mantle`, `blast` or `opbnb`, or any network not named in this part: the address in small letters.
3. Otherwise, by network. In each case an address that does not pass the check of its format (form, length, checksum, network) stays as typed:
   - `btc`, `ltc`: a segwit address (Bech32 with witness version 0 and 20 or 32 bytes, or Bech32m with version 1 and 32 bytes; prefix `bc` or `ltc`) in small letters. A Base58 address stays as typed.
   - `bch`: any spelling of an address (CashAddr with or without `bitcoincash:`, or Base58 with the version byte `00` or `05`) becomes CashAddr in small letters with the prefix `bitcoincash:`.
   - `atom`: a Bech32 address with the prefix `cosmos` and 20 bytes, in small letters.
   - `ada`: a Bech32 address with the prefix `addr` for the main network, in small letters. A Base58 address stays as typed.
   - `ton`: every form of an address (the raw form, or one of the 48-character Base64 forms) becomes the raw form: the workchain (`0` or `-1`), `:`, and the account as 64 hex characters.
   - `doge`, `sol`, `trx`, `xrp`, `xlm`, `dot`: as typed.
4. For Monero (the network `xmr`) the payment id is part of the target, wherever it was written:
   - An address that is not a Monero address stays as typed, with the memo as typed.
   - A memo of 16 hex characters is a payment id; it is written in small letters.
   - An address that holds a payment id (106 characters) becomes the ordinary address with the same two keys (95 characters), and the payment id inside it becomes `extraId`. If a different payment id was typed beside it, this is no target at all.
   - Any other Monero address stays as it is, with the payment id typed beside it (or `null`).

This rule is frozen with the tag `noveraswap:payment-link:v1`. A different rule would get a new tag, so the code of an existing link does not change. `src/payout-target.js` is the rule as code, with the checksums of each format.

### 9.2 The link statement

The commitment of an order made from a link has the member `link: { code, nonce }` in its tuple. Because the nonce is secret and the address is not shown, the payer does not get that commitment. The payer gets a **link statement** in its place: the tuple without `destination` and without the nonce, with the link's code and the commitment's hash.

    {
      "orderId": "GNJGCEGJFQ",
      "version": 1,
      "mode": "private",
      "destAsset": "usdt-eth",
      "linkCode": "<24 Crockford base32 characters>",
      "refund": null,
      "secretHash": "sha256:<64 hex>",
      "createdAt": "<time>",
      "commitment": "sha256:<64 hex>",
      "guardKeyId": "gk1",
      "signature": "ed25519:<128 hex>"
    }

`xmrRefund` is present under the same rule as in the tuple. `linkCode` is `null` when the order's data was erased; such a statement can no longer be checked (`scrubbed`).

**A link statement is valid when** the signing key named by `guardKeyId` was valid at `createdAt`, and `signature` is that key's signature of the link statement message (part 3). It says: the address locked for this order is the address of the link with the code `linkCode`. The payer compares that code with the code in the link they opened.

### 9.3 The receipt of a payment-link order

    { "linkStatement": { … }, "routeReceipt": { … }, "receiptLinkStatement": { … } }

`routeReceipt` and `receiptLinkStatement` can be absent or `null`. A link statement alone, without the outer object, is accepted too. It is checked like the receipt of part 7, with the statement in the place of the commitment:

1. The link statement must be valid (`scrubbed`, `key_not_valid`, `bad_signature`).
2. Something in the place of `routeReceipt` or `receiptLinkStatement` that does not have the form of one fails the receipt (`bad_signature`).
3. No route receipt: valid, with no deposit address.
4. If there is a `receiptLinkStatement` whose `commitment` differs from the statement's: it must be a valid link statement itself, with a lower `version` and the same `orderId`, `secretHash`, `mode`, `destAsset` and `linkCode` (`commitment_mismatch`). The route receipt is then checked against it.
5. The route receipt must be valid (part 6) for the `orderId` and the `commitment` hash of that statement.

### 9.4 The owner's own check

The link's owner can check a receipt that a payer handed over without trusting any signature. With the address and memo exactly as the link was made with them, and the link's nonce:

1. Make the link's code (9.1). It must be the statement's `linkCode`.
2. Build the tuple the statement stands for: `orderId`, `mode`, `destAsset`, `refund`, `secretHash`, `createdAt` and, if present, `xmrRefund` from the statement; `destination` = the address and memo as the link was made with them (not the canonical spelling); `link` = `{ "code": <the code>, "nonce": <the nonce> }`.
3. The hash of the canonical JSON of this tuple must be the statement's `commitment`.

If both match, this receipt is for a payment to that address.

## 10. Reading rules

Two checkers agree on every input, also on a damaged one, if they read a receipt the same way. Ours reads it like this before anything is hashed or checked:

- A member that these formats do not name is left out.
- White space (spaces, tabs, line breaks and the other Unicode white space that JavaScript's `trim()` removes) at both ends of an address, a memo, a tag or a payment id is cut off. An address is then 1 to 256 characters with no white space inside; a memo is 1 to 128 characters.
- `orderId` is 10 Crockford base32 characters; a link's code is 24; a nonce is 32 hex characters.
- `guardKeyId` is `gk` and 1 to 6 digits; `rootKeyId` is `root` and 1 to 3 digits.
- A hash, a signature, a public key, a coin and a time have the forms of part 1. The day of a time must exist in the calendar.
- `version` is a whole number from 1; `sequence` is a whole number from 0.
- `mode` and `status` are one of the words named above.
- A member that is missing or has another form makes the whole part unreadable. An unreadable commitment or link statement gives `not_a_receipt`.

## 11. Check a receipt by hand

You can check a receipt with standard tools and no code of ours. You need:

- a SHA-256 tool (`sha256sum`; on macOS `shasum -a 256`),
- OpenSSL 3.0 or newer (`openssl version` tells you), for the Ed25519 signatures,
- `xxd`, to turn hex into bytes.

No standard tool writes canonical JSON. You write those few lines yourself, by the rules of part 2: the members in sorted order, no spaces. For the sample receipt they are written out below, and `vectors/steps.json` has every value on the way for each file in `vectors/`, so you can compare each step.

**Hex into bytes.** `echo 0a1f | xxd -r -p > file` writes the two bytes 10 and 31 into `file`.

**A key file OpenSSL reads.** A public key in a key list is 32 raw bytes. OpenSSL wants a key file. For an Ed25519 public key that file is a fixed prefix of 12 bytes, `302a300506032b6570032100`, followed by the 32 bytes of the key.

The commands run in an empty folder, in the order given. Each one must succeed; OpenSSL answers `Signature Verified Successfully`.

### The values

These are the values of `vectors/sample.json`. For your own receipt put your own values here.

```sh
ROOT_PUBLIC_KEY=1a5062c811d59b5a85fcbc918f750bcf45c3ab7c32bc4aecbd4423099c69e708
ROOT_SIGNATURE=1cfd043eab4e6e9dbd9476213acdafd4959b8aee96f1d0530c7e8060b89a4b664301c43879726035878d66d6fd2ca632960e5b9f142c045aec5457faf4054c07
KEY_ID=gk1
SIGNING_PUBLIC_KEY=019f0d1afada2b8e9bc8cdf2b02d0fefcd01d3cfbdd7a5b20963403634969498
ORDER=GNJGCEGJFQ
HASH=d906263b9242ac67b0ddf00fac01dcdedc50dfdcb268635fd7a66e68f42c3354
COMMITMENT_SIGNATURE=88b04de74921ab3d8f386cc8acb81e7f78eb28375bd05caf6b4963d83109f6c7863f27e88de0c93a5216c102a8d4822edc25cf1be84fe460ee4611fd13797803
ROUTE_SIGNATURE=7c9389dff305bfb570e94986442ca5bf6220c418fdb1799dba4905557406be6e35c2ecbc7ee20d9f4b7fd120772a92e2e61640e83b0341da71ac1b989ba9e402
printf '%s' '{"issuedAt":"2026-11-05T17:53:22.000Z","keys":[{"keyId":"gk1","publicKey":"019f0d1afada2b8e9bc8cdf2b02d0fefcd01d3cfbdd7a5b20963403634969498","status":"active","validFrom":"2026-11-05T17:53:22.000Z","validUntil":null}],"rootKeyId":"root1","sequence":1}' > key-list.json
printf '%s' '{"createdAt":"2026-12-17T16:34:04.175Z","destAsset":"usdt-trx","destination":{"address":"TDuFaM7xr1j5svs4xbwZ6s5CiFqdQCHH11","extraId":null},"mode":"private","orderId":"GNJGCEGJFQ","refund":null,"secretHash":"sha256:9f0798a9399ba20ba1e3e2dff10ca1641330610a3893d40c90a073782f1a8f05"}' > tuple.json
printf '%s' '{"commitment":"sha256:d906263b9242ac67b0ddf00fac01dcdedc50dfdcb268635fd7a66e68f42c3354","depositAddress":"0x8Cf24C3d3d213825704fF55Ace82029Ba568dE54","depositAsset":"usdt-eth","depositExtraId":null,"guardKeyId":"gk1","orderId":"GNJGCEGJFQ","verifiedAt":"2026-12-17T16:34:08.121Z"}' > route-receipt.json
```

- `ROOT_PUBLIC_KEY`: the `publicKey` in `keys/root-keys.json`. Take it from a copy of this repository you got earlier or by another way, not from the place that gave you the receipt.
- `ROOT_SIGNATURE`, and the text written to `key-list.json`: the key list's `rootSignature` without `ed25519:`, and the canonical JSON of the key list without `rootSignature`.
- `KEY_ID`: the `guardKeyId` in your receipt. `SIGNING_PUBLIC_KEY`: the `publicKey` the key list gives for it.
- `ORDER`: your order id. `HASH`: the commitment's `hash` without `sha256:`.
- `COMMITMENT_SIGNATURE`, `ROUTE_SIGNATURE`: the two `signature` values without `ed25519:`.
- `tuple.json`: the canonical JSON of the commitment's `tuple`. `route-receipt.json`: the canonical JSON of the route receipt without `signature`.

`printf '%s'` writes the text with no line break at its end. A line break at the end would change the hash.

### Step 1: the key files

```sh
echo "302a300506032b6570032100$ROOT_PUBLIC_KEY" | xxd -r -p > root-key.der
echo "302a300506032b6570032100$SIGNING_PUBLIC_KEY" | xxd -r -p > signing-key.der
```

### Step 2: the key list against the root key

The root key signed the key list, and the key list holds the signing key under the name the receipt gives.

```sh
{ printf 'noveraswap:guard:key-manifest:v1\n'; cat key-list.json; } > key-list.message
echo "$ROOT_SIGNATURE" | xxd -r -p > key-list.signature
openssl pkeyutl -verify -pubin -keyform DER -inkey root-key.der -rawin -in key-list.message -sigfile key-list.signature
grep -q "\"keyId\":\"$KEY_ID\",\"publicKey\":\"$SIGNING_PUBLIC_KEY\"" key-list.json
```

Then read the key's entry in `key-list.json` with your own eyes: the time in your receipt (`createdAt`, and `verifiedAt` in the route receipt) must not be before its `validFrom`, and must be before its `validUntil` unless that is `null`.

### Step 3: the hash of the tuple

The tuple is for your order, and its hash is the hash the receipt gives.

```sh
grep -q "\"orderId\":\"$ORDER\"" tuple.json
echo "$HASH  tuple.json" | sha256sum -c
```

On macOS use `shasum -a 256 -c` in the place of `sha256sum -c`.

Read `tuple.json` with your own eyes too: `destination` must be the address you gave, and `destAsset` the coin you chose.

### Step 4: the signature of the commitment

```sh
printf 'noveraswap:guard:commitment:v1\nsha256:%s' "$HASH" > commitment.message
echo "$COMMITMENT_SIGNATURE" | xxd -r -p > commitment.signature
openssl pkeyutl -verify -pubin -keyform DER -inkey signing-key.der -rawin -in commitment.message -sigfile commitment.signature
```

### Step 5: the route receipt

The route receipt names your order and this hash, and the signing key signed it.

```sh
grep -q "\"orderId\":\"$ORDER\"" route-receipt.json
grep -q "\"commitment\":\"sha256:$HASH\"" route-receipt.json
{ printf 'noveraswap:guard:route-receipt:v1\n'; cat route-receipt.json; } > route-receipt.message
echo "$ROUTE_SIGNATURE" | xxd -r -p > route-receipt.signature
openssl pkeyutl -verify -pubin -keyform DER -inkey signing-key.der -rawin -in route-receipt.message -sigfile route-receipt.signature
```

If all steps succeed, the deposit address in `route-receipt.json` is the deposit address of a route that pays the destination in `tuple.json`.

If the receipt has a `receiptCommitment` whose `hash` differs from the commitment's (a refund address was added after the order was made), the route receipt names that earlier hash: do steps 3 and 4 for it too, check that it has the same `orderId` and destination, and use its hash in step 5. For a payment-link order, do the same with a `receiptLinkStatement`: the link-statement steps below for it, the same `orderId` and `linkCode`, and its `commitment` in step 5.

If the route receipt names a different `guardKeyId` from the commitment, make a key file for that key as in step 1, check it against the key list as in step 2, and use it in step 5.

### The receipt of a payment-link order

There is no tuple to hash. Write the canonical JSON of the link statement without its `signature` into `link-statement.json`, put the statement's `commitment` (without `sha256:`) into `HASH` and its signature into `STATEMENT_SIGNATURE`. Do steps 1 and 2, then this in the place of steps 3 and 4, then step 5:

```sh
grep -q "\"orderId\":\"$ORDER\"" link-statement.json
grep -q "\"commitment\":\"sha256:$HASH\"" link-statement.json
{ printf 'noveraswap:guard:link-statement:v1\n'; cat link-statement.json; } > link-statement.message
echo "$STATEMENT_SIGNATURE" | xxd -r -p > link-statement.signature
openssl pkeyutl -verify -pubin -keyform DER -inkey signing-key.der -rawin -in link-statement.message -sigfile link-statement.signature
```

Then compare the `linkCode` in `link-statement.json` with the code in the link that was opened.
