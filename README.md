# NoveraSwap receipt checker

This repository holds a small program that checks a NoveraSwap swap receipt on your own computer. It needs no internet connection and nothing from us, except a newer key list if our signing key is replaced (see "The key list").

NoveraSwap never holds your coins on the normal path. The deposit address in a receipt belongs to an exchange service, not to us. A receipt is therefore not our promise to pay you later; it records the destination that was locked and the deposit address of the route that pays it. The security page of the site says the same in more words: https://noveraswap.com/security

The NoveraSwap service is not open source. This checker is.

## What a receipt is

When you create a swap, you get a receipt before you send anything. It has two signed parts:

- the **commitment**: your order, the coin you receive and the address it is paid to (the destination);
- the **route receipt**: the deposit address you are asked to pay, tied to that commitment.

How it works:

- The receipt is signed by a separate signing service that runs on its own machine. Before it signs, the signing service looks at your order at each exchange service and checks that your coins will go to your address. It will not sign a route that pays anywhere else, and the site shows no deposit address without a valid receipt.
- A private swap goes through two independent exchange services, and the one receipt covers the whole route.
- The checker is one file that works offline. The formats are written down too, so that anyone can confirm the checker does what it says, or check a receipt by hand.

## What a valid receipt shows

It shows that the key of the signing service signed this destination for this order, and the route that pays it.

The checker tells you:

- whether the receipt is valid;
- the destination it covers (for an order made from a payment link: the code of the link);
- the order id;
- the deposit address;
- the verification code, the short code the site prints beside the deposit address;
- which key signed it, and when that key was valid.

## What a receipt cannot do

- It cannot make an exchange service pay.
- It does not show that a payout happened.
- It proves nothing about the parts of our service whose code is not published.

What keeps your coins safe is the route itself, not the receipt: on the normal path you pay the exchange service's deposit address directly, and our service never holds your coins.

## A receipt and a signed letter of guarantee

If you know signed letters of guarantee: a receipt is the same in one way, and it does two things more.

- Like such a letter, it is signed before you send, and it names the deposit address and the destination.
- Your browser checks it by itself before the deposit address is shown.
- It covers the whole route, even when the swap goes through two exchange services.

## How to check a receipt

**In a browser.** Download `checker.html` and open it from your disk. Paste the receipt and press Check. You can switch the internet connection off before you open the file: the page makes no network request at all, and its own content security policy forbids any.

**On the command line.** With Node.js (tested with version 24), and nothing to install:

    node checker.mjs receipt.json

The exit code is 0 for a valid receipt, 1 for one that is not valid (and for a key list given with `--keys` that is refused), 2 for wrong usage or a file that cannot be read.

**By hand, with no code of ours.** `FORMATS.md` has a part "Check a receipt by hand". It uses a SHA-256 tool and OpenSSL, and it gives the exact bytes that were signed.

**Where a receipt comes from.** The page of your order has a button that copies the receipt. To try the checker without an order, use `vectors/sample.json`: a real order to an address nobody holds a key for, which was never paid. Never send coins to a deposit address in `vectors/`.

## The key list

Receipts are signed with a signing key. A signing key counts as long as it stands in a key list that the root key signed. The public half of the root key is in `keys/root-keys.json` and inside both checker files.

Each checker file carries the key list of the day it was made. If the signing key was replaced since then, get the current key list. It is in the public status answer of the API, as its part `guard.keyManifest`:

    https://api.noveraswap.com/v1/status

Paste the whole answer, or that part alone, into the page under "Use a newer key list". On the command line:

    node checker.mjs receipt.json --keys status.json

The checker uses a key list you give it if the root key signed it and it is not older than the list in the file. If not, it refuses the list. So it does not matter where you got the list from.

## Keep your receipt

Keep the receipt of every swap. It is your own evidence, and the checker needs nothing from us to read it.

Keep it together with the checker file of that day. That file carries the key list of its time, so the receipt can still be checked after our records of the order are deleted.

What happens to a signing key later:

- A key that is replaced by choice stays in every later key list for good. The site and a later checker go on accepting the receipts it signed.
- A key that was stolen leaves the key list after 90 days, because whoever holds it can sign a receipt with any earlier date. For that case the advice above is what holds: the receipt, kept together with the checker file of its day.

No key has been replaced so far.

## Receipts of payment links

A payment link is a receiving coin and its owner's own address. Whoever pays through a link is not shown that address. The receipt of such an order names the code of the link in place of the address, and the code is made from the address. If you paid through a link, compare the code in the receipt with the code in the link you opened.

If you are the owner of the link, you can check from your side. Give the checker your address, its memo if it has one, and the nonce of the link. It tells you whether a receipt that a payer handed you is for a payment to your address. In the page this is the part "I am the receiver of a payment link". On the command line:

    node checker.mjs receipt.json --address YOUR_ADDRESS --nonce THE_NONCE

Add `--memo YOUR_MEMO` if your address has a memo or tag. This check uses no signature and no key list. The exit code is 0 when the receipt is valid and this check says yes, and 1 when either fails.

## Check that you have our files

The notes of each release give the SHA-256 of `checker.html` and `checker.mjs`. Compute it yourself and compare:

    sha256sum checker.html checker.mjs                          (Linux)
    shasum -a 256 checker.html checker.mjs                      (macOS)
    Get-FileHash checker.html, checker.mjs -Algorithm SHA256    (Windows PowerShell)

Both files are made from `src/`, `vendor/` and `keys/` by one script, with nothing shortened or renamed. This command tells you whether the two files are what the source makes:

    node src/build.mjs --check

## What is in this repository

| File | What it is |
|---|---|
| `checker.html` | The checker as one page that works from a disk |
| `checker.mjs` | The same check on the command line |
| `src/` | The readable source of both, and the script that builds them |
| `vendor/` | The two libraries the checker needs, unchanged, with their licence texts |
| `FORMATS.md` | The receipt formats in words, and how to check a receipt by hand |
| `vectors/` | The sample receipt of the site with the answer a checker must give, and changed copies that must fail |
| `keys/` | The public half of the root key, the current key list, and the official addresses of the site |
| `LICENSE`, `SECURITY.md` | The MIT licence; where to report a security problem |

## Official addresses

- Website: https://noveraswap.com
- Onion service: http://gjitvelupmqsvgvs2pqnngzjgcvpy2ahkpmq3cxgrvf3c7j3z3suhoid.onion
- This repository: https://github.com/noveraswap-team/noveraswap-receipt-checker

The same list is in `keys/official-addresses.json`, and the status page of the site lists the official accounts.

## Questions and reports

For a question about the checker or the formats, open an issue in this repository. For a security problem, see `SECURITY.md`. For a question about an order, use the support page of the site: https://noveraswap.com/support
