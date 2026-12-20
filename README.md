# meow-signing-kit

Unofficial request-signing and verification kit for [Meow](https://developer.meow.com)'s API, in
TypeScript and Python, with shared test vectors that both languages pass.

- **Sign requests** the way Meow's [signed requests guide](https://developer.meow.com/guides/signed-requests.md)
  describes: HTTP Message Signatures (RFC 9421) with ML-DSA-65, tag `meow-api-v1` or
  `meow-sandbox-api-v1`, `created`/`expires`/`nonce`/`keyid`/`alg`, and `Content-Digest`.
- **Verify requests** against every rule in that guide. Refusals carry stable codes that map to the
  refusal reasons the guide lists (the ones its dashboard shows under **Recent refused requests**).
- **Build the key-registration proof** (`meow-signing-key-registration-v1`).
- **Verify Meow webhooks**: Standard Webhooks, HMAC-SHA-256, 5-minute window, dedupe on `webhook-id`.
- **Offline CLI** in both languages, mirroring the guide's `meow sign keygen / proof / request`.

**Why:** the guide tells Node users to import `signRequest` and `pemSigner` from
`@joinmeow/cli/signing` and to run `meow sign ...`. Version 0.0.28 of that npm package (the latest
published on npm as of 2026-12-20, the one we inspected) has neither: no `signing` export and no
`sign` commands. The helper may simply not be released yet. Python gets a code snippet and no
package. This kit fills that gap in the meantime, and its verifier lets you test your own signer
locally before you touch Meow.

> **Unofficial and untested against Meow.** Built from Meow's public docs (read 2026-12-20). It has
> never been run against Meow's sandbox or production API. It is not affiliated with Meow
> Technologies. Where the docs were ambiguous, we took the stricter reading; see
> [SPEC_FEEDBACK.md](SPEC_FEEDBACK.md).

## Quick start

### TypeScript (Node 22+)

```bash
npm install
npm run demo          # keygen, sign, verify, refusals, webhooks (offline, under a second)
npm test              # TypeScript + Python suites, vectors, cross-language checks
```

```ts
import { readFileSync } from "node:fs";
import { signRequest, verifyRequest, MemoryNonceStore } from "./ts/src/index.js";

const headers = signRequest({
  method: "POST",
  url: "https://<meow-api-host>/v1/accounts/acct_example/ach",
  body: '{"amount":"100.00"}',
  key: readFileSync("meow_signing.pem", "utf8"),
  keyid: "pk_prod_2026",
  entityId: "<entity-uuid>",          // optional; covered when sent
  // tag: "meow-sandbox-api-v1",      // for sandbox
});
// -> { "Content-Digest", "x-entity-id", "Signature-Input", "Signature" }; send them with x-api-key.

// Local check of the same rules Meow's guide lists:
const r = verifyRequest({ method: "POST", url, headers, body, keys: { pk_prod_2026: "<base64 DER public key>" }, nonceStore: new MemoryNonceStore() });
// r.ok, or r.code / r.status / r.reason / r.detail
```

CLI: `npm run meow-sign -- keygen`, `... proof --key meow_signing.pem --entity-id <uuid> --key-id pk_prod_2026`,
`... request --key meow_signing.pem --key-id pk_prod_2026 -X POST --data '{"amount":"100.00"}' "$URL" | curl -H @- -H "x-api-key: $MEOW_API_KEY" ...`

### Python (3.12+)

```bash
python -m pip install -r python/requirements.txt     # cryptography>=50 (ML-DSA-65)
cd python && python -m unittest discover -s tests -t .
```

```python
from meow_signing import sign_request, verify_request, MemoryNonceStore

headers = sign_request(
    "POST", "https://<meow-api-host>/v1/accounts/acct_example/ach",
    body=b'{"amount":"100.00"}',
    key=open("meow_signing.pem").read(), keyid="pk_prod_2026",
    entity_id="<entity-uuid>",
)
r = verify_request("POST", url, headers, body, keys={"pk_prod_2026": "<base64 DER public key>"}, nonce_store=MemoryNonceStore())
```

CLI: `PYTHONPATH=python python -m meow_signing keygen | proof | request` (same flags as above).

Webhooks: `verify_webhook(headers, body, "whsec_...", seen=MemorySeenStore())` in Python, or
`verifyWebhook({ headers, body, secrets, seen })` in TypeScript. Pass the raw body bytes.

## Refusal codes

| Code | HTTP | Guide's reason | Typical cause |
|---|---|---|---|
| `not_signed` | 403 | Not signed | no `Signature` / `Signature-Input` |
| `signature_unreadable` | 403 | Signature couldn't be read | header doesn't parse; bad nonce; wrong `alg`; unknown param or component; wrong order; bad Content-Digest; method not an HTTP token, raw non-ASCII in the URL, or a covered header value that isn't visible ASCII |
| `tag_missing_or_wrong` | 403 | Missing or wrong tag | no Meow tag, live/sandbox mix-up, or two tagged signatures |
| `component_missing` | 403 | Signature leaves something out | `@method`/`@path`/`@query`, `content-digest`, `x-entity-id` or `idempotency-key` not covered |
| `created_out_of_window` | 403 | Signed too early or too late | `created` more than 60 s from now |
| `signature_expired` | 403 | Signature expired | `expires` not later than now, or more than 300 s after `created` |
| `key_not_recognized` | 403 | Signing key not recognized | `keyid` not registered |
| `signature_mismatch` | 403 | Signature doesn't match | anything signed changed, or a different key signed it |
| `nonce_reused` | 403 | Sent twice | nonce already used with this signing key |
| `ip_not_allowed` | 403 | IP address not allowed | optional allowlist check (exact IP strings, no CIDR) |
| `content_digest_mismatch` | 401 | (the guide's 401 for a body that doesn't match its Content-Digest) | body changed after signing |

Each refusal also carries a `detail` (for example `nonce_format`, `wrong_environment`,
`validity_too_long`). Both languages agree on it, and the vectors pin it.

Webhook codes: `missing_headers`, `invalid_timestamp`, `timestamp_out_of_window`,
`no_matching_signature`, `duplicate_delivery`.

## Test vectors

`vectors/meow-vectors.json` is generated by `npm run vectors` (`ts/scripts/gen-vectors.ts`) from
fixed seeds, a fixed clock (`1767225600`, the guide's example `created`) and fixed nonces. It holds:

- 2 keys (seed, PKCS#8 PEM, base64 DER public key);
- 76 request-verification cases (79 steps): every refusal code, every boundary, tampering, replay;
- 5 signer cases with exact `Signature-Input` / `Content-Digest` strings and signature bases;
- URL-splitting, Content-Digest and registration-proof cases, and 18 webhook-verification cases.

ML-DSA signing is randomized (hedged) in both libraries, so the vectors pin signature bases and
the outcomes of fixed signatures, never fresh signature bytes. The generator signs
deterministically only to keep the file stable. One signer vector reproduces the guide's example
signature base byte for byte. CI fails if the file is out of date (`npm run vectors:check`).

The cross-language test (`ts/test/crosscheck.test.ts`) has Python sign and TypeScript verify, and
the other way round. It covers requests, refusals, proofs and webhooks, plus a batch of 50 random
requests. `ts/test/fuzz.test.ts` is a differential fuzz test: it mutates signed requests, webhook
deliveries and registration proofs (2,900 inputs from a fixed seed) and requires both verifiers to
give the same answer, down to the refusal detail.

## What is verified, and what is not

Verified, offline:
- Both implementations pass every vector and accept each other's signatures and PEM keys.
- Both give the same answer on every input of the differential fuzz test.
- The guide's example signature base and its `Content-Digest` example are reproduced exactly.
- ML-DSA-65 keys and signatures interoperate between pyca/cryptography and @noble/post-quantum.

Not verified:
- Nothing has been sent to Meow. Whether Meow accepts these signatures, and whether it refuses
  exactly where this verifier does, is unknown.
- Whether Meow requires the component and parameter order the kit enforces (see SPEC_FEEDBACK.md).
- Whether Meow refuses the same unusual requests (lowercase method, non-ASCII header values) that
  this verifier refuses; the kit follows RFC 9421 and RFC 9110 there.
- The private-key file format of Meow's own CLI. Its signing commands are not in the published npm
  package we inspected.
- That Meow verifies with an empty ML-DSA context. The docs name none; AWS KMS RAW signing implies it.
- The IP allowlist check is a local convenience. Meow enforces its own.

## Layout

```
ts/src/            signing.ts, keys.ts, sf.ts (RFC 8941 subset), proof.ts, webhooks.ts, cli.ts
ts/test/           vectors, unit, cross-language and differential fuzz tests (vitest)
ts/scripts/        gen-vectors.ts, demo.ts
python/meow_signing/  same modules; python -m meow_signing for the CLI
python/tests/      vectors and unit tests (unittest), crosscheck helper
vectors/           meow-vectors.json
```

## License

MIT. See [LICENSE](LICENSE).
