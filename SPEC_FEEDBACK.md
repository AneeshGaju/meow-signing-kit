# Spec feedback: Meow signed requests and webhooks

Ambiguities found while building this kit from Meow's public docs, each with the reading the kit
takes and the vector in `vectors/meow-vectors.json` that pins it. Where the docs leave a choice
open, the kit takes the stricter reading, so a request this kit accepts follows the docs as
literally as we can tell. That also means the verifier may refuse some requests Meow's servers
would accept; nothing here has been checked against Meow's servers.

Sources, read 2026-12-20:

- S = https://developer.meow.com/guides/signed-requests.md
- W = https://developer.meow.com/guides/webhooks.md

Every quote below, in README.md and in code comments was checked word for word against the live
pages on 2026-12-20 (line breaks in the page source aside). The docs may have changed since.

---

## 1. Component order

S: "`@method`, `@path` and `@query` always." / "`content-digest` on `POST`, `PUT`, `PATCH` and
`DELETE`, and whenever you send it." / "`x-entity-id` and `idempotency-key` whenever you send them."

S's example base covers `("@method" "@path" "@query" "content-digest" "x-entity-id")`, and S's
Python helper adds `idempotency-key` after `x-entity-id`. RFC 9421 allows any order. The doc never
says whether Meow accepts another order or other components (such as `@authority`).

**Kit:** signs in the order `@method @path @query content-digest x-entity-id idempotency-key`.
The verifier refuses any other order and any other component as `signature_unreadable`.
**Vectors:** `refuse_component_order`, `refuse_unsupported_component`, `signer[*]`.

## 2. Parameter order, unknown parameters, `alg`

S's example: `;created=1767225600;expires=1767225900;nonce="example-nonce-0123456789";keyid="pk_prod_2026";alg="ml-dsa-65";tag="meow-api-v1"`
S: "`alg`, when sent, is `ml-dsa-65`."

The doc doesn't say whether order matters, whether extra parameters are allowed, or which
refusal a wrong `alg` gets.

**Kit:** signs in the example's order. The verifier requires that order, refuses unknown
parameters, accepts a missing `alg`, and reports a wrong `alg` as `signature_unreadable`.
`created`, `expires`, `nonce`, `keyid` and `tag` are all required.
**Vectors:** `refuse_param_order`, `refuse_unknown_param`, `ok_without_alg`, `refuse_wrong_alg`,
`refuse_missing_nonce`, `refuse_created_not_integer`, `signer.no_alg_quoted_keyid`.

## 3. Deterministic or randomized ML-DSA signatures; context string

S names ML-DSA-65, and its AWS KMS path uses `ML_DSA_SHAKE_256` with `--message-type RAW`. S
doesn't say whether signatures are deterministic, and names no ML-DSA context string.
pyca/cryptography's `sign()` (which S's Python helper calls as `private_key.sign(...)`) is hedged
(randomized), and so is @noble/post-quantum's default.

**Kit:** signs hedged in both languages, pure ML-DSA with an empty context. The vectors do not pin
signature bytes. They pin signature-base strings, header strings and the verification outcome of
fixed, precomputed signatures. The generator signs deterministically only so that regenerating
the file gives the same bytes. That the empty context matches what Meow verifies is an
assumption; KMS RAW signing implies it, but the doc doesn't say it.
**Vectors:** `signer[*]` (each language signs, then checks its own randomized signature against
the pinned base); every `verify` case uses fixed signatures. Unit tests in both languages check
that two signatures of the same message differ and both verify.

## 4. The Content-Digest example body

S: "For `POST /v1/accounts/acct_example/ach` with the body `{"amount":"100.00"}` and an entity
header, Meow verifies the signature over these bytes." with
`"content-digest": sha-256=:golcmw671Hk3CORs9QKq6YLRqtabWc7MtrEy3UOAtwY=:`.

We checked it. The digest matches the exact 19 bytes `{"amount":"100.00"}`, with no spaces and no
trailing newline. `{"amount": "100.00"}` and the body with a trailing `\n` give different digests.
A client that pretty-prints JSON after signing, or signs a different serialization than it sends,
will get the 401. The kit's signer reproduces the doc's whole example signature base byte for
byte.
**Vectors:** `content_digest[0..3]`, `signer.doc_example` (the generator fails if the doc's base
string is not reproduced), `ok_doc_example_shape`.

## 5. Which refusal reason applies

S lists ten refusal reasons in a table (the reasons its dashboard shows under **Recent refused
requests**), each a `403 Forbidden`, plus the 401 for a body that doesn't match its digest. Several failures fit more than one reason, or none clearly. For "Signature
couldn't be read" the table says "Check your Signature, Signature-Input and Content-Digest headers
against this guide."

**Kit mapping (code / detail):**

| Failure | Code | Vector |
|---|---|---|
| nonce outside `16 to 128 of A-Z, a-z, 0-9 and -_.~+/=` | `signature_unreadable` / `nonce_format` | `refuse_nonce_15_chars`, `refuse_nonce_129_chars`, `refuse_nonce_bad_character` |
| `expires` more than 300 s after `created` | `signature_expired` / `validity_too_long` | `refuse_expires_301` |
| `expires` not after `created` | `signature_expired` / `expires_before_created` | `refuse_expires_before_created` |
| signature not 3309 bytes | `signature_unreadable` / `signature_length` | `refuse_signature_wrong_length` |
| covered header not sent | `signature_unreadable` / `covered_header_absent` | `refuse_covered_header_absent` |
| only one of Signature / Signature-Input sent | `signature_unreadable` / `missing_header` | `refuse_only_signature_input` |
| Signature-Input label with no Signature member | `signature_unreadable` / `missing_signature` | `refuse_signature_label_mismatch` |
| sandbox tag sent to live (or the reverse) | `tag_missing_or_wrong` / `wrong_environment` | `refuse_sandbox_tag_on_live`, `refuse_live_tag_on_sandbox` |
| method is not an HTTP token | `signature_unreadable` / `request_method` | `refuse_method_not_token` |
| raw non-ASCII in the path or query | `signature_unreadable` / `request_target` | `refuse_non_ascii_path` |
| covered header value with a control character or non-ASCII | `signature_unreadable` / `header_value` | `refuse_header_value_line_break`, `refuse_header_value_non_ascii` |

## 6. Time boundaries

S: "`created` is within 60 seconds of Meow's clock, so send each request within a minute of
signing it." / "`expires` is later than now and at most 300 seconds after `created`."

**Kit:** `|now - created| <= 60` passes and 61 fails, in both directions. `expires == now` fails
("later than"). `expires - created == 300` passes and 301 fails.
**Vectors:** `ok_created_60s_ago`, `ok_created_60s_ahead`, `refuse_created_61s_ago`,
`refuse_created_61s_ahead`, `refuse_expires_equals_now`, `ok_expires_one_second_left`,
`ok_expires_exactly_300`, `refuse_expires_301`.

## 7. Nonces: how long, per what, and when spent

S: "Each `nonce` (16 to 128 of `A-Z`, `a-z`, `0-9` and `-_.~+/=`) works once per signing key."
The doc doesn't say how long a nonce is remembered, or whether a refused request uses up its nonce.

**Kit:** a nonce is remembered per `(keyid, nonce)` until that signature's `expires`, because after
that the request is refused as expired anyway. The nonce is spent last, only when every other check
has passed. A request refused for its body does not use up the nonce.
**Vectors:** `refuse_reused_nonce`, `ok_same_nonce_other_key`, `ok_nonce_not_spent_by_refused_request`.

## 8. Several signatures

S: "Exactly one signature has `tag="meow-api-v1"`, or `tag="meow-sandbox-api-v1"` in sandbox."
The doc doesn't say what happens to other signatures, or whether the tag may be a token instead of
a string.

**Kit:** signatures with other tags are ignored, but must still parse. Two signatures with Meow's
tag are refused. The tag must be a quoted string. Duplicate labels in a header are refused, though
RFC 8941 would keep the last one.
**Vectors:** `ok_ignores_other_signature`, `refuse_two_live_signatures`, `refuse_tag_as_token`,
`refuse_duplicate_label`.

## 9. Order of checks

The doc doesn't say which reason wins when a request breaks several rules. The kit checks in this
order: IP, presence, parse, tag, parameters, components, key, signature, `created`, `expires`, body
digest, nonce. Nothing read from the payload decides anything beyond a refusal until the signature
verifies. A body changed after signing therefore gets the 401, and a body changed together with
its Content-Digest gets "Signature doesn't match".
**Vectors:** `refuse_body_tampered`, `refuse_body_and_digest_replaced`, `refuse_created_61s_*`.

## 10. Content-Digest on other methods and other algorithms

S: "`content-digest` on `POST`, `PUT`, `PATCH` and `DELETE`, and whenever you send it." /
"`Content-Digest` uses `sha-256` or `sha-512` and matches the body."

Open questions: must a GET that carries a body send a digest? May the header list another
algorithm alongside sha-256 (RFC 9530 says unknown ones are ignored)?

**Kit:** any non-empty body needs a covered Content-Digest, whatever the method, and the signer
always adds one. Every entry must be sha-256 or sha-512, and every entry must match. DELETE with an
empty body carries the digest of the empty string.
**Vectors:** `refuse_get_body_without_digest`, `ok_get_body_with_digest`,
`refuse_content_digest_extra_alg`, `refuse_content_digest_unsupported_alg`, `ok_sha512_digest`,
`ok_delete_empty_body`, `refuse_content_digest_sent_not_covered`.

## 11. Header names, header values, `@path`, `@query`

The doc doesn't say how header values are serialized, or whether `@path` is normalized. S's helper
takes `path` and the raw query ("the raw query string without the leading "?"") as given and
builds `"@query": f"?{query}"`.

**Kit:** follows RFC 9421 section 2.1: header names lowercased, values trimmed, repeated lines
joined with `", "`. Names are lowercased as ASCII only, so a look-alike such as
`idempotency-\u212Aey` (Kelvin sign, which Unicode lowercasing turns into `k`) is not taken for
`idempotency-key`. A covered header value must be visible ASCII, space or tab: CR, LF and other
control characters are not valid in HTTP field values (RFC 9110 section 5.5) and would add lines to
the signature base, and non-ASCII has no single byte form (Node decodes header bytes as latin1, the
signature base is UTF-8), so it would pass or fail depending on the server stack. The signer
refuses both. `@method` is the method exactly as received, with no case change (RFC 9421 section
2.2.1); the signer uppercases what you pass it, so send the method in upper case (note that
`fetch` sends `"patch"` as written). `@path` and `@query` are signed exactly as sent: no
percent-decoding, no dot-segment removal, and `?` when there is no query. Non-ASCII in the path or
query is refused (percent-encode it first). Unverified: whether anything between the client and
Meow's verifier rewrites the path.
**Vectors:** `ok_header_name_case_and_value_whitespace`, `ok_path_kept_raw`, `targets`,
`refuse_method_case_changed`, `refuse_method_not_token`, `refuse_non_ascii_path`,
`refuse_header_value_line_break`, `refuse_header_value_non_ascii`,
`refuse_header_name_unicode_case_fold`.

## 12. Registration message

S (shell): `printf '%s\n%s\n%s\n%s' meow-signing-key-registration-v1 "$ENTITY_ID" pk_prod_2026 "$PUBLIC_KEY" > message.txt`
S: "The message has no newline at the end. Most editors and `echo` add one, and then the proof
doesn't match." / "To build the message yourself, use the base64 DER public key, not PEM, and your
entity ID (a UUID)."

**Kit:** builds exactly four lines with no trailing newline. The public key is base64 of the DER
SubjectPublicKeyInfo (1974 bytes for ML-DSA-65). The entity ID must be 8-4-4-4-12 hex, and its
case is kept as given.
**Vectors:** `registration_proof.valid`, `registration_proof.trailing_newline_signed` (a proof over
the message plus `\n` is refused), `other_keyid`, `other_entity`, `other_key`.

## 13. Private key file format

S says `meow sign keygen` saves the private key to `meow_signing.pem`, but doesn't say which
PKCS#8 form it uses for ML-DSA (seed, expanded key, or both). Version 0.0.28 of the npm package
`@joinmeow/cli` (the latest published as of 2026-12-20) has no `signing` export and no `sign`
commands, so we couldn't compare. The helper may simply not be released yet.

**Kit:** writes the seed-only PKCS#8 form (the bytes pyca/cryptography emits). It reads the seed
and seed-plus-expanded forms. It refuses the expanded-only form in TypeScript, and in Python
whatever pyca refuses.
**Vectors:** `keys.k1`, `keys.k2` (PEM and public key derived from the seed in both languages).

## 14. Webhooks

W: "Sign `f"{webhook-id}.{webhook-timestamp}.{body}"` with HMAC-SHA-256." / "The HMAC key is the
**base64-decoded** body of your `whsec_<base64>` secret," "not the raw string." / "Reject anything
more than 5 minutes off. That is the replay window." / "One or more `v1,<base64-hmac>` entries,
space-separated." / "Same event can arrive twice (retries, redrives). `webhook-id` doesn't change."

W: "Meow retries up to **10 times** over ~91 hours." / `webhook-timestamp`: "Epoch seconds. New on
each attempt."

"5 minutes off" doesn't state a direction in prose, but W's Python, Node and Go examples all check
both directions. Open question: how long to remember `webhook-id` values.

**Kit:** rejects when `|now - ts| > 300`, in both directions, so exactly 300 s passes. The
timestamp must be digits only, in seconds. Secrets must carry the `whsec_` prefix, which is
stricter than Standard Webhooks libraries. Entries other than `v1` are ignored. Delivery ids are
remembered for 96 hours, because W says retries run over ~91 hours. An id is recorded only
once its signature verifies, so a forged delivery can't block the real one. The timestamp check
takes the whole header value: `1767225600\n` is refused. A `v1` entry that is not ASCII is skipped.
The in-memory store checks and records in two calls; a shared store should make that one atomic
step, or two concurrent copies of a delivery can both get through.
**Vectors:** `webhook_verify.window_300_*`, `window_301_*`, `timestamp_not_integer`,
`timestamp_in_milliseconds`, `timestamp_trailing_newline`, `non_ascii_entry_ignored`, `duplicate_delivery`, `retry_same_id_new_timestamp_is_duplicate`,
`refused_delivery_not_remembered`, `rotation_two_entries`, `unknown_version_only`,
`webhook_sign[*]`.
