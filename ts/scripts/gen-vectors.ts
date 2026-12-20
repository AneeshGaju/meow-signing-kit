// Generates vectors/meow-vectors.json. Run: npm run vectors   (or --check to diff only)
//
// Every input is fixed: keys from fixed seeds, a fixed clock, fixed nonces. ML-DSA-65 signing is
// hedged (randomized) in both libraries by default, so implementations are NOT expected to
// reproduce signature bytes. The generator signs with the deterministic variant only so this file
// is stable between runs; the vectors pin signature-base strings, Content-Digest values, header
// strings, and the verification outcome of fixed precomputed signatures.
//
// Each case's expected outcome is written by hand below. The generator refuses to write the file
// if the TypeScript verifier disagrees with any of them; python/tests/test_vectors.py checks the
// Python side against the same file.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  type ParamValue,
  type PrivateKey,
  type Tag,
  LIVE_TAG,
  MemoryNonceStore,
  MemorySeenStore,
  SANDBOX_TAG,
  buildRegistrationProof,
  componentValues,
  contentDigest,
  generatePrivateKey,
  normalizeHeaders,
  privateKeyToPem,
  publicKeyB64,
  rawSign,
  registrationMessage,
  serializeSignatureParams,
  signRequest,
  signWebhook,
  signatureBase,
  splitTarget,
  verifyRegistrationProof,
  verifyRequest,
  verifyWebhook,
} from "../src/index.js";

const OUT = fileURLToPath(new URL("../../vectors/meow-vectors.json", import.meta.url));
const NOW = 1767225600; // the doc example's `created`
const ENTITY = "00000000-0000-0000-0000-000000000000";
const URL_DOC = "https://api.meow.example/v1/accounts/acct_example/ach";
const BODY_DOC = '{"amount":"100.00"}';

const seed = (start: number) => Uint8Array.from({ length: 32 }, (_, i) => start + i);
const KEYS: Record<string, PrivateKey> = { k1: generatePrivateKey(seed(0)), k2: generatePrivateKey(seed(32)) };
const REGISTRY: Record<string, string> = { pk_prod_2026: "k1", pk_second_2026: "k2" };
const registryKeys = Object.fromEntries(Object.entries(REGISTRY).map(([id, k]) => [id, publicKeyB64(KEYS[k]!)]));

type Pairs = Array<[string, string]>;
interface Req {
  method: string;
  url: string;
  headers: Pairs;
  body: string;
}
interface Expected {
  ok: boolean;
  code?: string;
  status?: number;
  detail?: string;
}
interface Step extends Req {
  now: number;
  client_ip?: string;
  ip_allowlist?: string[];
  expected: Expected;
}
interface VerifyCase {
  name: string;
  note: string;
  tag: Tag;
  steps: Step[];
}

let nonceCounter = 0;
const nonce = () => `vector-nonce-${String(++nonceCounter).padStart(6, "0")}`;

function req(method: string, url: string, headers: Pairs = [], body = ""): Req {
  return { method, url, headers: [...headers], body };
}

/** Sign with the kit's signer (deterministic only for file stability). */
function signed(r: Req, o: { key?: string; keyid?: string; tag?: Tag; created?: number; nonce?: string; expiresIn?: number; includeAlg?: boolean; digestAlg?: "sha-256" | "sha-512" } = {}): Req {
  const added = signRequest({
    method: r.method,
    url: r.url,
    headers: r.headers,
    body: r.body,
    key: KEYS[o.key ?? "k1"]!,
    keyid: o.keyid ?? "pk_prod_2026",
    tag: o.tag ?? LIVE_TAG,
    now: o.created ?? NOW,
    nonce: o.nonce ?? nonce(),
    expiresIn: o.expiresIn,
    includeAlg: o.includeAlg,
    digestAlg: o.digestAlg,
    deterministic: true,
  });
  return { ...r, headers: [...r.headers, ...(Object.entries(added) as Pairs)] };
}

/** Hand-built signature for cases the real signer refuses to produce. */
function manual(
  r: Req,
  o: { components: string[]; params: Array<[string, ParamValue]>; key?: string; label?: string; addDigest?: boolean },
): Req {
  const headers = [...r.headers];
  if (o.addDigest) headers.push(["Content-Digest", contentDigest(r.body)]);
  const h = normalizeHeaders(headers);
  // @authority is not something the kit computes; give it a fixed value for the one case that covers it.
  const values = o.components.map((c): [string, string] => (c === "@authority" ? [c, "api.meow.example"] : componentValues(r.method, r.url, h, [c])[0]!));
  const sp = serializeSignatureParams(o.components, o.params);
  const sig = rawSign(KEYS[o.key ?? "k1"]!, new TextEncoder().encode(signatureBase(values, sp)), { deterministic: true });
  const label = o.label ?? "sig1";
  headers.push(["Signature-Input", `${label}=${sp}`], ["Signature", `${label}=:${Buffer.from(sig).toString("base64")}:`]);
  return { ...r, headers };
}

const P = (o: { created?: number; expires?: number; nonce?: string; keyid?: string; alg?: string | null; tag?: string }): Array<[string, ParamValue]> => {
  const created = o.created ?? NOW;
  const out: Array<[string, ParamValue]> = [
    ["created", created],
    ["expires", o.expires ?? created + 300],
    ["nonce", o.nonce ?? nonce()],
    ["keyid", o.keyid ?? "pk_prod_2026"],
  ];
  if (o.alg !== null) out.push(["alg", o.alg ?? "ml-dsa-65"]);
  out.push(["tag", o.tag ?? LIVE_TAG]);
  return out;
};

function setHeader(r: Req, name: string, value: string | null): Req {
  const headers = r.headers.filter(([n]) => n.toLowerCase() !== name.toLowerCase());
  if (value !== null) headers.push([name, value]);
  return { ...r, headers };
}
function getHeader(r: Req, name: string): string {
  return r.headers.find(([n]) => n.toLowerCase() === name.toLowerCase())![1];
}

const OK: Expected = { ok: true };
const refused = (code: string, detail: string): Expected => ({
  ok: false,
  code,
  status: code === "content_digest_mismatch" ? 401 : 403,
  detail,
});

const cases: VerifyCase[] = [];
function vc(name: string, note: string, r: Req, expected: Expected, extra: Partial<Step> & { tag?: Tag } = {}): void {
  const { tag, ...stepExtra } = extra;
  cases.push({ name, note, tag: tag ?? LIVE_TAG, steps: [{ ...r, now: NOW + 10, ...stepExtra, expected }] });
}

const docReq = () => req("POST", URL_DOC, [["x-entity-id", ENTITY]], BODY_DOC);

// ---- accepted -------------------------------------------------------------------------------
vc("ok_doc_example_shape", "The doc's example request: POST with body and x-entity-id.", signed(docReq(), { nonce: "example-nonce-0123456789" }), OK);
vc("ok_get_with_query", "GET with a query string; no Content-Digest needed.", signed(req("GET", "https://api.meow.example/v1/accounts?limit=10&cursor=abc")), OK);
vc("ok_sandbox_tag", "Sandbox tag checked by a sandbox verifier.", signed(docReq(), { tag: SANDBOX_TAG }), OK, { tag: SANDBOX_TAG });
vc(
  "ok_idempotency_key",
  "Idempotency-Key sent and covered.",
  signed(req("POST", URL_DOC, [["x-entity-id", ENTITY], ["Idempotency-Key", "idem-0001"]], BODY_DOC)),
  OK,
);
vc("ok_delete_empty_body", "DELETE with no body still carries a Content-Digest of the empty body.", signed(req("DELETE", "https://api.meow.example/v1/webhooks/subscriptions/sub_1")), OK);
vc("ok_sha512_digest", "Content-Digest may use sha-512.", signed(docReq(), { digestAlg: "sha-512" }), OK);
vc("ok_created_60s_ago", "Boundary: created exactly 60 s before now.", signed(docReq(), { created: NOW - 60 }), OK, { now: NOW });
vc("ok_created_60s_ahead", "Boundary: created exactly 60 s after now.", signed(docReq(), { created: NOW + 60 }), OK, { now: NOW });
vc("ok_expires_exactly_300", "Boundary: expires = created + 300.", signed(docReq(), { expiresIn: 300 }), OK);
vc("ok_expires_one_second_left", "Boundary: expires = now + 1.", signed(docReq(), { expiresIn: 11 }), OK);
vc("ok_without_alg", '"`alg`, when sent, is `ml-dsa-65`": alg may be left out.', signed(docReq(), { includeAlg: false }), OK);
vc("ok_nonce_16_chars", "Boundary: nonce of 16 characters.", signed(docReq(), { nonce: "abcdefghijklmnop" }), OK);
vc("ok_nonce_128_chars_all_classes", "Boundary: nonce of 128 characters using every allowed class.", signed(docReq(), { nonce: ("Az09-_.~+/=".repeat(12) + "abcdef").slice(0, 128) }), OK);
{
  const r = signed(docReq());
  const foreign = manual(req(r.method, r.url, [], r.body), { components: ["@method"], params: [["created", NOW], ["tag", "someone-else"]], label: "proxy" });
  const withForeign: Req = {
    ...r,
    headers: r.headers.map(([n, v]): [string, string] =>
      n === "Signature-Input" ? [n, `${v}, ${getHeader(foreign, "Signature-Input")}`] : n === "Signature" ? [n, `${v}, ${getHeader(foreign, "Signature")}`] : [n, v],
    ),
  };
  vc("ok_ignores_other_signature", "A second signature with another tag (e.g. from a proxy) is ignored.", withForeign, OK);
}
{
  const r = signed(docReq());
  const messy: Req = { ...r, headers: r.headers.map(([n, v]): [string, string] => [n.toUpperCase(), n === "x-entity-id" ? `  ${v}\t` : v]) };
  vc("ok_header_name_case_and_value_whitespace", "Header names are case-insensitive; values are trimmed (RFC 9421 2.1).", messy, OK);
}
vc("ok_ip_allowlisted", "IP allowlist plus signature, from a listed IP.", signed(docReq()), OK, { client_ip: "203.0.113.7", ip_allowlist: ["203.0.113.7"] });
vc("ok_path_kept_raw", "Percent-escapes and dot segments in the path are signed as sent, not normalized.", signed(req("GET", "https://api.meow.example/v1/a%2Fb/./c/../d?x=%20y")), OK);
vc(
  "refuse_get_body_without_digest",
  "Stricter reading: a non-empty GET body without a covered Content-Digest is refused.",
  manual(req("GET", "https://api.meow.example/v1/accounts", [], "ignored"), { components: ["@method", "@path", "@query"], params: P({}) }),
  refused("component_missing", "content-digest"),
);
vc("ok_get_body_with_digest", "A GET that sends a body and covers its Content-Digest is fine.", signed(req("GET", "https://api.meow.example/v1/accounts", [], "{}")), OK);

// ---- not signed / unreadable ------------------------------------------------------------------
vc("refuse_not_signed", "No Signature or Signature-Input header.", docReq(), refused("not_signed", "no_signature_headers"));
vc("refuse_only_signature_input", "Signature-Input without Signature.", setHeader(signed(docReq()), "Signature", null), refused("signature_unreadable", "missing_header"));
vc("refuse_malformed_signature_input", "Signature-Input is not a structured dictionary.", setHeader(signed(docReq()), "Signature-Input", "sig1=(@method;created=1"), refused("signature_unreadable", "signature_input_parse"));
{
  const r = signed(docReq());
  vc("refuse_signature_input_not_inner_list", "Signature-Input member is an item, not an inner list.", setHeader(r, "Signature-Input", 'sig1="@method"'), refused("signature_unreadable", "signature_input_member"));
  vc("refuse_malformed_signature_bytes", "Signature byte sequence is not valid base64.", setHeader(r, "Signature", "sig1=:not*base64:"), refused("signature_unreadable", "signature_parse"));
  vc("refuse_signature_label_mismatch", "Signature-Input says sig1 but Signature only has sig2.", setHeader(r, "Signature", getHeader(r, "Signature").replace(/^sig1=/, "sig2=")), refused("signature_unreadable", "missing_signature"));
  vc(
    "refuse_duplicate_label",
    "The same label twice in Signature-Input (RFC 8941 would keep the last; the kit refuses).",
    setHeader(r, "Signature-Input", `${getHeader(r, "Signature-Input")}, ${getHeader(r, "Signature-Input")}`),
    refused("signature_unreadable", "signature_input_duplicate_label"),
  );
  const sig = Buffer.from(getHeader(r, "Signature").slice(6, -1), "base64");
  vc("refuse_signature_wrong_length", "Signature bytes are not 3309 bytes long.", setHeader(r, "Signature", `sig1=:${sig.subarray(0, 3308).toString("base64")}:`), refused("signature_unreadable", "signature_length"));
}
vc(
  "refuse_unknown_param",
  "An extra signature parameter not in the doc's list.",
  manual(docReq(), { components: ["@method", "@path", "@query", "content-digest", "x-entity-id"], params: [...P({}), ["foo", "bar"]], addDigest: true }),
  refused("signature_unreadable", "unknown_param"),
);
{
  const p = P({});
  vc(
    "refuse_param_order",
    "Parameters out of the doc's order (keyid before nonce).",
    manual(docReq(), { components: ["@method", "@path", "@query", "content-digest", "x-entity-id"], params: [p[0]!, p[1]!, p[3]!, p[2]!, p[4]!, p[5]!], addDigest: true }),
    refused("signature_unreadable", "param_order"),
  );
  vc(
    "refuse_missing_nonce",
    "No nonce parameter.",
    manual(docReq(), { components: ["@method", "@path", "@query", "content-digest", "x-entity-id"], params: p.filter(([k]) => k !== "nonce"), addDigest: true }),
    refused("signature_unreadable", "missing_param"),
  );
  vc(
    "refuse_created_not_integer",
    "created sent as a string.",
    manual(docReq(), { components: ["@method", "@path", "@query", "content-digest", "x-entity-id"], params: [["created", String(NOW)], ...p.slice(1)], addDigest: true }),
    refused("signature_unreadable", "param_type"),
  );
}
const C5 = ["@method", "@path", "@query", "content-digest", "x-entity-id"];
vc("refuse_nonce_15_chars", "Boundary: nonce of 15 characters.", manual(docReq(), { components: C5, params: P({ nonce: "abcdefghijklmno" }), addDigest: true }), refused("signature_unreadable", "nonce_format"));
vc("refuse_nonce_129_chars", "Boundary: nonce of 129 characters.", manual(docReq(), { components: C5, params: P({ nonce: "a".repeat(129) }), addDigest: true }), refused("signature_unreadable", "nonce_format"));
vc("refuse_nonce_bad_character", "Nonce with a character outside the allowed set.", manual(docReq(), { components: C5, params: P({ nonce: "abcdefghijklmnop!" }), addDigest: true }), refused("signature_unreadable", "nonce_format"));
vc("refuse_wrong_alg", "alg other than ml-dsa-65.", manual(docReq(), { components: C5, params: P({ alg: "ed25519" }), addDigest: true }), refused("signature_unreadable", "alg"));
vc("refuse_unsupported_component", "Covers @authority, which is not in Meow's list.", manual(docReq(), { components: ["@method", "@authority", "@path", "@query", "content-digest", "x-entity-id"], params: P({}), addDigest: true }), refused("signature_unreadable", "unsupported_component"));
vc("refuse_component_order", "@path before @method.", manual(docReq(), { components: ["@path", "@method", "@query", "content-digest", "x-entity-id"], params: P({}), addDigest: true }), refused("signature_unreadable", "component_order"));
vc(
  "refuse_covered_header_absent",
  "Covers idempotency-key but the header is not sent.",
  manual(req("POST", URL_DOC, [["x-entity-id", ENTITY], ["Idempotency-Key", "idem-0002"]], BODY_DOC), { components: [...C5, "idempotency-key"], params: P({}), addDigest: true }),
  refused("signature_unreadable", "covered_header_absent"),
  {},
);
cases[cases.length - 1]!.steps[0] = { ...cases[cases.length - 1]!.steps[0]!, ...setHeader(cases[cases.length - 1]!.steps[0]!, "Idempotency-Key", null) };
{
  const r = signed(docReq());
  vc("refuse_content_digest_malformed", "Content-Digest is not a structured dictionary.", setHeader(r, "Content-Digest", "sha-256=golcmw671Hk3CORs9QKq6YLRqtabWc7MtrEy3UOAtwY="), refused("signature_unreadable", "content_digest_format"));
}
vc(
  "refuse_content_digest_unsupported_alg",
  "Content-Digest only in an algorithm the doc does not allow (md5).",
  manual({ ...docReq(), headers: [["x-entity-id", ENTITY], ["Content-Digest", `md5=:${createHash("md5").update(BODY_DOC).digest("base64")}:`]] }, { components: C5, params: P({}) }),
  refused("signature_unreadable", "content_digest_alg"),
);

vc(
  "refuse_content_digest_extra_alg",
  "Stricter reading of \"uses sha-256 or sha-512\": a valid sha-256 next to an md5 entry is refused.",
  manual(
    { ...docReq(), headers: [["x-entity-id", ENTITY], ["Content-Digest", `${contentDigest(BODY_DOC)}, md5=:${createHash("md5").update(BODY_DOC).digest("base64")}:`]] },
    { components: C5, params: P({}) },
  ),
  refused("signature_unreadable", "content_digest_alg"),
);

// ---- request form: method, target, covered header values ---------------------------------------
{
  // Explicit nonces here and below, so adding cases does not shift the nonce counter for the rest.
  const r = signed(docReq(), { nonce: "vector-nonce-form-0001" });
  vc("refuse_method_case_changed", "RFC 9421 2.2.1: @method is case-sensitive. A POST signature does not cover a request whose method is \"post\".", { ...r, method: "post" }, refused("signature_mismatch", "signature"));
  vc("refuse_method_not_token", "A method that is not an HTTP token can't be put in a signature base.", { ...r, method: "PO ST" }, refused("signature_unreadable", "request_method"));
  vc("refuse_non_ascii_path", "Raw non-ASCII in the path is refused (refused, not thrown), as the signer refuses to sign it.", { ...r, url: "https://api.meow.example/v1/accounts/acct_\u00e9/ach" }, refused("signature_unreadable", "request_target"));
  vc(
    "refuse_header_value_line_break",
    "A covered header value with a line break would add a line to the signature base; refused.",
    setHeader(r, "x-entity-id", `${ENTITY}\n"@path": /v1/other`),
    refused("signature_unreadable", "header_value"),
  );
  vc("refuse_header_value_non_ascii", "Non-ASCII in a covered header value has no single byte form; refused.", setHeader(r, "x-entity-id", "caf\u00e9"), refused("signature_unreadable", "header_value"));
}
{
  const r = signed(req("POST", URL_DOC, [["x-entity-id", ENTITY], ["Idempotency-Key", "idem-0004"]], BODY_DOC), { nonce: "vector-nonce-form-0002" });
  vc(
    "refuse_header_name_unicode_case_fold",
    "Header names are lowercased as ASCII only: \"idempotency-\u212aey\" (Kelvin sign) is not idempotency-key, so the covered header is absent.",
    { ...r, headers: r.headers.map(([n, v]): [string, string] => [n === "Idempotency-Key" ? "idempotency-\u212aey" : n, v]) },
    refused("signature_unreadable", "covered_header_absent"),
  );
}

// ---- tag --------------------------------------------------------------------------------------
vc("refuse_wrong_tag", "A tag that is neither of Meow's.", manual(docReq(), { components: C5, params: P({ tag: "meow-api-v2" }), addDigest: true }), refused("tag_missing_or_wrong", "no_tag"));
vc("refuse_missing_tag", "No tag parameter at all.", manual(docReq(), { components: C5, params: P({}).filter(([k]) => k !== "tag"), addDigest: true }), refused("tag_missing_or_wrong", "no_tag"));
vc("refuse_sandbox_tag_on_live", "Sandbox-tagged signature sent to the live API.", signed(docReq(), { tag: SANDBOX_TAG }), refused("tag_missing_or_wrong", "wrong_environment"));
vc("refuse_live_tag_on_sandbox", "Live-tagged signature sent to the sandbox API.", signed(docReq()), refused("tag_missing_or_wrong", "wrong_environment"), { tag: SANDBOX_TAG });
{
  const a = signed(docReq());
  const b = manual(docReq(), { components: C5, params: P({}), addDigest: true, label: "sig2" });
  const both: Req = {
    ...a,
    headers: a.headers.map(([n, v]): [string, string] =>
      n === "Signature-Input" ? [n, `${v}, ${getHeader(b, "Signature-Input")}`] : n === "Signature" ? [n, `${v}, ${getHeader(b, "Signature")}`] : [n, v],
    ),
  };
  vc("refuse_two_live_signatures", '"Exactly one signature has tag=..." - two live-tagged signatures.', both, refused("tag_missing_or_wrong", "multiple"));
}
vc("refuse_tag_as_token", "tag sent as a bare token instead of a string.", { ...signed(docReq()) }, refused("tag_missing_or_wrong", "no_tag"));
{
  const c = cases[cases.length - 1]!.steps[0]!;
  Object.assign(c, setHeader(c, "Signature-Input", getHeader(c, "Signature-Input").replace('tag="meow-api-v1"', "tag=meow-api-v1")));
}

// ---- components left out ----------------------------------------------------------------------
vc("refuse_missing_query", "@query not covered.", manual(docReq(), { components: ["@method", "@path", "content-digest", "x-entity-id"], params: P({}), addDigest: true }), refused("component_missing", "@query"));
vc("refuse_post_without_content_digest", "POST signed without any Content-Digest.", manual(docReq(), { components: ["@method", "@path", "@query", "x-entity-id"], params: P({}) }), refused("component_missing", "content-digest"));
vc(
  "refuse_content_digest_sent_not_covered",
  "GET sends a Content-Digest but does not cover it.",
  manual(req("GET", "https://api.meow.example/v1/accounts", [["Content-Digest", contentDigest("")]]), { components: ["@method", "@path", "@query"], params: P({}) }),
  refused("component_missing", "content-digest"),
);
vc("refuse_entity_id_not_covered", "x-entity-id sent but not covered.", manual(docReq(), { components: ["@method", "@path", "@query", "content-digest"], params: P({}), addDigest: true }), refused("component_missing", "x-entity-id"));
vc(
  "refuse_idempotency_key_not_covered",
  "Idempotency-Key sent but not covered.",
  manual(req("POST", URL_DOC, [["x-entity-id", ENTITY], ["Idempotency-Key", "idem-0003"]], BODY_DOC), { components: C5, params: P({}), addDigest: true }),
  refused("component_missing", "idempotency-key"),
);

// ---- key / signature --------------------------------------------------------------------------
vc("refuse_unknown_keyid", "keyid not registered.", signed(docReq(), { keyid: "pk_unknown" }), refused("key_not_recognized", "keyid"));
vc("refuse_wrong_key", "Signed by k2 but claims k1's keyid.", signed(docReq(), { key: "k2" }), refused("signature_mismatch", "signature"));
{
  const r = signed(docReq());
  vc("refuse_header_tampered", "x-entity-id changed after signing.", setHeader(r, "x-entity-id", "11111111-1111-1111-1111-111111111111"), refused("signature_mismatch", "signature"));
  vc("refuse_method_tampered", "Method changed after signing.", { ...r, method: "PUT" }, refused("signature_mismatch", "signature"));
  vc("refuse_path_tampered", "Path changed after signing.", { ...r, url: "https://api.meow.example/v1/accounts/acct_other/ach" }, refused("signature_mismatch", "signature"));
  vc("refuse_query_tampered", "Query added after signing.", { ...r, url: URL_DOC + "?amount=999" }, refused("signature_mismatch", "signature"));
  vc("refuse_param_tampered", "expires edited after signing.", setHeader(r, "Signature-Input", getHeader(r, "Signature-Input").replace(`expires=${NOW + 300}`, `expires=${NOW + 299}`)), refused("signature_mismatch", "signature"));
  vc(
    "refuse_body_and_digest_replaced",
    "Body and Content-Digest both replaced consistently: the signed digest no longer matches.",
    { ...setHeader(r, "Content-Digest", contentDigest('{"amount":"999.00"}')), body: '{"amount":"999.00"}' },
    refused("signature_mismatch", "signature"),
  );
  vc("refuse_body_tampered", "Body changed after signing: 401, Content-Digest mismatch.", { ...r, body: '{"amount":"999.00"}' }, refused("content_digest_mismatch", "sha-256"));
}

// ---- time ------------------------------------------------------------------------------------
vc("refuse_created_61s_ago", "Boundary: created 61 s before now.", signed(docReq(), { created: NOW - 61 }), refused("created_out_of_window", "too_late"), { now: NOW });
vc("refuse_created_61s_ahead", "Boundary: created 61 s after now.", signed(docReq(), { created: NOW + 61 }), refused("created_out_of_window", "too_early"), { now: NOW });
vc("refuse_expires_equals_now", "Boundary: expires == now is not later than now.", signed(docReq(), { expiresIn: 10 }), refused("signature_expired", "expired"));
vc("refuse_expires_301", "expires = created + 301.", manual(docReq(), { components: C5, params: P({ expires: NOW + 301 }), addDigest: true }), refused("signature_expired", "validity_too_long"));
vc(
  "refuse_expires_before_created",
  "expires earlier than created (both inside the clock window).",
  manual(docReq(), { components: C5, params: P({ created: NOW + 40, expires: NOW + 30 }), addDigest: true }),
  refused("signature_expired", "expires_before_created"),
);

// ---- ip --------------------------------------------------------------------------------------
vc("refuse_ip_not_allowed", "Valid signature from an IP not on the allowlist.", signed(docReq()), refused("ip_not_allowed", "ip"), { client_ip: "198.51.100.9", ip_allowlist: ["203.0.113.7"] });

// ---- multi-step (shared nonce store) ---------------------------------------------------------
{
  const r = signed(docReq());
  cases.push({
    name: "refuse_reused_nonce",
    note: "Same signed request twice: the second is refused.",
    tag: LIVE_TAG,
    steps: [
      { ...r, now: NOW + 10, expected: OK },
      { ...r, now: NOW + 20, expected: refused("nonce_reused", "nonce") },
    ],
  });
  const n = nonce();
  const a = signed(docReq(), { nonce: n });
  const b = signed(docReq(), { nonce: n, key: "k2", keyid: "pk_second_2026" });
  cases.push({
    name: "ok_same_nonce_other_key",
    note: '"works once per signing key": the same nonce under another key is fine.',
    tag: LIVE_TAG,
    steps: [
      { ...a, now: NOW + 10, expected: OK },
      { ...b, now: NOW + 11, expected: OK },
    ],
  });
  const c = signed(docReq());
  cases.push({
    name: "ok_nonce_not_spent_by_refused_request",
    note: "A request refused for its body does not spend the nonce; the intact request then passes.",
    tag: LIVE_TAG,
    steps: [
      { ...c, body: '{"amount":"1.00"}', now: NOW + 10, expected: refused("content_digest_mismatch", "sha-256") },
      { ...c, now: NOW + 11, expected: OK },
    ],
  });
}

// ---- signer cases: deterministic header strings and signature bases ---------------------------
interface SignerCase {
  name: string;
  input: { method: string; url: string; headers: Pairs; body: string; keyid: string; tag: Tag; created: number; nonce: string; entity_id?: string; idempotency_key?: string; digest_alg?: "sha-256" | "sha-512"; include_alg?: boolean };
  expected: { headers: Record<string, string>; signature_base: string };
}
const signerInputs: Array<[string, SignerCase["input"]]> = [
  ["doc_example", { method: "POST", url: URL_DOC, headers: [], body: BODY_DOC, keyid: "pk_prod_2026", tag: LIVE_TAG, created: NOW, nonce: "example-nonce-0123456789", entity_id: ENTITY }],
  ["get_query_sandbox", { method: "get", url: "https://api.meow.example/v1/accounts?limit=10", headers: [], body: "", keyid: "pk_prod_2026", tag: SANDBOX_TAG, created: NOW, nonce: "nonce-get-query-0001" }],
  ["delete_empty_body", { method: "DELETE", url: "https://api.meow.example/v1/x", headers: [], body: "", keyid: "pk_prod_2026", tag: LIVE_TAG, created: NOW, nonce: "nonce-delete-000001" }],
  ["put_all_components_sha512", { method: "PUT", url: "/v1/y?z=1#frag", headers: [["X-Entity-Id", " e1 "]], body: "{}", keyid: "pk_prod_2026", tag: LIVE_TAG, created: NOW, nonce: "nonce-put-all-00001", idempotency_key: "idem-1", digest_alg: "sha-512" }],
  ["no_alg_quoted_keyid", { method: "PATCH", url: "https://api.meow.example", headers: [], body: "x", keyid: 'k"e\\y', tag: LIVE_TAG, created: NOW, nonce: "nonce-patch-noalg01", include_alg: false }],
];
const signerCases: SignerCase[] = signerInputs.map(([name, i]) => {
  const out = signRequest({ method: i.method, url: i.url, headers: i.headers, body: i.body, key: KEYS.k1!, keyid: i.keyid, tag: i.tag, now: i.created, nonce: i.nonce, entityId: i.entity_id, idempotencyKey: i.idempotency_key, digestAlg: i.digest_alg, includeAlg: i.include_alg, deterministic: true });
  const { Signature: _sig, ...headers } = out;
  const all = normalizeHeaders([...i.headers, ...(Object.entries(out) as Pairs)]);
  const sigInput = out["Signature-Input"]!.slice("sig1=".length);
  const covered = sigInput.slice(1, sigInput.indexOf(")")).split(" ").map((s) => s.slice(1, -1));
  return { name, input: i, expected: { headers, signature_base: signatureBase(componentValues(i.method.toUpperCase(), i.url, all, covered), sigInput) } };
});
const DOC_BASE = [
  '"@method": POST',
  '"@path": /v1/accounts/acct_example/ach',
  '"@query": ?',
  '"content-digest": sha-256=:golcmw671Hk3CORs9QKq6YLRqtabWc7MtrEy3UOAtwY=:',
  '"x-entity-id": 00000000-0000-0000-0000-000000000000',
  '"@signature-params": ("@method" "@path" "@query" "content-digest" "x-entity-id");created=1767225600;expires=1767225900;nonce="example-nonce-0123456789";keyid="pk_prod_2026";alg="ml-dsa-65";tag="meow-api-v1"',
].join("\n");
if (signerCases[0]!.expected.signature_base !== DOC_BASE) throw new Error("doc example signature base no longer reproduced");

// ---- targets, digests -------------------------------------------------------------------------
const targetCases = [
  "https://api.meow.example/v1/accounts",
  "https://api.meow.example",
  "https://api.meow.example/",
  "https://api.meow.example?x=1",
  "https://api.meow.example/v1/a?",
  "https://api.meow.example/v1/a?b=1&c=%20#frag",
  "/v1/a%2Fb/./c/../d?q=a+b",
  "HTTPS://API.MEOW.EXAMPLE/V1/Case",
].map((url) => {
  const [path, query] = splitTarget(url);
  return { url, path, query };
});
const badTargets = ["api.meow.example/v1", "v1/accounts", "https://api.meow.example/v1/caf\u00e9", "https://api.meow.example/v1/a b"];
for (const u of badTargets) {
  let threw = false;
  try {
    splitTarget(u);
  } catch {
    threw = true;
  }
  if (!threw) throw new Error(`expected ${u} to be refused`);
}
const digestCases = [BODY_DOC, "", '{"amount": "100.00"}', '{"amount":"100.00"}\n', "caf\u00e9"].map((body) => ({
  body,
  "sha-256": contentDigest(body, "sha-256"),
  "sha-512": contentDigest(body, "sha-512"),
}));
if (digestCases[0]!["sha-256"] !== "sha-256=:golcmw671Hk3CORs9QKq6YLRqtabWc7MtrEy3UOAtwY=:") throw new Error("doc Content-Digest example not reproduced");

// ---- registration proofs ---------------------------------------------------------------------
const proof = buildRegistrationProof(KEYS.k1!, ENTITY, "pk_prod_2026", { deterministic: true });
const proofCases = [
  { name: "valid", key: "k1", entity_id: ENTITY, keyid: "pk_prod_2026", proof: proof.proof, expected_message: registrationMessage(ENTITY, "pk_prod_2026", KEYS.k1!), valid: true },
  { name: "other_keyid", key: "k1", entity_id: ENTITY, keyid: "pk_other", proof: proof.proof, expected_message: registrationMessage(ENTITY, "pk_other", KEYS.k1!), valid: false },
  { name: "other_entity", key: "k1", entity_id: "11111111-1111-1111-1111-111111111111", keyid: "pk_prod_2026", proof: proof.proof, expected_message: registrationMessage("11111111-1111-1111-1111-111111111111", "pk_prod_2026", KEYS.k1!), valid: false },
  { name: "other_key", key: "k2", entity_id: ENTITY, keyid: "pk_prod_2026", proof: proof.proof, expected_message: registrationMessage(ENTITY, "pk_prod_2026", KEYS.k2!), valid: false },
  {
    name: "trailing_newline_signed",
    key: "k1",
    entity_id: ENTITY,
    keyid: "pk_prod_2026",
    proof: Buffer.from(rawSign(KEYS.k1!, new TextEncoder().encode(proof.message + "\n"), { deterministic: true })).toString("base64"),
    expected_message: proof.message,
    valid: false,
  },
];

// ---- webhooks --------------------------------------------------------------------------------
const WH_SECRET = "whsec_" + Buffer.from(seed(100)).toString("base64");
const WH_OLD = "whsec_" + Buffer.from(seed(200)).toString("base64");
const WH_BODY = '{"type":"transfer.updated","data":{"id":"tr_1","status":"settled","sequence":3}}';
const whSignCases = [
  { webhook_id: "msg_2Kx", timestamp: NOW, body: WH_BODY, secret: WH_SECRET },
  { webhook_id: "msg_empty", timestamp: NOW, body: "", secret: WH_SECRET },
  { webhook_id: "msg_utf8", timestamp: NOW, body: '{"memo":"caf\u00e9"}', secret: WH_OLD },
].map((c) => ({ ...c, expected: signWebhook(c.webhook_id, c.timestamp, c.body, c.secret) }));
type WhStep = { headers: Pairs; body: string; now: number; expected: { ok: boolean; code?: string } };
const wh = (id: string, ts: number, body: string, sig: string): Pairs => [
  ["webhook-id", id],
  ["webhook-timestamp", String(ts)],
  ["webhook-signature", sig],
];
const good = wh("msg_2Kx", NOW, WH_BODY, signWebhook("msg_2Kx", NOW, WH_BODY, WH_SECRET));
const whCases: Array<{ name: string; secrets: string[]; steps: WhStep[] }> = [
  { name: "ok", secrets: [WH_SECRET], steps: [{ headers: good, body: WH_BODY, now: NOW + 5, expected: { ok: true } }] },
  {
    name: "duplicate_delivery",
    secrets: [WH_SECRET],
    steps: [
      { headers: good, body: WH_BODY, now: NOW + 5, expected: { ok: true } },
      { headers: good, body: WH_BODY, now: NOW + 6, expected: { ok: false, code: "duplicate_delivery" } },
    ],
  },
  {
    name: "retry_same_id_new_timestamp_is_duplicate",
    secrets: [WH_SECRET],
    steps: [
      { headers: good, body: WH_BODY, now: NOW + 5, expected: { ok: true } },
      { headers: wh("msg_2Kx", NOW + 60, WH_BODY, signWebhook("msg_2Kx", NOW + 60, WH_BODY, WH_SECRET)), body: WH_BODY, now: NOW + 61, expected: { ok: false, code: "duplicate_delivery" } },
    ],
  },
  {
    name: "refused_delivery_not_remembered",
    secrets: [WH_SECRET],
    steps: [
      { headers: good, body: WH_BODY + " ", now: NOW + 5, expected: { ok: false, code: "no_matching_signature" } },
      { headers: good, body: WH_BODY, now: NOW + 6, expected: { ok: true } },
    ],
  },
  { name: "window_300_past_ok", secrets: [WH_SECRET], steps: [{ headers: good, body: WH_BODY, now: NOW + 300, expected: { ok: true } }] },
  { name: "window_300_future_ok", secrets: [WH_SECRET], steps: [{ headers: good, body: WH_BODY, now: NOW - 300, expected: { ok: true } }] },
  { name: "window_301_past", secrets: [WH_SECRET], steps: [{ headers: good, body: WH_BODY, now: NOW + 301, expected: { ok: false, code: "timestamp_out_of_window" } }] },
  { name: "window_301_future", secrets: [WH_SECRET], steps: [{ headers: good, body: WH_BODY, now: NOW - 301, expected: { ok: false, code: "timestamp_out_of_window" } }] },
  { name: "body_tampered", secrets: [WH_SECRET], steps: [{ headers: good, body: WH_BODY.replace("settled", "failed"), now: NOW, expected: { ok: false, code: "no_matching_signature" } }] },
  { name: "wrong_secret", secrets: [WH_OLD], steps: [{ headers: good, body: WH_BODY, now: NOW, expected: { ok: false, code: "no_matching_signature" } }] },
  {
    name: "rotation_two_entries",
    secrets: [WH_SECRET],
    steps: [{ headers: wh("msg_2Kx", NOW, WH_BODY, `${signWebhook("msg_2Kx", NOW, WH_BODY, WH_OLD)} ${signWebhook("msg_2Kx", NOW, WH_BODY, WH_SECRET)}`), body: WH_BODY, now: NOW, expected: { ok: true } }],
  },
  { name: "verifier_holds_old_and_new_secret", secrets: [WH_OLD, WH_SECRET], steps: [{ headers: good, body: WH_BODY, now: NOW, expected: { ok: true } }] },
  { name: "unknown_version_only", secrets: [WH_SECRET], steps: [{ headers: wh("msg_2Kx", NOW, WH_BODY, good[2]![1].replace("v1,", "v2,")), body: WH_BODY, now: NOW, expected: { ok: false, code: "no_matching_signature" } }] },
  { name: "missing_signature_header", secrets: [WH_SECRET], steps: [{ headers: good.slice(0, 2), body: WH_BODY, now: NOW, expected: { ok: false, code: "missing_headers" } }] },
  { name: "timestamp_not_integer", secrets: [WH_SECRET], steps: [{ headers: wh("msg_2Kx", NOW, WH_BODY, good[2]![1]).map(([n, v]): [string, string] => [n, n === "webhook-timestamp" ? `${NOW}.0` : v]), body: WH_BODY, now: NOW, expected: { ok: false, code: "invalid_timestamp" } }] },
  { name: "timestamp_trailing_newline", secrets: [WH_SECRET], steps: [{ headers: good.map(([n, v]): [string, string] => [n, n === "webhook-timestamp" ? `${v}\n` : v]), body: WH_BODY, now: NOW, expected: { ok: false, code: "invalid_timestamp" } }] },
  { name: "non_ascii_entry_ignored", secrets: [WH_SECRET], steps: [{ headers: good.map(([n, v]): [string, string] => [n, n === "webhook-signature" ? `v1,caf\u00e9 ${v}` : v]), body: WH_BODY, now: NOW, expected: { ok: true } }] },
  { name: "timestamp_in_milliseconds", secrets: [WH_SECRET], steps: [{ headers: wh("msg_2Kx", NOW * 1000, WH_BODY, signWebhook("msg_2Kx", NOW * 1000, WH_BODY, WH_SECRET)), body: WH_BODY, now: NOW, expected: { ok: false, code: "timestamp_out_of_window" } }] },
];

// ---- check everything against the TypeScript implementation, then write -------------------------
const problems: string[] = [];
for (const c of cases) {
  const store = new MemoryNonceStore();
  c.steps.forEach((s, i) => {
    const r = verifyRequest({ method: s.method, url: s.url, headers: s.headers, body: s.body, keys: registryKeys, nonceStore: store, tag: c.tag, now: s.now, clientIp: s.client_ip, ipAllowlist: s.ip_allowlist });
    const got = r.ok ? { ok: true } : { ok: false, code: r.code, status: r.status, detail: r.detail };
    if (JSON.stringify(got) !== JSON.stringify(s.expected)) problems.push(`${c.name}[${i}]: expected ${JSON.stringify(s.expected)} got ${JSON.stringify(got)} (${r.message})`);
  });
}
for (const p of proofCases) {
  if (verifyRegistrationProof(KEYS[p.key]!, p.entity_id, p.keyid, p.proof) !== p.valid) problems.push(`proof ${p.name}`);
}
for (const c of whCases) {
  const seen = new MemorySeenStore();
  c.steps.forEach((s, i) => {
    const r = verifyWebhook({ headers: s.headers, body: s.body, secrets: c.secrets, now: s.now, seen });
    const got = r.ok ? { ok: true } : { ok: false, code: r.code };
    if (JSON.stringify(got) !== JSON.stringify(s.expected)) problems.push(`webhook ${c.name}[${i}]: expected ${JSON.stringify(s.expected)} got ${JSON.stringify(got)}`);
  });
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}

const file = {
  about:
    "Test vectors for meow-signing-kit (unofficial). Source docs: https://developer.meow.com/guides/signed-requests.md and https://developer.meow.com/guides/webhooks.md, read 2026-12-20. Not checked against Meow's servers.",
  generator: "ts/scripts/gen-vectors.ts",
  signatures:
    "ML-DSA-65 (FIPS 204), pure mode, empty context. Signing in both libraries is hedged (randomized); this file's signatures were made with the deterministic variant only so regenerating gives the same bytes. Implementations must reproduce signature_base, header strings and verification outcomes, never signature bytes.",
  now_default: NOW + 10,
  keys: Object.fromEntries(
    Object.entries(KEYS).map(([name, k]) => [name, { seed_hex: Buffer.from(k.seed).toString("hex"), private_pem: privateKeyToPem(k), public_b64_der: publicKeyB64(k) }]),
  ),
  registry: REGISTRY,
  targets: { ok: targetCases, refused: badTargets },
  content_digest: digestCases,
  signer: signerCases,
  verify: cases,
  registration_proof: proofCases,
  webhook_sign: whSignCases,
  webhook_verify: whCases,
};
const text = JSON.stringify(file, null, 2) + "\n";
if (process.argv.includes("--check")) {
  const old = readFileSync(OUT, "utf8");
  if (old !== text) {
    console.error("vectors/meow-vectors.json is out of date: run npm run vectors");
    process.exit(1);
  }
  console.log(`vectors up to date: ${cases.length} verify cases, ${signerCases.length} signer, ${whCases.length} webhook verify, ${proofCases.length} proof`);
} else {
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}: ${cases.length} verify cases, ${signerCases.length} signer, ${whCases.length} webhook verify, ${whSignCases.length} webhook sign, ${proofCases.length} proof, ${targetCases.length + badTargets.length} targets, ${digestCases.length} digests`);
}
