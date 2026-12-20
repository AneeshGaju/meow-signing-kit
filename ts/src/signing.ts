// Sign and verify Meow API requests: RFC 9421 HTTP Message Signatures with ML-DSA-65.
// Source: https://developer.meow.com/guides/signed-requests.md (read 2026-12-20).
// Twin of python/meow_signing/signing.py; vectors/meow-vectors.json pins both.
//
// Doc rules implemented here (quoted from the "What Meow checks" table):
//   "Exactly one signature has `tag="meow-api-v1"`, or `tag="meow-sandbox-api-v1"` in sandbox."
//   "`@method`, `@path` and `@query` always."
//   "`content-digest` on `POST`, `PUT`, `PATCH` and `DELETE`, and whenever you send it."
//   "`x-entity-id` and `idempotency-key` whenever you send them."
//   "`Content-Digest` uses `sha-256` or `sha-512` and matches the body."
//   "`created` is within 60 seconds of Meow's clock, so send each request within a minute of signing it."
//   "`expires` is later than now and at most 300 seconds after `created`."
//   "Each `nonce` (16 to 128 of `A-Z`, `a-z`, `0-9` and `-_.~+/=`) works once per signing key."
//   "`keyid` names a signing key registered on this API key."
//   "`alg`, when sent, is `ml-dsa-65`."
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { type PrivateKey, type PublicKey, SIGNATURE_BYTES, loadPrivateKey, loadPublicKey, rawSign, rawVerify } from "./keys.js";
import { type InnerList, type Item, SFError, b64, parseDictionary, serializeInnerList, serializeString } from "./sf.js";

export const LIVE_TAG = "meow-api-v1";
export const SANDBOX_TAG = "meow-sandbox-api-v1";
export const TAGS = [LIVE_TAG, SANDBOX_TAG] as const;
export type Tag = (typeof TAGS)[number];
export const ALG = "ml-dsa-65";
export const LABEL = "sig1";
export const MAX_SKEW = 60;
export const MAX_VALIDITY = 300;
export const BODY_METHODS = ["POST", "PUT", "PATCH", "DELETE"];
export const COMPONENT_ORDER = ["@method", "@path", "@query", "content-digest", "x-entity-id", "idempotency-key"];
export const PARAM_ORDER = ["created", "expires", "nonce", "keyid", "alg", "tag"];
const REQUIRED_PARAMS = ["created", "expires", "nonce", "keyid", "tag"];
export const NONCE_RE = /^[A-Za-z0-9\-_.~+/=]{16,128}$/;
/** RFC 9110 token: what an HTTP method may consist of. */
const METHOD_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
/**
 * Covered header values must be visible ASCII, space or tab. Anything else is refused: control
 * characters (CR, LF, NUL) are not valid in HTTP field values and would add lines to the
 * signature base, and non-ASCII has no single byte form (Node decodes header bytes as latin1,
 * the signature base is UTF-8), so it would verify or not depending on the server stack.
 */
const FIELD_VALUE_RE = /^[\t\x20-\x7e]*$/;
/** A lone UTF-16 surrogate has no UTF-8 form; Python refuses to encode it, so we do too. */
const LONE_SURROGATE = /[\uD800-\uDFFF]/u;
const DIGEST_SIZES: Record<string, number> = { "sha-256": 32, "sha-512": 64 };
const NODE_HASH: Record<string, string> = { "sha-256": "sha256", "sha-512": "sha512" };

export type RefusalCode =
  | "not_signed"
  | "signature_unreadable"
  | "tag_missing_or_wrong"
  | "component_missing"
  | "created_out_of_window"
  | "signature_expired"
  | "key_not_recognized"
  | "signature_mismatch"
  | "nonce_reused"
  | "ip_not_allowed"
  | "content_digest_mismatch";

/** Stable code -> [HTTP status, the doc's wording from its refusal-reason table (shown under "Recent refused requests")]. */
export const REASONS: Record<RefusalCode, [number, string]> = {
  not_signed: [403, "Not signed"],
  signature_unreadable: [403, "Signature couldn't be read"],
  tag_missing_or_wrong: [403, "Missing or wrong tag"],
  component_missing: [403, "Signature leaves something out"],
  created_out_of_window: [403, "Signed too early or too late"],
  signature_expired: [403, "Signature expired"],
  key_not_recognized: [403, "Signing key not recognized"],
  signature_mismatch: [403, "Signature doesn't match"],
  nonce_reused: [403, "Sent twice"],
  ip_not_allowed: [403, "IP address not allowed"],
  // Not in the table: "A body that doesn't match its `Content-Digest` gets `401 Unauthorized` with a message."
  content_digest_mismatch: [401, "Body doesn't match its Content-Digest"],
};

export interface VerifyResult {
  ok: boolean;
  code?: RefusalCode;
  status?: number;
  reason?: string;
  detail?: string;
  message: string;
  keyid?: string;
  nonce?: string;
  created?: number;
  expires?: number;
  covered: string[];
  signatureBase?: string;
}

interface Ctx {
  keyid?: string;
  nonce?: string;
  created?: number;
  expires?: number;
  covered?: string[];
  signatureBase?: string;
}

function refuse(code: RefusalCode, detail: string, message: string, ctx: Ctx = {}): VerifyResult {
  const [status, reason] = REASONS[code];
  return { ok: false, code, status, reason, detail, message, ...ctx, covered: ctx.covered ?? [] };
}

// ---- request model ------------------------------------------------------------------------

export type HeadersIn = Record<string, string | string[] | undefined> | Array<[string, string]> | Headers | undefined;
export type Body = Uint8Array | string | undefined | null;

export function normalizeHeaders(headers: HeadersIn): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const add = (n: string, v: string) => {
    // Header names are ASCII tokens; lowercase ASCII only, so that e.g. the Kelvin sign (U+212A,
    // which toLowerCase() maps to "k") cannot make a header pass for idempotency-key.
    const k = n.replace(/[A-Z]+/g, (c) => c.toLowerCase());
    const cur = out.get(k);
    if (cur) cur.push(v);
    else out.set(k, [v]);
  };
  if (!headers) return out;
  if (Array.isArray(headers)) for (const [n, v] of headers) add(n, v);
  else if (typeof Headers !== "undefined" && headers instanceof Headers) headers.forEach((v, n) => add(n, v));
  else
    for (const [n, v] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
      if (v === undefined) continue;
      for (const x of Array.isArray(v) ? v : [v]) add(n, x);
    }
  return out;
}

/** RFC 9421 section 2.1: strip each field line, join multiple lines with ", ". */
export function headerValue(h: Map<string, string[]>, name: string): string | undefined {
  const vals = h.get(name);
  if (!vals) return undefined;
  return vals.map((v) => v.replace(/^[ \t]+|[ \t]+$/g, "")).join(", ");
}

const ABS_URL = /^[A-Za-z][A-Za-z0-9+.\-]*:\/\/[^/?#]*/;

/** [@path, @query] exactly as sent: no decoding, no dot-segment removal. Fragment dropped. */
export function splitTarget(url: string): [string, string] {
  const noFrag = url.split("#", 1)[0]!;
  let rest: string;
  if (noFrag.startsWith("/")) rest = noFrag;
  else {
    const m = ABS_URL.exec(noFrag);
    if (!m) throw new Error(`not an absolute URL or origin-form target: ${JSON.stringify(url)}`);
    rest = noFrag.slice(m[0].length);
  }
  const q = rest.indexOf("?");
  let path = q < 0 ? rest : rest.slice(0, q);
  const query = q < 0 ? "" : rest.slice(q + 1);
  if (path === "") path = "/";
  for (const ch of path + query) {
    const c = ch.codePointAt(0)!;
    if (c < 0x21 || c > 0x7e) throw new Error("URL path and query must be visible ASCII (percent-encode the rest)");
  }
  return [path, "?" + query];
}

export function utf8(s: string): Uint8Array {
  if (LONE_SURROGATE.test(s)) throw new TypeError("string contains a lone surrogate (not valid UTF-16 text)");
  return new TextEncoder().encode(s);
}

function bodyBytes(body: Body): Uint8Array {
  if (body === undefined || body === null) return new Uint8Array();
  return typeof body === "string" ? utf8(body) : body;
}

/** Raised when the request itself cannot be turned into a signature base. */
export class RequestFormError extends Error {
  constructor(
    readonly detail: "request_method" | "request_target" | "header_value" | "covered_header_absent",
    message: string,
  ) {
    super(message);
  }
}

function digest(alg: string, body: Uint8Array): Uint8Array {
  return new Uint8Array(createHash(NODE_HASH[alg]!).update(body).digest());
}

export function contentDigest(body: Body, alg: "sha-256" | "sha-512" = "sha-256"): string {
  if (!(alg in DIGEST_SIZES)) throw new Error("Content-Digest algorithm must be sha-256 or sha-512");
  return `${alg}=:${b64(digest(alg, bodyBytes(body)))}:`;
}

/**
 * Component values for the signature base. `@method` is the method exactly as given (RFC 9421
 * section 2.2.1: no case change; methods are case-sensitive). Throws RequestFormError when the
 * method is not an HTTP token, the target can't be split, or a covered header value isn't
 * visible ASCII.
 */
export function componentValues(method: string, url: string, headers: Map<string, string[]>, names: string[]): Array<[string, string]> {
  if (!METHOD_RE.test(method)) throw new RequestFormError("request_method", "the method is not an HTTP token");
  let path: string, query: string;
  try {
    [path, query] = splitTarget(url);
  } catch (e) {
    throw new RequestFormError("request_target", (e as Error).message);
  }
  const derived: Record<string, string> = { "@method": method, "@path": path, "@query": query };
  return names.map((n) => {
    if (n in derived) return [n, derived[n]!];
    const v = headerValue(headers, n);
    if (v === undefined) throw new RequestFormError("covered_header_absent", `missing header ${n}`);
    if (!FIELD_VALUE_RE.test(v)) throw new RequestFormError("header_value", `${n} must be visible ASCII, space or tab`);
    return [n, v];
  });
}

export type ParamValue = number | string;

export function serializeSignatureParams(components: string[], params: Array<[string, ParamValue]>): string {
  return serializeInnerList({ items: components.map((c) => ({ kind: "item", value: c, params: [] })), params });
}

/** Doc: "Lines are joined with `\n`, and the last line has no newline after it." */
export function signatureBase(values: Array<[string, string]>, paramsSerialized: string): string {
  const lines = values.map(([n, v]) => `${serializeString(n)}: ${v}`);
  lines.push(`"@signature-params": ${paramsSerialized}`);
  return lines.join("\n");
}

// ---- signing ------------------------------------------------------------------------------

function checkKeyid(keyid: string): void {
  if (!keyid || [...keyid].some((c) => c.codePointAt(0)! < 0x20 || c.codePointAt(0)! > 0x7e)) {
    throw new Error("keyid must be non-empty printable ASCII");
  }
}

/** 32 URL-safe characters, like the doc's Python helper (secrets.token_urlsafe(24)). */
export function newNonce(): string {
  return randomBytes(24).toString("base64url");
}

export interface SignOptions {
  method?: string;
  url: string;
  headers?: HeadersIn;
  body?: Body;
  key: PrivateKey | string | Uint8Array;
  keyid: string;
  tag?: Tag;
  now?: number;
  nonce?: string;
  expiresIn?: number;
  entityId?: string;
  idempotencyKey?: string;
  digestAlg?: "sha-256" | "sha-512";
  includeAlg?: boolean;
  /** Only for reproducible test vectors. Real signing is hedged (randomized). */
  deterministic?: boolean;
}

/**
 * Returns the headers to add: Content-Digest (when needed), Signature-Input, Signature,
 * plus x-entity-id / Idempotency-Key when passed as options (like the doc's helper).
 */
export function signRequest(o: SignOptions): Record<string, string> {
  const tag = o.tag ?? LIVE_TAG;
  if (!TAGS.includes(tag)) throw new Error(`tag must be ${LIVE_TAG} or ${SANDBOX_TAG}`);
  checkKeyid(o.keyid);
  const expiresIn = o.expiresIn ?? MAX_VALIDITY;
  if (!Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > MAX_VALIDITY) throw new Error("expiresIn must be 1..300 seconds");
  const nonce = o.nonce ?? newNonce();
  if (!NONCE_RE.test(nonce)) throw new Error("nonce must be 16 to 128 of A-Z a-z 0-9 -_.~+/=");
  const created = o.now === undefined ? Math.floor(Date.now() / 1000) : Math.floor(o.now);
  // Check before uppercasing: toUpperCase() would turn e.g. "po\u017Ft" (long s) into "POST".
  if (!METHOD_RE.test(o.method ?? "GET")) throw new RequestFormError("request_method", "the method is not an HTTP token");
  const method = (o.method ?? "GET").toUpperCase();
  const body = bodyBytes(o.body);
  const priv = loadPrivateKey(o.key);

  const h = normalizeHeaders(o.headers);
  const added: Record<string, string> = {};
  if (BODY_METHODS.includes(method) || body.length > 0 || h.has("content-digest")) {
    const cd = contentDigest(body, o.digestAlg ?? "sha-256");
    const existing = headerValue(h, "content-digest");
    if (existing !== undefined && existing !== cd) throw new Error("headers already carry a Content-Digest that differs from the body's");
    h.set("content-digest", [cd]);
    if (existing === undefined) added["Content-Digest"] = cd;
  }
  for (const [arg, wire, comp] of [
    [o.entityId, "x-entity-id", "x-entity-id"],
    [o.idempotencyKey, "Idempotency-Key", "idempotency-key"],
  ] as const) {
    if (arg === undefined) continue;
    if (h.has(comp)) {
      if (headerValue(h, comp) !== arg.replace(/^[ \t]+|[ \t]+$/g, "")) throw new Error(`${wire} given twice with different values`);
    } else {
      h.set(comp, [arg]);
      added[wire] = arg;
    }
  }

  const names = COMPONENT_ORDER.filter((c) => c.startsWith("@") || h.has(c));
  const params: Array<[string, ParamValue]> = [
    ["created", created],
    ["expires", created + expiresIn],
    ["nonce", nonce],
    ["keyid", o.keyid],
  ];
  if (o.includeAlg ?? true) params.push(["alg", ALG]);
  params.push(["tag", tag]);
  const serialized = serializeSignatureParams(names, params);
  const base = signatureBase(componentValues(method, o.url, h, names), serialized);
  const sig = rawSign(priv, utf8(base), { deterministic: o.deterministic });
  added["Signature-Input"] = `${LABEL}=${serialized}`;
  added["Signature"] = `${LABEL}=:${b64(sig)}:`;
  return added;
}

// ---- replay store ---------------------------------------------------------------------------

export interface NonceStore {
  /** true and remember (keyid, nonce) until `expires`; false if already seen. */
  checkAndSpend(keyid: string, nonce: string, expires: number, now: number): boolean;
}

/**
 * In-process store. Entries are forgotten once their signature has expired. Expired entries are
 * swept at most once per clock second, so a busy verifier doesn't rescan the whole map on every
 * request.
 */
export class MemoryNonceStore implements NonceStore {
  private seen = new Map<string, number>();
  private lastSweep = -Infinity;
  get size(): number {
    return this.seen.size;
  }
  checkAndSpend(keyid: string, nonce: string, expires: number, now: number): boolean {
    if (now !== this.lastSweep) {
      for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k);
      this.lastSweep = now;
    }
    const k = JSON.stringify([keyid, nonce]);
    const exp = this.seen.get(k);
    if (exp !== undefined && exp > now) return false;
    this.seen.set(k, expires);
    return true;
  }
}

// ---- verification -----------------------------------------------------------------------------

type KeyLike = PublicKey | PrivateKey | string | Uint8Array;
export type KeysIn = Record<string, KeyLike> | Map<string, KeyLike> | ((keyid: string) => KeyLike | undefined);

function lookupKey(keys: KeysIn, keyid: string): PublicKey | undefined {
  let k: KeyLike | undefined;
  if (typeof keys === "function") k = keys(keyid);
  else if (keys instanceof Map) k = keys.get(keyid);
  else k = Object.prototype.hasOwnProperty.call(keys, keyid) ? keys[keyid] : undefined;
  return k === undefined ? undefined : loadPublicKey(k);
}

export interface VerifyOptions {
  method: string;
  url: string;
  headers: HeadersIn;
  body?: Body;
  keys: KeysIn;
  nonceStore: NonceStore;
  tag?: Tag;
  now?: number;
  clientIp?: string;
  ipAllowlist?: string[];
}

/**
 * Check a request the way Meow's docs say Meow does. Order of checks:
 * ip -> presence -> parse -> tag -> params -> components -> key -> signature -> created
 * -> expires -> Content-Digest vs body -> nonce (spent last, only for an otherwise good request).
 */
export function verifyRequest(o: VerifyOptions): VerifyResult {
  const tag = o.tag ?? LIVE_TAG;
  if (!TAGS.includes(tag)) throw new Error(`tag must be ${LIVE_TAG} or ${SANDBOX_TAG}`);
  const now = o.now === undefined ? Math.floor(Date.now() / 1000) : Math.floor(o.now);
  // RFC 9421 section 2.2.1: @method is the method as received, with no case change.
  const method = o.method;
  const body = bodyBytes(o.body);
  const h = normalizeHeaders(o.headers);

  if (o.ipAllowlist !== undefined) {
    const allowed = new Set(o.ipAllowlist.map((ip) => ip.trim().toLowerCase()));
    if (o.clientIp === undefined || !allowed.has(o.clientIp.trim().toLowerCase())) {
      return refuse("ip_not_allowed", "ip", `${JSON.stringify(o.clientIp)} is not on the allowlist`);
    }
  }

  const siRaw = headerValue(h, "signature-input");
  const sigRaw = headerValue(h, "signature");
  if (siRaw === undefined && sigRaw === undefined) return refuse("not_signed", "no_signature_headers", "no Signature or Signature-Input header");
  if (siRaw === undefined || sigRaw === undefined) return refuse("signature_unreadable", "missing_header", "Signature and Signature-Input must both be sent");

  let si, sigs;
  try {
    si = parseDictionary(siRaw);
  } catch (e) {
    return refuse("signature_unreadable", "signature_input_" + (e instanceof SFError ? e.detail : "parse"), `Signature-Input: ${(e as Error).message}`);
  }
  try {
    sigs = parseDictionary(sigRaw);
  } catch (e) {
    return refuse("signature_unreadable", "signature_" + (e instanceof SFError ? e.detail : "parse"), `Signature: ${(e as Error).message}`);
  }
  for (const [label, m] of si) {
    if (m.kind !== "inner") return refuse("signature_unreadable", "signature_input_member", `Signature-Input ${label} is not an inner list`);
  }
  for (const [label, m] of sigs) {
    if (m.kind !== "item" || !(m.value instanceof Uint8Array)) return refuse("signature_unreadable", "signature_member", `Signature ${label} is not a byte sequence`);
  }

  const tagOf = (m: InnerList) => m.params.find(([k]) => k === "tag")?.[1];
  const inner = si as Array<[string, InnerList]>;
  const matching = inner.filter(([, m]) => tagOf(m) === tag);
  if (matching.length === 0) {
    const other = inner.some(([, m]) => (TAGS as readonly unknown[]).includes(tagOf(m)));
    return refuse("tag_missing_or_wrong", other ? "wrong_environment" : "no_tag", `no signature with tag="${tag}"`);
  }
  if (matching.length > 1) return refuse("tag_missing_or_wrong", "multiple", `more than one signature has tag="${tag}"`);
  const [label, member] = matching[0]!;

  // params
  const pnames = member.params.map(([k]) => k);
  for (const k of pnames) if (!PARAM_ORDER.includes(k)) return refuse("signature_unreadable", "unknown_param", `unsupported signature parameter '${k}'`);
  for (const k of REQUIRED_PARAMS) if (!pnames.includes(k)) return refuse("signature_unreadable", "missing_param", `missing signature parameter '${k}'`);
  const p = new Map(member.params);
  for (const k of ["created", "expires"]) {
    if (typeof p.get(k) !== "number") return refuse("signature_unreadable", "param_type", `${k} must be an integer`);
  }
  for (const k of ["nonce", "keyid", "alg"]) {
    if (p.has(k) && typeof p.get(k) !== "string") return refuse("signature_unreadable", "param_type", `${k} must be a string`);
  }
  const canonical = PARAM_ORDER.filter((k) => pnames.includes(k));
  if (pnames.join(",") !== canonical.join(",")) {
    return refuse("signature_unreadable", "param_order", "parameters must be in the order created, expires, nonce, keyid, alg, tag");
  }
  if (p.has("alg") && p.get("alg") !== ALG) return refuse("signature_unreadable", "alg", `alg must be '${ALG}'`);
  const created = p.get("created") as number;
  const expires = p.get("expires") as number;
  const nonce = p.get("nonce") as string;
  const keyid = p.get("keyid") as string;
  if (!NONCE_RE.test(nonce)) return refuse("signature_unreadable", "nonce_format", "nonce must be 16 to 128 of A-Z a-z 0-9 -_.~+/=");
  const ctx: Ctx = { keyid, nonce, created, expires };

  const sigMember = sigs.find(([l]) => l === label);
  if (!sigMember) return refuse("signature_unreadable", "missing_signature", `Signature has no '${label}' member`, ctx);
  const signature = (sigMember[1] as Item).value as Uint8Array;

  // covered components
  // Unsupported components are refused as they are met, so `covered` never holds more than six
  // entries and the duplicate check stays cheap however long the list is.
  const covered: string[] = [];
  for (const it of member.items) {
    if (typeof it.value !== "string" || it.params.length > 0) return refuse("signature_unreadable", "component_params", "components must be plain strings", ctx);
    if (!COMPONENT_ORDER.includes(it.value)) {
      return refuse("signature_unreadable", "unsupported_component", `component '${it.value}' is not part of Meow's scheme`, { ...ctx, covered });
    }
    if (covered.includes(it.value)) return refuse("signature_unreadable", "duplicate_component", `'${it.value}' covered twice`, { ...ctx, covered });
    covered.push(it.value);
  }
  ctx.covered = covered;

  // Content-Digest header shape
  const cdRaw = headerValue(h, "content-digest");
  const digests = new Map<string, Uint8Array>();
  if (cdRaw !== undefined) {
    let cd;
    try {
      cd = parseDictionary(cdRaw);
    } catch (e) {
      return refuse("signature_unreadable", "content_digest_format", `Content-Digest: ${(e as Error).message}`, ctx);
    }
    for (const [alg, m] of cd) {
      if (m.kind !== "item" || !(m.value instanceof Uint8Array)) {
        return refuse("signature_unreadable", "content_digest_format", "Content-Digest values must be byte sequences", ctx);
      }
      if (!(alg in DIGEST_SIZES)) return refuse("signature_unreadable", "content_digest_alg", "Content-Digest must use only sha-256 or sha-512", ctx);
      if (m.value.length !== DIGEST_SIZES[alg]) return refuse("signature_unreadable", "content_digest_format", `${alg} digest has the wrong length`, ctx);
      digests.set(alg, m.value);
    }
  }

  const required = ["@method", "@path", "@query"];
  // Stricter reading: any non-empty body needs a covered Content-Digest, whatever the method.
  if (BODY_METHODS.includes(method) || cdRaw !== undefined || body.length > 0) required.push("content-digest");
  for (const hn of ["x-entity-id", "idempotency-key"]) if (h.has(hn)) required.push(hn);
  for (const c of required) if (!covered.includes(c)) return refuse("component_missing", c, `signature does not cover '${c}'`, ctx);
  if (covered.join(" ") !== COMPONENT_ORDER.filter((c) => covered.includes(c)).join(" ")) {
    return refuse("signature_unreadable", "component_order", "components must be in the order " + COMPONENT_ORDER.join(" "), ctx);
  }
  for (const c of covered) {
    if (!c.startsWith("@") && !h.has(c)) return refuse("signature_unreadable", "covered_header_absent", `covered header '${c}' was not sent`, ctx);
  }

  // key
  const pub = lookupKey(o.keys, keyid);
  if (!pub) return refuse("key_not_recognized", "keyid", `no signing key '${keyid}'`, ctx);

  // signature
  if (signature.length !== SIGNATURE_BYTES) return refuse("signature_unreadable", "signature_length", `ML-DSA-65 signatures are ${SIGNATURE_BYTES} bytes`, ctx);
  let values: Array<[string, string]>;
  try {
    values = componentValues(method, o.url, h, covered);
  } catch (e) {
    if (e instanceof RequestFormError) return refuse("signature_unreadable", e.detail, e.message, ctx);
    throw e;
  }
  const base = signatureBase(values, serializeInnerList(member));
  if (!rawVerify(pub, signature, utf8(base))) {
    return refuse("signature_mismatch", "signature", "ML-DSA-65 signature does not verify", { ...ctx, signatureBase: base });
  }

  // time
  if (Math.abs(now - created) > MAX_SKEW) return refuse("created_out_of_window", created < now ? "too_late" : "too_early", `created=${created} now=${now}`, ctx);
  if (expires <= created) return refuse("signature_expired", "expires_before_created", "expires must be after created", ctx);
  if (expires - created > MAX_VALIDITY) return refuse("signature_expired", "validity_too_long", "expires is more than 300 seconds after created", ctx);
  if (expires <= now) return refuse("signature_expired", "expired", `expires=${expires} now=${now}`, ctx);

  // body
  for (const [alg, want] of digests) {
    const got = digest(alg, body);
    if (!timingSafeEqual(got, want)) return refuse("content_digest_mismatch", alg, `body does not match its ${alg} Content-Digest`, ctx);
  }

  // replay, spent last
  if (!o.nonceStore.checkAndSpend(keyid, nonce, expires, now)) return refuse("nonce_reused", "nonce", "nonce already used with this signing key", ctx);

  return { ok: true, message: "", ...ctx, covered, signatureBase: base };
}
