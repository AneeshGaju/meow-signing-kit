import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main as cli } from "../src/cli.js";
import {
  LIVE_TAG,
  MemoryNonceStore,
  MemorySeenStore,
  REASONS,
  buildRegistrationProof,
  generatePrivateKey,
  generateWebhookSecret,
  loadPrivateKey,
  loadPublicKey,
  parseDictionary,
  privateKeyToPem,
  publicKeyB64,
  publicKeyPem,
  rawSign,
  rawVerify,
  registrationMessage,
  signRequest,
  signWebhook,
  verifyRegistrationProof,
  verifyRequest,
  verifyWebhook,
} from "../src/index.js";

const NOW = 1767225600;
const key = generatePrivateKey(new Uint8Array(32).fill(9));
const keys = { pk_t: publicKeyB64(key) };
const ENTITY = "123e4567-e89b-12d3-a456-426614174000";

describe("keys", () => {
  it("PEM round trip, public key in every accepted form", () => {
    const pem = privateKeyToPem(key);
    expect(pem.startsWith("-----BEGIN PRIVATE KEY-----\n")).toBe(true);
    expect(loadPrivateKey(pem).publicKey).toEqual(key.publicKey);
    for (const form of [publicKeyB64(key), publicKeyPem(key), key.publicKey, Buffer.from(publicKeyB64(key), "base64")]) {
      expect(loadPublicKey(form).publicKey).toEqual(key.publicKey);
    }
  });
  it("refuses non-ML-DSA keys and bad seeds", () => {
    expect(() => generatePrivateKey(new Uint8Array(31))).toThrow();
    expect(() => loadPublicKey("AAAA")).toThrow();
    const ed = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBn7zLGJ0rMa7O/2xSMIxkAjgTQ5zWeE4ec8JHxJ3d1b\n-----END PRIVATE KEY-----\n";
    expect(() => loadPrivateKey(ed)).toThrow(/ML-DSA-65/);
  });
  it("signing is hedged: two signatures differ, both verify", () => {
    const m = new TextEncoder().encode("same message");
    const a = rawSign(key, m);
    const b = rawSign(key, m);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(rawVerify(loadPublicKey(key), a, m) && rawVerify(loadPublicKey(key), b, m)).toBe(true);
  });
});

describe("signRequest input checks", () => {
  const base = { method: "POST", url: "https://h.example/v1/x", body: "{}", key, keyid: "pk_t", now: NOW };
  it("refuses bad tag, nonce, keyid, expiresIn, URL", () => {
    expect(() => signRequest({ ...base, tag: "meow-api-v2" as never })).toThrow(/tag/);
    expect(() => signRequest({ ...base, nonce: "short" })).toThrow(/nonce/);
    expect(() => signRequest({ ...base, keyid: "a\nb" })).toThrow(/keyid/);
    expect(() => signRequest({ ...base, expiresIn: 301 })).toThrow(/expiresIn/);
    expect(() => signRequest({ ...base, url: "h.example/v1" })).toThrow(/URL/);
    expect(() => signRequest({ ...base, headers: { "Content-Digest": "sha-256=:AAAA:" } })).toThrow(/Content-Digest/);
    expect(() => signRequest({ ...base, headers: { "x-entity-id": "a" }, entityId: "b" })).toThrow(/twice/);
  });
  it("refuses header values and methods it can't put in a signature base", () => {
    const base = { method: "POST", url: "/v1/x", body: "{}", key, keyid: "pk_t", now: NOW };
    for (const extra of [{ idempotencyKey: "a\nb" }, { idempotencyKey: "caf\u00e9" }, { entityId: "a\rb" }]) expect(() => signRequest({ ...base, ...extra })).toThrow(/visible ASCII/);
    expect(() => signRequest({ ...base, method: "GE T" })).toThrow(/token/);
    expect(() => signRequest({ ...base, method: "po\u017ft" })).toThrow(/token/);
    expect(() => signRequest({ ...base, body: "\ud800" })).toThrow(/surrogate/);
  });
  it("default nonce is 32 URL-safe characters and fresh each time", () => {
    const a = signRequest(base)["Signature-Input"]!;
    const b = signRequest(base)["Signature-Input"]!;
    const n = /nonce="([^"]+)"/.exec(a)![1]!;
    expect(n).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(a).not.toBe(b);
  });
  it("covers x-entity-id / Idempotency-Key found in the caller's headers", () => {
    const out = signRequest({ ...base, headers: { "X-Entity-Id": ENTITY, "idempotency-key": "k1" } });
    expect(out["Signature-Input"]).toContain('("@method" "@path" "@query" "content-digest" "x-entity-id" "idempotency-key")');
    expect(out["x-entity-id"]).toBeUndefined();
  });
  it("accepts Headers objects and arrays when verifying", () => {
    const out = signRequest({ ...base, entityId: ENTITY });
    const h = new Headers(out);
    expect(verifyRequest({ method: "POST", url: base.url, headers: h, body: "{}", keys, nonceStore: new MemoryNonceStore(), now: NOW }).ok).toBe(true);
  });
});

describe("verifyRequest", () => {
  it("reports the doc's wording and status for each code", () => {
    expect(Object.keys(REASONS)).toHaveLength(11);
    const r = verifyRequest({ method: "GET", url: "/v1/x", headers: {}, keys, nonceStore: new MemoryNonceStore(), now: NOW });
    expect(r).toMatchObject({ ok: false, code: "not_signed", status: 403, reason: "Not signed" });
  });
  it("a key lookup function works and unknown keys are refused", () => {
    const out = signRequest({ method: "GET", url: "/v1/x", key, keyid: "pk_t", now: NOW });
    const r = verifyRequest({ method: "GET", url: "/v1/x", headers: out, keys: (id) => (id === "pk_t" ? key : undefined), nonceStore: new MemoryNonceStore(), now: NOW });
    expect(r.ok).toBe(true);
    expect(r.covered).toEqual(["@method", "@path", "@query"]);
  });
  it("nonce store forgets nonces after their signature expires", () => {
    const s = new MemoryNonceStore();
    expect(s.checkAndSpend("k", "n", NOW + 10, NOW)).toBe(true);
    expect(s.checkAndSpend("k", "n", NOW + 10, NOW + 5)).toBe(false);
    expect(s.checkAndSpend("k", "n", NOW + 20, NOW + 10)).toBe(true);
  });
  it("refuses (does not throw on) a method, target or covered header value it can't sign over", () => {
    const out = signRequest({ method: "POST", url: "/v1/x", body: "{}", key, keyid: "pk_t", now: NOW, entityId: ENTITY });
    const v = (o: object) => verifyRequest({ method: "POST", url: "/v1/x", headers: out, body: "{}", keys, nonceStore: new MemoryNonceStore(), now: NOW, ...o });
    expect(v({ url: "/v1/caf\u00e9" })).toMatchObject({ code: "signature_unreadable", detail: "request_target" });
    expect(v({ method: "PO ST" })).toMatchObject({ code: "signature_unreadable", detail: "request_method" });
    expect(v({ method: "post" }).code).toBe("signature_mismatch"); // RFC 9421 2.2.1: no case change
    for (const bad of [`${ENTITY}\n"@path": /v1/y`, "caf\u00e9", "a\u0000b"]) {
      expect(v({ headers: { ...out, "x-entity-id": bad } })).toMatchObject({ code: "signature_unreadable", detail: "header_value" });
    }
    expect(v({}).ok).toBe(true);
  });
  it("lowercases header names as ASCII only", () => {
    const out = signRequest({ method: "POST", url: "/v1/x", body: "{}", key, keyid: "pk_t", now: NOW, idempotencyKey: "k1" });
    const { "Idempotency-Key": idem, ...rest } = out;
    const headers = { ...rest, "idempotency-\u212aey": idem! }; // Kelvin sign; toLowerCase() gives "k"
    expect(verifyRequest({ method: "POST", url: "/v1/x", headers, body: "{}", keys, nonceStore: new MemoryNonceStore(), now: NOW })).toMatchObject({ detail: "covered_header_absent" });
  });
  it("a very long component list is refused at the first unknown entry", () => {
    const out = signRequest({ method: "GET", url: "/v1/x", key, keyid: "pk_t", now: NOW });
    const si = out["Signature-Input"]!.replace('("@method"', "(" + Array.from({ length: 20000 }, (_, i) => `"x${i}"`).join(" ") + ' "@method"');
    const r = verifyRequest({ method: "GET", url: "/v1/x", headers: { ...out, "Signature-Input": si }, keys, nonceStore: new MemoryNonceStore(), now: NOW });
    expect([r.detail, r.covered]).toEqual(["unsupported_component", []]);
  });
  it("nonce store sweeps expired entries", () => {
    const s = new MemoryNonceStore();
    for (let i = 0; i < 100; i++) s.checkAndSpend("k", `n${i}`, NOW + 10, NOW);
    expect(s.size).toBe(100);
    expect(s.checkAndSpend("k", "other", NOW + 30, NOW + 10)).toBe(true);
    expect(s.size).toBe(1);
  });
  it("refuses an allowlist with no client IP", () => {
    const out = signRequest({ method: "GET", url: "/v1/x", key, keyid: "pk_t", now: NOW });
    expect(verifyRequest({ method: "GET", url: "/v1/x", headers: out, keys, nonceStore: new MemoryNonceStore(), now: NOW, ipAllowlist: ["1.2.3.4"] }).code).toBe("ip_not_allowed");
  });
});

describe("structured fields", () => {
  it("parses and refuses like the Python twin", () => {
    expect(parseDictionary('a=(\"x\" \"y\");p=1;q="s", b=:AAAA:')).toHaveLength(2);
    for (const bad of ["", "a=1,", "A=1", "a=1.5", "a=\"\u00e9\"", "a=:AAA:", "a=1;p;p", "a=(1"]) expect(() => parseDictionary(bad)).toThrow();
  });
});

describe("registration proof", () => {
  it("message has four lines and no trailing newline; proof verifies", () => {
    const p = buildRegistrationProof(key, ENTITY, "pk_t");
    expect(p.message.split("\n")).toEqual(["meow-signing-key-registration-v1", ENTITY, "pk_t", publicKeyB64(key)]);
    expect(verifyRegistrationProof(p.publicKey, ENTITY, "pk_t", p.proof)).toBe(true);
    expect(verifyRegistrationProof(p.publicKey, ENTITY, "pk_t", "%%%")).toBe(false);
    expect(() => registrationMessage("not-a-uuid", "pk_t", key)).toThrow(/UUID/);
    expect(() => registrationMessage(ENTITY + "\n", "pk_t", key)).toThrow(/UUID/);
  });
  it("public keys must be canonical base64", () => {
    const b = Buffer.from(key.publicKey).toString("base64"); // 1952 bytes: one "=" of padding, two spare bits
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const loose = b.slice(0, -2) + A[A.indexOf(b.at(-2)!) ^ 1] + "=";
    expect(loose).not.toBe(b);
    expect(Buffer.from(loose, "base64")).toEqual(Buffer.from(key.publicKey));
    expect(loadPublicKey(b).publicKey).toEqual(key.publicKey);
    expect(() => loadPublicKey(loose)).toThrow();
  });
});

describe("webhooks", () => {
  it("secret format is enforced", () => {
    expect(generateWebhookSecret()).toMatch(/^whsec_[A-Za-z0-9+/]{43}=$/);
    expect(() => signWebhook("m", NOW, "", "abc")).toThrow(/whsec_/);
    expect(() => signWebhook("m", NOW, "", "whsec_***")).toThrow(/base64/);
  });
  it("seen store forgets ids after the retention window", () => {
    const s = new MemorySeenStore(100);
    s.remember("a", NOW);
    expect(s.seenBefore("a", NOW + 99)).toBe(true);
    expect(s.seenBefore("a", NOW + 100)).toBe(false);
  });
  it("refuses a timestamp with a trailing newline", () => {
    const secret = generateWebhookSecret();
    const headers = { "webhook-id": "m", "webhook-timestamp": `${NOW}\n`, "webhook-signature": signWebhook("m", NOW, "{}", secret) };
    expect(verifyWebhook({ headers, body: "{}", secrets: secret, now: NOW }).code).toBe("invalid_timestamp");
  });
  it("seen store sweeps expired ids", () => {
    const s = new MemorySeenStore(100);
    for (let i = 0; i < 50; i++) s.remember(`m${i}`, NOW);
    expect(s.seenBefore("x", NOW + 100)).toBe(false);
    expect(s.size).toBe(0);
  });
  it("ignores extra spaces between signature entries", () => {
    const secret = generateWebhookSecret();
    const headers = { "webhook-id": "m", "webhook-timestamp": String(NOW), "webhook-signature": `v1,AAAA  ${signWebhook("m", NOW, "{}", secret)}` };
    expect(verifyWebhook({ headers, body: "{}", secrets: secret, now: NOW }).ok).toBe(true);
  });
});

describe("cli", () => {
  const dir = mkdtempSync(join(tmpdir(), "meow-cli-"));
  const run = (args: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = cli(args, (s) => out.push(s), (s) => err.push(s));
    return { code, out, err };
  };
  it("keygen writes a 0600 PEM and refuses to overwrite", () => {
    const file = join(dir, "k.pem");
    const r = run(["keygen", "--out", file]);
    expect(r.code).toBe(0);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(loadPublicKey(r.out[0]!).publicKey).toEqual(loadPrivateKey(readFileSync(file, "utf8")).publicKey);
    expect(run(["keygen", "--out", file]).code).toBe(1);
  });
  it("proof and request print verifiable output", () => {
    const file = join(dir, "k2.pem");
    writeFileSync(file, privateKeyToPem(key));
    const p = run(["proof", "--key", file, "--entity-id", ENTITY, "--key-id", "pk_t"]);
    expect(verifyRegistrationProof(key, ENTITY, "pk_t", p.out[0]!)).toBe(true);
    const r = run(["request", "--key", file, "--key-id", "pk_t", "-X", "POST", "--data", "{}", "--entity-id", ENTITY, "https://h.example/v1/x"]);
    expect(r.code).toBe(0);
    const headers = r.out.map((l) => [l.slice(0, l.indexOf(": ")), l.slice(l.indexOf(": ") + 2)] as [string, string]);
    expect(headers.map(([n]) => n)).toEqual(["Content-Digest", "x-entity-id", "Signature-Input", "Signature"]);
    expect(verifyRequest({ method: "POST", url: "https://h.example/v1/x", headers, body: "{}", keys, nonceStore: new MemoryNonceStore() }).ok).toBe(true);
    expect(run(["request", "--key", file, "--key-id", "pk_t", "--sandbox", "/v1/x"]).out.join("\n")).toContain('tag="meow-sandbox-api-v1"');
    expect(run(["bogus"]).code).toBe(1);
    expect(LIVE_TAG).toBe("meow-api-v1");
  });
});
