// Runs every case in vectors/meow-vectors.json against the TypeScript implementation.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  MemoryNonceStore,
  MemorySeenStore,
  type Tag,
  contentDigest,
  generatePrivateKey,
  loadPrivateKey,
  loadPublicKey,
  privateKeyToPem,
  publicKeyB64,
  rawVerify,
  registrationMessage,
  signRequest,
  signWebhook,
  splitTarget,
  verifyRegistrationProof,
  verifyRequest,
  verifyWebhook,
} from "../src/index.js";

const V = JSON.parse(readFileSync(new URL("../../vectors/meow-vectors.json", import.meta.url), "utf8"));
const KEYS = Object.fromEntries(Object.entries(V.keys as Record<string, { private_pem: string }>).map(([n, k]) => [n, loadPrivateKey(k.private_pem)]));
const REGISTRY = Object.fromEntries(Object.entries(V.registry as Record<string, string>).map(([id, n]) => [id, publicKeyB64(KEYS[n]!)]));

describe("vector keys", () => {
  for (const [name, k] of Object.entries(V.keys as Record<string, { seed_hex: string; private_pem: string; public_b64_der: string }>)) {
    it(`${name} derives from its seed`, () => {
      const key = generatePrivateKey(Buffer.from(k.seed_hex, "hex"));
      expect(privateKeyToPem(key)).toBe(k.private_pem);
      expect(publicKeyB64(key)).toBe(k.public_b64_der);
    });
  }
});

describe("targets and digests", () => {
  for (const c of V.targets.ok) it(`split ${c.url}`, () => expect(splitTarget(c.url)).toEqual([c.path, c.query]));
  for (const u of V.targets.refused) it(`refuse ${u}`, () => expect(() => splitTarget(u)).toThrow());
  for (const c of V.content_digest) {
    it(`digest ${JSON.stringify(c.body)}`, () => {
      expect(contentDigest(c.body, "sha-256")).toBe(c["sha-256"]);
      expect(contentDigest(c.body, "sha-512")).toBe(c["sha-512"]);
    });
  }
});

describe("signer vectors", () => {
  for (const c of V.signer) {
    it(c.name, () => {
      const i = c.input;
      const out = signRequest({ method: i.method, url: i.url, headers: i.headers, body: i.body, key: KEYS.k1!, keyid: i.keyid, tag: i.tag, now: i.created, nonce: i.nonce, entityId: i.entity_id, idempotencyKey: i.idempotency_key, digestAlg: i.digest_alg, includeAlg: i.include_alg });
      const { Signature: sig, ...rest } = out;
      expect(rest).toEqual(c.expected.headers);
      const raw = Buffer.from(sig!.slice(6, -1), "base64");
      expect(rawVerify(loadPublicKey(KEYS.k1!), raw, new TextEncoder().encode(c.expected.signature_base))).toBe(true);
    });
  }
});

describe("verify vectors", () => {
  for (const c of V.verify) {
    it(c.name, () => {
      const store = new MemoryNonceStore();
      c.steps.forEach((s: any, n: number) => {
        const r = verifyRequest({ method: s.method, url: s.url, headers: s.headers, body: s.body, keys: REGISTRY, nonceStore: store, tag: c.tag as Tag, now: s.now, clientIp: s.client_ip, ipAllowlist: s.ip_allowlist });
        const got = r.ok ? { ok: true } : { ok: false, code: r.code, status: r.status, detail: r.detail };
        expect(got, `${c.name}[${n}]: ${r.message}`).toEqual(s.expected);
      });
    });
  }
});

describe("registration proof vectors", () => {
  for (const c of V.registration_proof) {
    it(c.name, () => {
      const pub = publicKeyB64(KEYS[c.key]!);
      expect(registrationMessage(c.entity_id, c.keyid, pub)).toBe(c.expected_message);
      expect(verifyRegistrationProof(pub, c.entity_id, c.keyid, c.proof)).toBe(c.valid);
    });
  }
});

describe("webhook vectors", () => {
  for (const c of V.webhook_sign) it(`sign ${c.webhook_id}`, () => expect(signWebhook(c.webhook_id, c.timestamp, c.body, c.secret)).toBe(c.expected));
  for (const c of V.webhook_verify) {
    it(c.name, () => {
      const seen = new MemorySeenStore();
      c.steps.forEach((s: any) => {
        const r = verifyWebhook({ headers: s.headers, body: s.body, secrets: c.secrets, now: s.now, seen });
        expect(r.ok ? { ok: true } : { ok: false, code: r.code }).toEqual(s.expected);
      });
    });
  }
});
