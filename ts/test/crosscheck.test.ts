// Cross-language agreement: Python signs, TypeScript verifies, and the other way round.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  MemoryNonceStore,
  buildRegistrationProof,
  generatePrivateKey,
  generateWebhookSecret,

  privateKeyToPem,
  publicKeyB64,
  signRequest,
  signWebhook,
  verifyRegistrationProof,
  verifyRequest,
  verifyWebhook,
} from "../src/index.js";

const HELPER = fileURLToPath(new URL("../../python/tests/crosscheck_helper.py", import.meta.url));
const PY = process.env.PYTHON ?? "python3";
function py(job: object): any {
  const r = spawnSync(PY, [HELPER], { input: JSON.stringify(job), encoding: "utf8" });
  if (r.status !== 0) throw new Error(`python helper failed: ${r.stderr}`);
  return JSON.parse(r.stdout);
}

const NOW = 1767225600;
const ENTITY = "123e4567-e89b-12d3-a456-426614174000";
const key = generatePrivateKey();
const pem = privateKeyToPem(key);
const keys = { pk_cross: publicKeyB64(key) };
const URL_ = "https://api.meow.example/v1/accounts/acct_1/ach?dry_run=true";
const BODY = '{"amount":"12.34","memo":"caf\u00e9"}';

describe("Python signs, TypeScript verifies", () => {
  it("accepts a Python-signed POST and refuses the same refusals", () => {
    const added = py({ op: "sign", method: "POST", url: URL_, body: BODY, key_pem: pem, keyid: "pk_cross", now: NOW, entity_id: ENTITY, idempotency_key: "idem-x" });
    const headers = Object.entries(added) as Array<[string, string]>;
    const store = new MemoryNonceStore();
    const v = (o: Partial<Parameters<typeof verifyRequest>[0]>) => verifyRequest({ method: "POST", url: URL_, headers, body: BODY, keys, nonceStore: store, now: NOW + 5, ...o });
    expect(v({ body: '{"amount":"99.99"}' }).code).toBe("content_digest_mismatch");
    expect(v({ url: URL_.replace("true", "false") }).code).toBe("signature_mismatch");
    expect(v({ now: NOW + 61 }).code).toBe("created_out_of_window");
    expect(v({ tag: "meow-sandbox-api-v1" }).code).toBe("tag_missing_or_wrong");
    expect(v({ keys: {} }).code).toBe("key_not_recognized");
    expect(v({}).ok).toBe(true);
    expect(v({}).code).toBe("nonce_reused");
  });

  it("accepts Python-signed GET and sandbox requests", () => {
    const g = py({ op: "sign", method: "get", url: "https://api.meow.example/v1/accounts?limit=2", key_pem: pem, keyid: "pk_cross", now: NOW });
    expect(verifyRequest({ method: "GET", url: "https://api.meow.example/v1/accounts?limit=2", headers: g, keys, nonceStore: new MemoryNonceStore(), now: NOW }).ok).toBe(true);
    const s = py({ op: "sign", method: "PATCH", url: "/v1/x", body: "{}", key_pem: pem, keyid: "pk_cross", now: NOW, tag: "meow-sandbox-api-v1" });
    expect(verifyRequest({ method: "PATCH", url: "https://h.example/v1/x", headers: s, body: "{}", keys, nonceStore: new MemoryNonceStore(), now: NOW, tag: "meow-sandbox-api-v1" }).ok).toBe(true);
  });

  it("accepts a Python registration proof and Python webhook signature", () => {
    const p = py({ op: "proof", key_pem: pem, entity_id: ENTITY, keyid: "pk_cross" });
    expect(p.public_key).toBe(publicKeyB64(key));
    expect(verifyRegistrationProof(p.public_key, ENTITY, "pk_cross", p.proof)).toBe(true);
    const secret = generateWebhookSecret();
    const sig = py({ op: "sign_webhook", webhook_id: "msg_x", timestamp: NOW, body: BODY, secret });
    expect(sig).toBe(signWebhook("msg_x", NOW, BODY, secret));
    const headers: Array<[string, string]> = [["webhook-id", "msg_x"], ["webhook-timestamp", String(NOW)], ["webhook-signature", sig]];
    expect(verifyWebhook({ headers, body: BODY, secrets: secret, now: NOW }).ok).toBe(true);
  });
});

describe("TypeScript signs, Python verifies", () => {
  it("accepts a TS-signed POST and refuses the same refusals", () => {
    const added = signRequest({ method: "POST", url: URL_, body: BODY, key, keyid: "pk_cross", now: NOW, entityId: ENTITY, idempotencyKey: "idem-y" });
    const headers = Object.entries(added);
    const r = (o: object) => ({ method: "POST", url: URL_, headers, body: BODY, now: NOW + 5, ...o });
    const out = py({
      op: "verify",
      keys,
      requests: [r({ body: '{"amount":"99.99"}' }), r({ url: URL_.replace("true", "false") }), r({ now: NOW - 61 }), r({}), r({}), r({ headers: headers.filter(([n]) => n !== "Idempotency-Key") })],
    });
    expect(out.map((x: any) => x.code)).toEqual(["content_digest_mismatch", "signature_mismatch", "created_out_of_window", null, "nonce_reused", "signature_unreadable"]);
    expect(out[0].status).toBe(401);
    expect(out[5].detail).toBe("covered_header_absent");
  });

  it("Python verifies a TS registration proof and TS webhook signature (with dedupe)", () => {
    const p = buildRegistrationProof(key, ENTITY, "pk_cross");
    expect(py({ op: "verify_proof", public_key: p.publicKey, entity_id: ENTITY, keyid: "pk_cross", proof: p.proof })).toBe(true);
    expect(py({ op: "verify_proof", public_key: p.publicKey, entity_id: ENTITY, keyid: "pk_other", proof: p.proof })).toBe(false);
    const secret = generateWebhookSecret();
    const headers = [["webhook-id", "msg_y"], ["webhook-timestamp", String(NOW)], ["webhook-signature", signWebhook("msg_y", NOW, BODY, secret)]];
    const out = py({ op: "verify_webhook", secrets: [secret], deliveries: [{ headers, body: BODY, now: NOW + 1 }, { headers, body: BODY, now: NOW + 2 }] });
    expect(out).toEqual([{ ok: true, code: null }, { ok: false, code: "duplicate_delivery" }]);
  });
});

describe("both sides agree on a randomized batch", () => {
  it("50 random requests: each side accepts the other's signatures", () => {
    const methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
    const jobs = Array.from({ length: 50 }, (_, i) => ({
      method: methods[i % 5]!,
      url: `https://api.meow.example/v1/r/${i}?page=${i}&q=%2F${i}`,
      body: i % 3 === 0 ? "" : JSON.stringify({ i, s: "x".repeat(i) }),
      entity_id: i % 2 ? ENTITY : undefined,
      idempotency_key: i % 4 === 0 ? `idem-${i}` : undefined,
    }));
    const store = new MemoryNonceStore();
    const tsSigned = jobs.map((j) => ({ ...j, headers: Object.entries(signRequest({ ...j, entityId: j.entity_id, idempotencyKey: j.idempotency_key, key, keyid: "pk_cross", now: NOW })), now: NOW }));
    const pyResults = py({ op: "verify", keys, requests: tsSigned });
    expect(pyResults.every((r: any) => r.ok)).toBe(true);
    for (const j of jobs) {
      const headers = py({ op: "sign", ...j, key_pem: pem, keyid: "pk_cross", now: NOW });
      const r = verifyRequest({ method: j.method, url: j.url, headers, body: j.body, keys, nonceStore: store, now: NOW + 30 });
      expect(r.ok, r.message).toBe(true);
    }
  });
});

