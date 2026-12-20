// Differential fuzzing: mutate signed requests, webhooks and proofs at random (fixed seed), run
// each through the TypeScript and the Python verifier, and require the same answer: the same
// ok/code/status/detail, or an exception on both sides. Any disagreement is a bug.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  MemoryNonceStore,
  MemorySeenStore,
  buildRegistrationProof,
  generatePrivateKey,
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
  const r = spawnSync(PY, [HELPER], { input: JSON.stringify(job), encoding: "utf8", maxBuffer: 1 << 28 });
  if (r.status !== 0) throw new Error(`python helper failed: ${r.stderr}`);
  return JSON.parse(r.stdout);
}

// mulberry32: small seeded PRNG so failures reproduce.
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PIECES = [
  "\n", "\r\n", "\t", " ", "  ", ",", ";", "=", '"', ":", "(", ")", "\\", "?", "#", "/", "%2F", "%", ".", "..",
  "\u00e9", "\u0000", "\u007f", "\ud800", "\u{1F600}", "0", "-", "-1", "1.5", "99999999999999999", "sig1", "sig2",
  "tag", "created", "expires", "nonce", "keyid", "alg", '"meow-api-v1"', '"meow-sandbox-api-v1"', "?1", "*",
  "sha-256", "sha-512", "md5", "==", "A", "a", "Z", "v1,", "v2,", "whsec_", "@method", '"@query"',
];

function mutate(s: string, r: () => number): string {
  const n = 1 + Math.floor(r() * 3);
  let out = s;
  for (let k = 0; k < n; k++) {
    const at = Math.floor(r() * (out.length + 1));
    const op = Math.floor(r() * 5);
    if (op === 0 && out.length) out = out.slice(0, at) + out.slice(at + 1 + Math.floor(r() * 4));
    else if (op === 1) out = out.slice(0, at) + PIECES[Math.floor(r() * PIECES.length)]! + out.slice(at);
    else if (op === 2 && out.length) out = out.slice(0, at) + PIECES[Math.floor(r() * PIECES.length)]! + out.slice(at + 1);
    else if (op === 3) out = out.toUpperCase() === out ? out.toLowerCase() : out.slice(0, at) + out.slice(at).toUpperCase();
    else out = out.slice(0, at) + out.slice(Math.max(0, at - 5), at) + out.slice(at);
  }
  return out;
}

type Pairs = Array<[string, string]>;
function outcome(f: () => { ok: boolean; code?: string | null; status?: number | null; detail?: string | null }) {
  try {
    const r = f();
    return r.ok ? { ok: true, code: null, status: null, detail: null } : { ok: false, code: r.code ?? null, status: r.status ?? null, detail: r.detail ?? null };
  } catch {
    return { error: true };
  }
}
const norm = (x: any) => ("error" in x ? { error: true } : x);

// FUZZ_SCALE=10 FUZZ_SEED=7 npx vitest run ts/test/fuzz.test.ts for a longer run with other inputs.
const SCALE = Number(process.env.FUZZ_SCALE ?? 1);
const SEED = Number(process.env.FUZZ_SEED ?? 0);
const NOW = 1767225600;
const ENTITY = "123e4567-e89b-12d3-a456-426614174000";
const key = generatePrivateKey(Uint8Array.from({ length: 32 }, (_, i) => 200 - i));
const keys = { pk_fuzz: publicKeyB64(key) };

describe("differential fuzz: TypeScript and Python verifiers agree", () => {
  it("request verification (1500 mutated requests)", () => {
    const r = prng(0x5eed + SEED);
    const bases = [
      { method: "POST", url: "https://api.meow.example/v1/accounts/acct_1/ach?x=1", body: '{"amount":"1.00"}', entityId: ENTITY, idempotencyKey: "idem-1" },
      { method: "GET", url: "https://api.meow.example/v1/accounts?limit=2", body: "" },
      { method: "DELETE", url: "/v1/webhooks/subscriptions/sub_1", body: "", entityId: ENTITY },
      { method: "PATCH", url: "https://api.meow.example/v1/x", body: "x", digestAlg: "sha-512" as const },
    ].map((b) => {
      const added = signRequest({ ...b, key, keyid: "pk_fuzz", now: NOW });
      return { method: b.method, url: b.url, body: b.body, headers: Object.entries(added) as Pairs };
    });
    const reqs: Array<{ method: string; url: string; body: string; headers: Pairs; now: number }> = [];
    for (let i = 0; i < 1500 * SCALE; i++) {
      const b = bases[i % bases.length]!;
      let { method, url, body } = b;
      let headers: Pairs = b.headers.map(([n, v]) => [n, v]);
      let now = NOW + 5;
      const what = Math.floor(r() * 9);
      const hi = Math.floor(r() * headers.length);
      if (what <= 2) headers[hi] = [headers[hi]![0], mutate(headers[hi]![1], r)];
      else if (what === 3) headers[hi] = [mutate(headers[hi]![0], r), headers[hi]![1]];
      else if (what === 4) method = mutate(method, r);
      else if (what === 5) url = mutate(url, r);
      else if (what === 6) body = mutate(body, r);
      else if (what === 7) headers.push([headers[hi]![0], r() < 0.5 ? headers[hi]![1] : mutate(headers[hi]![1], r)]);
      else now = NOW + Math.floor(r() * 800) - 400;
      if (r() < 0.1) headers = headers.filter((_, j) => j !== Math.floor(r() * headers.length));
      reqs.push({ method, url, body, headers, now });
    }
    const tsOut = reqs.map((q) =>
      outcome(() => verifyRequest({ method: q.method, url: q.url, headers: q.headers, body: q.body, keys, nonceStore: new MemoryNonceStore(), now: q.now })),
    );
    const pyOut = (py({ op: "verify", keys, fresh_store: true, requests: reqs }) as any[]).map(norm);
    const diffs = reqs.flatMap((q, i) => (JSON.stringify(tsOut[i]) === JSON.stringify(pyOut[i]) ? [] : [{ q, ts: tsOut[i], py: pyOut[i] }]));
    expect(diffs.slice(0, 3), `${diffs.length} disagreements`).toEqual([]);
    // The fuzzer must reach deep checks, not only parse errors.
    const codes = new Set(tsOut.map((o: any) => o.code));
    for (const c of ["signature_unreadable", "signature_mismatch", "content_digest_mismatch", "component_missing", "created_out_of_window"]) expect(codes).toContain(c);
  });

  it("webhook verification (1000 mutated deliveries)", () => {
    const r = prng(0xbeef + SEED);
    const secret = "whsec_" + Buffer.from(Uint8Array.from({ length: 32 }, (_, i) => i * 7)).toString("base64");
    const body = '{"type":"transfer.updated","data":{"id":"tr_1","status":"settled"}}';
    const base: Pairs = [["webhook-id", "msg_fuzz"], ["webhook-timestamp", String(NOW)], ["webhook-signature", signWebhook("msg_fuzz", NOW, body, secret)]];
    const deliveries: Array<{ headers: Pairs; body: string; now: number }> = [];
    for (let i = 0; i < 1000 * SCALE; i++) {
      const headers: Pairs = base.map(([n, v]) => [n, v]);
      let b = body;
      const hi = Math.floor(r() * 3);
      const what = Math.floor(r() * 5);
      if (what <= 1) headers[hi] = [headers[hi]![0], mutate(headers[hi]![1], r)];
      else if (what === 2) headers[hi] = [mutate(headers[hi]![0], r), headers[hi]![1]];
      else if (what === 3) b = mutate(b, r);
      else headers.push([headers[hi]![0], mutate(headers[hi]![1], r)]);
      deliveries.push({ headers, body: b, now: NOW + Math.floor(r() * 700) - 350 });
    }
    const tsOut = deliveries.map((d) =>
      outcome(() => {
        const w = verifyWebhook({ headers: d.headers, body: d.body, secrets: secret, now: d.now, seen: new MemorySeenStore() });
        return { ok: w.ok, code: w.code };
      }),
    ).map((o: any) => ("error" in o ? o : { ok: o.ok, code: o.code }));
    const pyOut = (py({ op: "verify_webhook", secrets: [secret], fresh_store: true, deliveries }) as any[]).map(norm);
    const diffs = deliveries.flatMap((d, i) => (JSON.stringify(tsOut[i]) === JSON.stringify(pyOut[i]) ? [] : [{ d, ts: tsOut[i], py: pyOut[i] }]));
    expect(diffs.slice(0, 3), `${diffs.length} disagreements`).toEqual([]);
  });

  it("registration proofs (400 mutated proofs and inputs)", () => {
    const r = prng(0xc0de + SEED);
    const p = buildRegistrationProof(key, ENTITY, "pk_fuzz");
    const cases = Array.from({ length: 400 * SCALE }, () => {
      const c = { public_key: p.publicKey, entity_id: ENTITY, keyid: "pk_fuzz", proof: p.proof };
      const what = Math.floor(r() * 4);
      if (what === 0) c.proof = mutate(c.proof, r);
      else if (what === 1) c.entity_id = mutate(c.entity_id, r);
      else if (what === 2) c.keyid = mutate(c.keyid, r);
      else c.public_key = mutate(c.public_key, r);
      return c;
    });
    const tsOut = cases.map((c) => {
      try {
        return verifyRegistrationProof(c.public_key, c.entity_id, c.keyid, c.proof);
      } catch {
        return { error: true };
      }
    });
    const pyOut = (py({ op: "verify_proofs", cases }) as any[]).map((x) => (typeof x === "object" && x && "error" in x ? { error: true } : x));
    const diffs = cases.flatMap((c, i) => (JSON.stringify(tsOut[i]) === JSON.stringify(pyOut[i]) ? [] : [{ c, ts: tsOut[i], py: pyOut[i] }]));
    expect(diffs.slice(0, 3), `${diffs.length} disagreements`).toEqual([]);
  });
});
