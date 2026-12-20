// npm run demo: keygen, sign, verify, refusals with their codes, webhook verify + replay. Offline.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main as cli } from "../src/cli.js";
import {
  MemoryNonceStore,
  MemorySeenStore,
  type VerifyResult,
  buildRegistrationProof,
  generateWebhookSecret,
  loadPrivateKey,
  signRequest,
  signWebhook,
  verifyRegistrationProof,
  verifyRequest,
  verifyWebhook,
} from "../src/index.js";

const dir = mkdtempSync(join(tmpdir(), "meow-demo-"));
const pemFile = join(dir, "meow_signing.pem");
const say = (s = "") => console.log(s);
const show = (label: string, r: VerifyResult) =>
  say(`  ${label.padEnd(44)} ${r.ok ? "OK" : `${r.status} ${r.code} (${r.reason}${r.detail ? `; ${r.detail}` : ""})`}`);

try {
  say("1. meow-sign keygen");
  let publicKey = "";
  cli(["keygen", "--out", pemFile], (s) => (publicKey = s), () => {});
  const key = loadPrivateKey(readFileSync(pemFile, "utf8"));
  say(`  wrote ${pemFile} (mode 600); public key (base64 DER) ${publicKey.slice(0, 32)}... (${Buffer.from(publicKey, "base64").length} bytes)`);

  const entityId = "123e4567-e89b-12d3-a456-426614174000";
  const keyid = "pk_demo_2026";
  const proof = buildRegistrationProof(key, entityId, keyid);
  say(`\n2. registration proof: message is ${proof.message.split("\n").length} lines, no trailing newline; proof verifies: ${verifyRegistrationProof(publicKey, entityId, keyid, proof.proof)}`);

  const now = Math.floor(Date.now() / 1000);
  const url = "https://api.meow.example/v1/accounts/acct_example/ach";
  const body = '{"amount":"100.00"}';
  const headers = signRequest({ method: "POST", url, body, key, keyid, now, entityId, idempotencyKey: "demo-0001" });
  say("\n3. sign POST /v1/accounts/acct_example/ach");
  for (const [k, v] of Object.entries(headers)) say(`  ${k}: ${v.length > 110 ? v.slice(0, 110) + "..." : v}`);

  const keys = { [keyid]: publicKey };
  const store = new MemoryNonceStore();
  const verify = (o: Partial<Parameters<typeof verifyRequest>[0]> = {}) =>
    verifyRequest({ method: "POST", url, headers, body, keys, nonceStore: store, now: now + 2, ...o });

  say("\n4. verify, then refusals (code, the doc's reason, detail)");
  show("signed request", verify());
  show("same request again", verify());
  show("no signature headers", verify({ headers: { "x-entity-id": entityId } }));
  show("sandbox API checking a live tag", verify({ tag: "meow-sandbox-api-v1" }));
  show("x-entity-id changed after signing", verify({ headers: { ...headers, "x-entity-id": "00000000-0000-0000-0000-000000000000" } }));
  const noIdem = signRequest({ method: "POST", url, body, key, keyid, now, entityId });
  show("Idempotency-Key added after signing", verify({ headers: { ...noIdem, "Idempotency-Key": "demo-0002" } }));
  show("body changed after signing", verify({ body: '{"amount":"999.00"}' }));
  show("received 61 s after signing", verify({ now: now + 61 }));
  const short = signRequest({ method: "POST", url, body, key, keyid, now, entityId, expiresIn: 30 });
  show("expires=created+30, received 40 s later", verify({ headers: short, now: now + 40 }));
  show("keyid not registered", verify({ keys: {} }));
  show("from an IP not on the allowlist", verify({ clientIp: "198.51.100.9", ipAllowlist: ["203.0.113.7"] }));

  say("\n5. webhooks (Standard Webhooks, HMAC-SHA-256)");
  const secret = generateWebhookSecret();
  const ts = now;
  const whBody = '{"type":"transfer.updated","data":{"id":"tr_1","status":"settled"}}';
  const whHeaders = { "webhook-id": "msg_demo_1", "webhook-timestamp": String(ts), "webhook-signature": signWebhook("msg_demo_1", ts, whBody, secret) };
  const seen = new MemorySeenStore();
  const wh = (b: string, n: number) => {
    const r = verifyWebhook({ headers: whHeaders, body: b, secrets: secret, now: n, seen });
    return r.ok ? "OK" : r.code;
  };
  say(`  delivery                                     ${wh(whBody, now + 1)}`);
  say(`  same webhook-id delivered again              ${wh(whBody, now + 2)}`);
  say(`  body tampered                                ${wh(whBody.replace("settled", "failed"), now + 3)}`);
  say(`  arrives 301 s late                           ${wh(whBody, now + 301)}`);
  say("\nAll offline. Never tested against Meow's sandbox; unofficial.");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
