// Verify (and, for tests, sign) Meow webhooks: Standard Webhooks, HMAC-SHA-256.
// Doc (https://developer.meow.com/guides/webhooks.md):
//   "Sign `f"{webhook-id}.{webhook-timestamp}.{body}"` with HMAC-SHA-256."
//   "The HMAC key is the **base64-decoded** body of your `whsec_<base64>` secret," "not the raw string."
//   "Reject anything more than 5 minutes off. That is the replay window."
//   webhook-signature: "One or more `v1,<base64-hmac>` entries, space-separated."
//   webhook-id: "Delivery ID. Same value on every retry." -> deduplicate on it.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { type HeadersIn, headerValue, normalizeHeaders, utf8 } from "./signing.js";

export const TOLERANCE = 300;
/** Doc: "Meow retries up to **10 times** over ~91 hours." Remember delivery ids a little longer. */
export const DEFAULT_RETENTION = 96 * 3600;

export type WebhookCode = "missing_headers" | "invalid_timestamp" | "timestamp_out_of_window" | "no_matching_signature" | "duplicate_delivery";

export interface WebhookResult {
  ok: boolean;
  code?: WebhookCode;
  detail?: string;
  webhookId?: string;
  timestamp?: number;
}

const TS_RE = /^[0-9]{1,15}$/;

function secretKey(secret: string): Buffer {
  if (!secret.startsWith("whsec_")) throw new Error("webhook secret must look like whsec_<base64>");
  const b = secret.slice("whsec_".length);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error("webhook secret is not valid base64 after whsec_");
  const key = Buffer.from(b, "base64");
  if (key.length === 0) throw new Error("webhook secret is empty");
  return key;
}

export function generateWebhookSecret(): string {
  return "whsec_" + randomBytes(32).toString("base64");
}

function toBytes(body: Uint8Array | string): Buffer {
  return Buffer.from(typeof body === "string" ? utf8(body) : body);
}

function mac(key: Buffer, id: string, ts: string, body: Buffer): string {
  return createHmac("sha256", key).update(Buffer.concat([utf8(`${id}.${ts}.`), body])).digest("base64");
}

export function signWebhook(webhookId: string, timestamp: number, body: Uint8Array | string, secret: string): string {
  return "v1," + mac(secretKey(secret), webhookId, String(Math.floor(timestamp)), toBytes(body));
}

export interface SeenStore {
  seenBefore(webhookId: string, now: number): boolean;
  remember(webhookId: string, now: number): void;
}

/**
 * In-process store. Expired ids are swept at most once per clock second. A shared store (Redis,
 * a database) should make seenBefore + remember one atomic step, or two concurrent copies of a
 * delivery can both get through.
 */
export class MemorySeenStore implements SeenStore {
  private ids = new Map<string, number>();
  private lastSweep = -Infinity;
  constructor(readonly retention = DEFAULT_RETENTION) {}
  get size(): number {
    return this.ids.size;
  }
  seenBefore(webhookId: string, now: number): boolean {
    if (now !== this.lastSweep) {
      for (const [k, t] of this.ids) if (t + this.retention <= now) this.ids.delete(k);
      this.lastSweep = now;
    }
    const t = this.ids.get(webhookId);
    return t !== undefined && t + this.retention > now;
  }
  remember(webhookId: string, now: number): void {
    this.ids.set(webhookId, now);
  }
}

export interface WebhookVerifyOptions {
  headers: HeadersIn;
  body: Uint8Array | string;
  secrets: string | string[];
  now?: number;
  tolerance?: number;
  seen?: SeenStore;
}

/** Order: headers -> timestamp -> window -> HMAC -> dedupe (recorded only once it verified). */
export function verifyWebhook(o: WebhookVerifyOptions): WebhookResult {
  const keys = (typeof o.secrets === "string" ? [o.secrets] : o.secrets).map(secretKey);
  if (keys.length === 0) throw new Error("at least one webhook secret is required");
  const now = o.now === undefined ? Math.floor(Date.now() / 1000) : Math.floor(o.now);
  const tolerance = o.tolerance ?? TOLERANCE;
  const h = normalizeHeaders(o.headers);
  const id = headerValue(h, "webhook-id");
  const ts = headerValue(h, "webhook-timestamp");
  const sig = headerValue(h, "webhook-signature");
  if (!id || !ts || !sig) return { ok: false, code: "missing_headers", detail: "webhook-id, webhook-timestamp and webhook-signature are required" };
  if (!TS_RE.test(ts)) return { ok: false, code: "invalid_timestamp", detail: "webhook-timestamp must be epoch seconds", webhookId: id };
  const t = Number(ts);
  if (Math.abs(now - t) > tolerance) {
    return { ok: false, code: "timestamp_out_of_window", detail: `timestamp ${t} is more than ${tolerance}s from now ${now}`, webhookId: id, timestamp: t };
  }
  const body = toBytes(o.body);
  const expected = keys.map((k) => Buffer.from(mac(k, id, ts, body)));
  let matched = false;
  for (const entry of sig.split(" ")) {
    const comma = entry.indexOf(",");
    if (comma < 0 || entry.slice(0, comma) !== "v1") continue;
    const value = Buffer.from(entry.slice(comma + 1));
    for (const exp of expected) if (value.length === exp.length && timingSafeEqual(value, exp)) matched = true;
  }
  if (!matched) return { ok: false, code: "no_matching_signature", detail: "no v1 signature matches", webhookId: id, timestamp: t };
  if (o.seen) {
    if (o.seen.seenBefore(id, now)) return { ok: false, code: "duplicate_delivery", detail: "webhook-id already processed", webhookId: id, timestamp: t };
    o.seen.remember(id, now);
  }
  return { ok: true, webhookId: id, timestamp: t };
}
