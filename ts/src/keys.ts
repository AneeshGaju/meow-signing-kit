// ML-DSA-65 keys for the TypeScript side (@noble/post-quantum).
// Private keys: PKCS#8 PEM. We write the seed-only form (same bytes pyca/cryptography emits);
// we read seed-only and seed+expandedKey forms. Public keys: base64 DER SubjectPublicKeyInfo.
import { randomBytes } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { b64, strictB64Decode } from "./sf.js";

export const PUBLIC_KEY_BYTES = 1952;
export const SECRET_KEY_BYTES = 4032;
export const SIGNATURE_BYTES = 3309;
const OID = Buffer.from("0609608648016503040312", "hex"); // id-ml-dsa-65, 2.16.840.1.101.3.4.3.18
const ALG_ID = Buffer.concat([Buffer.from("300b", "hex"), OID]);
export const SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

export interface PrivateKey {
  readonly kind: "ml-dsa-65-private";
  readonly seed: Uint8Array;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}
export interface PublicKey {
  readonly kind: "ml-dsa-65-public";
  readonly publicKey: Uint8Array;
}

export function generatePrivateKey(seed?: Uint8Array): PrivateKey {
  const s = seed ?? new Uint8Array(randomBytes(32));
  if (s.length !== 32) throw new Error("ML-DSA-65 seed must be 32 bytes");
  const k = ml_dsa65.keygen(s);
  return { kind: "ml-dsa-65-private", seed: Uint8Array.from(s), secretKey: k.secretKey, publicKey: k.publicKey };
}

function pem(label: string, der: Uint8Array): string {
  const body = b64(der).replace(/(.{64})/g, "$1\n").replace(/\n$/, "");
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

function unpem(text: string, label: string): Uint8Array {
  const m = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`).exec(text);
  if (!m) throw new Error(`no ${label} PEM block`);
  return strictB64Decode(m[1]!.replace(/\s+/g, ""));
}

// Minimal DER reader: returns [tag, contentStart, contentEnd].
function tlv(buf: Uint8Array, at: number): [number, number, number] {
  if (at + 2 > buf.length) throw new Error("truncated DER");
  const tag = buf[at]!;
  let len = buf[at + 1]!;
  let p = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 3 || p + n > buf.length) throw new Error("bad DER length");
    len = 0;
    for (let j = 0; j < n; j++) len = (len << 8) | buf[p + j]!;
    p += n;
  }
  if (p + len > buf.length) throw new Error("truncated DER");
  return [tag, p, p + len];
}

function eq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export function privateKeyToPem(key: PrivateKey): string {
  // OneAsymmetricKey v0 { version 0, AlgorithmIdentifier, OCTET STRING { [0] IMPLICIT seed } }
  const inner = Buffer.concat([Buffer.from([0x80, 0x20]), key.seed]);
  const octet = Buffer.concat([Buffer.from([0x04, inner.length]), inner]);
  const body = Buffer.concat([Buffer.from("020100", "hex"), ALG_ID, octet]);
  return pem("PRIVATE KEY", Buffer.concat([Buffer.from([0x30, body.length]), body]));
}

export function loadPrivateKey(input: string | Uint8Array | PrivateKey): PrivateKey {
  if (typeof input === "object" && "kind" in input) return input;
  const der = typeof input === "string" ? unpem(input, "PRIVATE KEY") : input;
  const [t0, s0, e0] = tlv(der, 0);
  if (t0 !== 0x30 || e0 !== der.length) throw new Error("not a PKCS#8 key");
  const [tv, sv, ev] = tlv(der, s0);
  if (tv !== 0x02 || ev - sv !== 1 || der[sv] !== 0) throw new Error("unsupported PKCS#8 version");
  const [ta, sa, ea] = tlv(der, ev);
  if (ta !== 0x30 || !eq(der.subarray(sa, ea), OID)) throw new Error("not an ML-DSA-65 private key");
  const [to, so, eo] = tlv(der, ea);
  if (to !== 0x04 || eo !== e0) throw new Error("unsupported PKCS#8 layout");
  const inner = der.subarray(so, eo);
  const [ti, si, ei] = tlv(inner, 0);
  if (ei !== inner.length) throw new Error("bad ML-DSA private key");
  if (ti === 0x80) {
    if (ei - si !== 32) throw new Error("bad ML-DSA seed");
    return generatePrivateKey(inner.subarray(si, ei));
  }
  if (ti === 0x30) {
    // both { seed OCTET STRING (32), expandedKey OCTET STRING (4032) }
    const [t1, s1, e1] = tlv(inner, si);
    const [t2, s2, e2] = tlv(inner, e1);
    if (t1 !== 0x04 || e1 - s1 !== 32 || t2 !== 0x04 || e2 !== ei) throw new Error("bad ML-DSA private key");
    const k = generatePrivateKey(inner.subarray(s1, e1));
    if (!eq(k.secretKey, inner.subarray(s2, e2))) throw new Error("ML-DSA seed and expanded key disagree");
    return k;
  }
  throw new Error("expanded-only ML-DSA private keys are not supported; use the seed form");
}

export function publicKeyDer(key: PrivateKey | PublicKey): Uint8Array {
  return new Uint8Array(Buffer.concat([SPKI_PREFIX, key.publicKey]));
}

export function publicKeyB64(key: PrivateKey | PublicKey): string {
  return b64(publicKeyDer(key));
}

export function publicKeyPem(key: PrivateKey | PublicKey): string {
  return pem("PUBLIC KEY", publicKeyDer(key));
}

/** Accepts a key object, PEM text, base64 DER SPKI text, DER bytes or raw 1952-byte keys. */
export function loadPublicKey(input: string | Uint8Array | PublicKey | PrivateKey): PublicKey {
  if (typeof input === "object" && "kind" in input) return { kind: "ml-dsa-65-public", publicKey: input.publicKey };
  let bytes: Uint8Array;
  if (typeof input === "string") {
    const t = input.trim();
    bytes = t.startsWith("-----BEGIN") ? unpem(t, "PUBLIC KEY") : strictB64Decode(t);
  } else bytes = input;
  if (bytes.length === PUBLIC_KEY_BYTES) return { kind: "ml-dsa-65-public", publicKey: Uint8Array.from(bytes) };
  if (bytes.length === SPKI_PREFIX.length + PUBLIC_KEY_BYTES && eq(bytes.subarray(0, SPKI_PREFIX.length), SPKI_PREFIX)) {
    return { kind: "ml-dsa-65-public", publicKey: Uint8Array.from(bytes.subarray(SPKI_PREFIX.length)) };
  }
  throw new Error("not an ML-DSA-65 public key (expected SPKI DER, PEM or 1952 raw bytes)");
}

/**
 * Pure ML-DSA-65 (FIPS 204), empty context. Hedged (randomized) by default, like pyca;
 * `deterministic: true` exists only so the vector generator produces a stable file.
 */
export function rawSign(key: PrivateKey, message: Uint8Array, opts: { deterministic?: boolean } = {}): Uint8Array {
  return ml_dsa65.sign(message, key.secretKey, opts.deterministic ? { extraEntropy: false } : {});
}

export function rawVerify(key: PublicKey, signature: Uint8Array, message: Uint8Array): boolean {
  if (signature.length !== SIGNATURE_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, message, key.publicKey);
  } catch {
    return false;
  }
}
