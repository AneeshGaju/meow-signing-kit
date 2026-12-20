// Signing-key registration proof.
// Doc (https://developer.meow.com/guides/signed-requests.md), shell form of the message:
//   printf '%s\n%s\n%s\n%s' meow-signing-key-registration-v1 "$ENTITY_ID" pk_prod_2026 "$PUBLIC_KEY" > message.txt
// Four fields joined with newlines, no newline at the end; the public key is base64 DER.
import { type PrivateKey, type PublicKey, loadPrivateKey, loadPublicKey, publicKeyB64, rawSign, rawVerify } from "./keys.js";
import { b64, strictB64Decode } from "./sf.js";

export const REGISTRATION_VERSION = "meow-signing-key-registration-v1";
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export interface RegistrationProof {
  message: string;
  publicKey: string; // base64 DER SPKI
  proof: string; // base64 signature
}

function check(entityId: string, keyid: string): void {
  if (!UUID_RE.test(entityId)) throw new Error("entityId must be a UUID");
  if (!keyid || [...keyid].some((c) => c.codePointAt(0)! < 0x20 || c.codePointAt(0)! > 0x7e)) throw new Error("keyid must be non-empty printable ASCII");
}

export function registrationMessage(entityId: string, keyid: string, publicKey: PublicKey | PrivateKey | string | Uint8Array): string {
  check(entityId, keyid);
  return [REGISTRATION_VERSION, entityId, keyid, publicKeyB64(loadPublicKey(publicKey))].join("\n");
}

export function buildRegistrationProof(key: PrivateKey | string | Uint8Array, entityId: string, keyid: string, opts: { deterministic?: boolean } = {}): RegistrationProof {
  const priv = loadPrivateKey(key);
  const message = registrationMessage(entityId, keyid, priv);
  const sig = rawSign(priv, new TextEncoder().encode(message), opts);
  return { message, publicKey: publicKeyB64(priv), proof: b64(sig) };
}

export function verifyRegistrationProof(publicKey: PublicKey | PrivateKey | string | Uint8Array, entityId: string, keyid: string, proofB64: string): boolean {
  let sig: Uint8Array;
  try {
    sig = strictB64Decode(proofB64);
  } catch {
    return false;
  }
  const pub = loadPublicKey(publicKey);
  return rawVerify(pub, sig, new TextEncoder().encode(registrationMessage(entityId, keyid, pub)));
}
