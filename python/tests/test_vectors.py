"""Run every case in vectors/meow-vectors.json against the Python implementation."""

import base64
import json
import pathlib
import unittest

from meow_signing import (
    MemoryNonceStore,
    MemorySeenStore,
    content_digest,
    generate_private_key,
    load_private_key,
    private_key_to_pem,
    public_key_b64,
    registration_message,
    sign_request,
    sign_webhook,
    verify_registration_proof,
    verify_request,
    verify_webhook,
)
from meow_signing.keys import load_public_key, raw_verify
from meow_signing.signing import split_target

VECTORS = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "meow-vectors.json").read_text())
KEYS = {name: load_private_key(k["private_pem"]) for name, k in VECTORS["keys"].items()}
REGISTRY = {keyid: public_key_b64(KEYS[name]) for keyid, name in VECTORS["registry"].items()}


class Keys(unittest.TestCase):
    def test_keys_from_seed_match(self):
        for name, k in VECTORS["keys"].items():
            with self.subTest(name):
                key = generate_private_key(bytes.fromhex(k["seed_hex"]))
                self.assertEqual(private_key_to_pem(key), k["private_pem"])
                self.assertEqual(public_key_b64(key), k["public_b64_der"])


class Targets(unittest.TestCase):
    def test_targets(self):
        for c in VECTORS["targets"]["ok"]:
            with self.subTest(c["url"]):
                self.assertEqual(split_target(c["url"]), (c["path"], c["query"]))
        for u in VECTORS["targets"]["refused"]:
            with self.subTest(u):
                with self.assertRaises(ValueError):
                    split_target(u)

    def test_content_digest(self):
        for c in VECTORS["content_digest"]:
            with self.subTest(c["body"]):
                self.assertEqual(content_digest(c["body"], "sha-256"), c["sha-256"])
                self.assertEqual(content_digest(c["body"], "sha-512"), c["sha-512"])


class Signer(unittest.TestCase):
    def test_signer_cases(self):
        for c in VECTORS["signer"]:
            i = c["input"]
            with self.subTest(c["name"]):
                out = sign_request(
                    i["method"],
                    i["url"],
                    [tuple(p) for p in i["headers"]],
                    i["body"],
                    key=KEYS["k1"],
                    keyid=i["keyid"],
                    tag=i["tag"],
                    now=i["created"],
                    nonce=i["nonce"],
                    entity_id=i.get("entity_id"),
                    idempotency_key=i.get("idempotency_key"),
                    digest_alg=i.get("digest_alg", "sha-256"),
                    include_alg=i.get("include_alg", True),
                )
                sig = out.pop("Signature")
                self.assertEqual(out, c["expected"]["headers"])
                self.assertTrue(sig.startswith("sig1=:") and sig.endswith(":"))
                raw = base64.b64decode(sig[6:-1])
                # Our (randomized) signature verifies over the pinned base.
                self.assertTrue(raw_verify(KEYS["k1"].public_key(), raw, c["expected"]["signature_base"].encode()))


class Verify(unittest.TestCase):
    def test_verify_cases(self):
        for c in VECTORS["verify"]:
            store = MemoryNonceStore()
            for n, s in enumerate(c["steps"]):
                with self.subTest(f"{c['name']}[{n}]"):
                    r = verify_request(
                        s["method"],
                        s["url"],
                        [tuple(p) for p in s["headers"]],
                        s["body"],
                        keys=REGISTRY,
                        nonce_store=store,
                        tag=c["tag"],
                        now=s["now"],
                        client_ip=s.get("client_ip"),
                        ip_allowlist=s.get("ip_allowlist"),
                    )
                    got = {"ok": True} if r.ok else {"ok": False, "code": r.code, "status": r.status, "detail": r.detail}
                    self.assertEqual(got, s["expected"], r.message)


class Proofs(unittest.TestCase):
    def test_proofs(self):
        for c in VECTORS["registration_proof"]:
            with self.subTest(c["name"]):
                pub = public_key_b64(KEYS[c["key"]])
                self.assertEqual(registration_message(c["entity_id"], c["keyid"], pub), c["expected_message"])
                self.assertFalse(c["expected_message"].endswith("\n"))
                self.assertEqual(verify_registration_proof(load_public_key(pub), c["entity_id"], c["keyid"], c["proof"]), c["valid"])


class Webhooks(unittest.TestCase):
    def test_sign(self):
        for c in VECTORS["webhook_sign"]:
            with self.subTest(c["webhook_id"]):
                self.assertEqual(sign_webhook(c["webhook_id"], c["timestamp"], c["body"], c["secret"]), c["expected"])

    def test_verify(self):
        for c in VECTORS["webhook_verify"]:
            seen = MemorySeenStore()
            for n, s in enumerate(c["steps"]):
                with self.subTest(f"{c['name']}[{n}]"):
                    r = verify_webhook([tuple(p) for p in s["headers"]], s["body"], c["secrets"], now=s["now"], seen=seen)
                    got = {"ok": True} if r.ok else {"ok": False, "code": r.code}
                    self.assertEqual(got, s["expected"])


if __name__ == "__main__":
    unittest.main()
