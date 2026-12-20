import base64
import contextlib
import io
import os
import re
import stat
import tempfile
import unittest

from meow_signing import (
    REASONS,
    MemoryNonceStore,
    MemorySeenStore,
    build_registration_proof,
    generate_private_key,
    generate_webhook_secret,
    load_private_key,
    load_public_key,
    private_key_to_pem,
    public_key_b64,
    public_key_pem,
    registration_message,
    sign_request,
    sign_webhook,
    verify_registration_proof,
    verify_request,
    verify_webhook,
)
from meow_signing import _sf
from meow_signing.cli import main as cli
from meow_signing.keys import raw_sign, raw_verify

NOW = 1767225600
KEY = generate_private_key(bytes([9]) * 32)
KEYS = {"pk_t": public_key_b64(KEY)}
ENTITY = "123e4567-e89b-12d3-a456-426614174000"


class KeysTest(unittest.TestCase):
    def test_round_trip_and_public_forms(self):
        pem = private_key_to_pem(KEY)
        self.assertTrue(pem.startswith("-----BEGIN PRIVATE KEY-----\n"))
        raw = KEY.public_key().public_bytes_raw()
        self.assertEqual(load_private_key(pem).public_key().public_bytes_raw(), raw)
        for form in (public_key_b64(KEY), public_key_pem(KEY), raw):
            self.assertEqual(load_public_key(form).public_bytes_raw(), raw)

    def test_refusals(self):
        with self.assertRaises(ValueError):
            generate_private_key(b"x" * 31)
        with self.assertRaises(ValueError):
            load_public_key("AAAA")
        ed = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBn7zLGJ0rMa7O/2xSMIxkAjgTQ5zWeE4ec8JHxJ3d1b\n-----END PRIVATE KEY-----\n"
        with self.assertRaisesRegex(ValueError, "ML-DSA-65"):
            load_private_key(ed)

    def test_signing_is_hedged(self):
        a, b = raw_sign(KEY, b"same"), raw_sign(KEY, b"same")
        self.assertNotEqual(a, b)
        self.assertTrue(raw_verify(KEY.public_key(), a, b"same") and raw_verify(KEY.public_key(), b, b"same"))


class SignTest(unittest.TestCase):
    base = dict(key=KEY, keyid="pk_t", now=NOW)

    def test_input_checks(self):
        cases = [
            dict(tag="meow-api-v2"),
            dict(nonce="short"),
            dict(keyid="a\nb"),
            dict(expires_in=301),
        ]
        for extra in cases:
            with self.subTest(extra), self.assertRaises(ValueError):
                sign_request("POST", "https://h.example/v1/x", None, "{}", **{**self.base, **extra})
        with self.assertRaises(ValueError):
            sign_request("POST", "h.example/v1", None, "{}", **self.base)
        with self.assertRaises(ValueError):
            sign_request("POST", "/v1/x", {"Content-Digest": "sha-256=:AAAA:"}, "{}", **self.base)
        with self.assertRaises(ValueError):
            sign_request("POST", "/v1/x", {"x-entity-id": "a"}, "{}", entity_id="b", **self.base)
        for extra in (dict(idempotency_key="a\nb"), dict(idempotency_key="caf\u00e9"), dict(entity_id="a\rb")):
            with self.subTest(extra), self.assertRaisesRegex(ValueError, "visible ASCII"):
                sign_request("POST", "/v1/x", None, "{}", **{**self.base, **extra})
        with self.assertRaisesRegex(ValueError, "token"):
            sign_request("GE T", "/v1/x", **self.base)
        with self.assertRaisesRegex(ValueError, "token"):
            sign_request("po\u017ft", "/v1/x", **self.base)
        with self.assertRaises(ValueError):
            sign_request("POST", "/v1/x", None, "{}", **{**self.base, "nonce": "a" * 16 + "\n"})

    def test_default_nonce(self):
        a = sign_request("GET", "/v1/x", **self.base)["Signature-Input"]
        b = sign_request("GET", "/v1/x", **self.base)["Signature-Input"]
        self.assertRegex(re.search(r'nonce="([^"]+)"', a).group(1), r"^[A-Za-z0-9_-]{32}$")
        self.assertNotEqual(a, b)

    def test_covers_caller_headers(self):
        out = sign_request("POST", "/v1/x", {"X-Entity-Id": ENTITY, "idempotency-key": "k1"}, "{}", **self.base)
        self.assertIn('("@method" "@path" "@query" "content-digest" "x-entity-id" "idempotency-key")', out["Signature-Input"])
        self.assertNotIn("x-entity-id", out)


class VerifyTest(unittest.TestCase):
    def test_reason_table(self):
        self.assertEqual(len(REASONS), 11)
        r = verify_request("GET", "/v1/x", {}, None, keys=KEYS, nonce_store=MemoryNonceStore(), now=NOW)
        self.assertEqual((r.ok, r.code, r.status, r.reason), (False, "not_signed", 403, "Not signed"))

    def test_key_callable(self):
        out = sign_request("GET", "/v1/x", key=KEY, keyid="pk_t", now=NOW)
        r = verify_request("GET", "/v1/x", out, None, keys=lambda k: KEY if k == "pk_t" else None, nonce_store=MemoryNonceStore(), now=NOW)
        self.assertTrue(r.ok)
        self.assertEqual(r.covered, ["@method", "@path", "@query"])

    def test_nonce_store_expiry(self):
        s = MemoryNonceStore()
        self.assertTrue(s.check_and_spend("k", "n", NOW + 10, NOW))
        self.assertFalse(s.check_and_spend("k", "n", NOW + 10, NOW + 5))
        self.assertTrue(s.check_and_spend("k", "n", NOW + 20, NOW + 10))

    def test_request_form_is_refused_not_raised(self):
        out = sign_request("POST", "/v1/x", None, "{}", key=KEY, keyid="pk_t", now=NOW, entity_id=ENTITY)
        v = lambda **o: verify_request(**{"method": "POST", "url": "/v1/x", "headers": out, "body": "{}", "keys": KEYS, "nonce_store": MemoryNonceStore(), "now": NOW, **o})  # noqa: E731
        self.assertEqual((v(url="/v1/caf\u00e9").code, v(url="/v1/caf\u00e9").detail), ("signature_unreadable", "request_target"))
        self.assertEqual(v(method="PO ST").detail, "request_method")
        self.assertEqual(v(method="post").code, "signature_mismatch")  # RFC 9421 2.2.1: no case change
        for bad in (ENTITY + "\n\"@path\": /v1/y", "caf\u00e9", "a\x00b"):
            with self.subTest(bad):
                r = v(headers={**out, "x-entity-id": bad})
                self.assertEqual((r.code, r.detail), ("signature_unreadable", "header_value"))
        self.assertTrue(v().ok)

    def test_header_names_lowercased_as_ascii_only(self):
        out = sign_request("POST", "/v1/x", None, "{}", key=KEY, keyid="pk_t", now=NOW, idempotency_key="k1")
        out["idempotency-\u212aey"] = out.pop("Idempotency-Key")  # Kelvin sign; str.lower() gives "k"
        r = verify_request("POST", "/v1/x", out, "{}", keys=KEYS, nonce_store=MemoryNonceStore(), now=NOW)
        self.assertEqual((r.code, r.detail), ("signature_unreadable", "covered_header_absent"))

    def test_headers_mapping_with_list_values(self):
        out = sign_request("GET", "/v1/x", {"x-entity-id": ENTITY}, None, key=KEY, keyid="pk_t", now=NOW)
        headers = {k: [v] for k, v in out.items()}
        headers["x-entity-id"] = [ENTITY]
        self.assertTrue(verify_request("GET", "/v1/x", headers, None, keys=KEYS, nonce_store=MemoryNonceStore(), now=NOW).ok)

    def test_long_component_list_is_cheap_and_refused(self):
        out = sign_request("GET", "/v1/x", key=KEY, keyid="pk_t", now=NOW)
        si = out["Signature-Input"].replace('("@method"', "(" + " ".join(f'"x{i}"' for i in range(20000)) + ' "@method"')
        r = verify_request("GET", "/v1/x", {**out, "Signature-Input": si}, None, keys=KEYS, nonce_store=MemoryNonceStore(), now=NOW)
        self.assertEqual((r.detail, r.covered), ("unsupported_component", []))

    def test_nonce_store_sweeps_expired_entries(self):
        s = MemoryNonceStore()
        for i in range(100):
            s.check_and_spend("k", f"n{i}", NOW + 10, NOW)
        self.assertEqual(len(s), 100)
        self.assertTrue(s.check_and_spend("k", "other", NOW + 30, NOW + 10))
        self.assertEqual(len(s), 1)

    def test_allowlist_without_ip(self):
        out = sign_request("GET", "/v1/x", key=KEY, keyid="pk_t", now=NOW)
        r = verify_request("GET", "/v1/x", out, None, keys=KEYS, nonce_store=MemoryNonceStore(), now=NOW, ip_allowlist=["1.2.3.4"])
        self.assertEqual(r.code, "ip_not_allowed")


class SFTest(unittest.TestCase):
    def test_parse_and_refuse(self):
        self.assertEqual(len(_sf.parse_dictionary('a=("x" "y");p=1;q="s", b=:AAAA:')), 2)
        for bad in ["", "a=1,", "A=1", "a=1.5", 'a="\u00e9"', "a=:AAA:", "a=1;p;p", "a=(1"]:
            with self.subTest(bad), self.assertRaises(_sf.SFError):
                _sf.parse_dictionary(bad)


class ProofTest(unittest.TestCase):
    def test_proof(self):
        p = build_registration_proof(KEY, ENTITY, "pk_t")
        self.assertEqual(p.message.split("\n"), ["meow-signing-key-registration-v1", ENTITY, "pk_t", public_key_b64(KEY)])
        self.assertTrue(verify_registration_proof(p.public_key, ENTITY, "pk_t", p.proof))
        self.assertFalse(verify_registration_proof(p.public_key, ENTITY, "pk_t", "%%%"))
        with self.assertRaisesRegex(ValueError, "UUID"):
            registration_message("not-a-uuid", "pk_t", KEY)
        # Python's `$` matches before a trailing newline; the check must not.
        with self.assertRaisesRegex(ValueError, "UUID"):
            registration_message(ENTITY + "\n", "pk_t", KEY)

    def test_base64_must_be_canonical(self):
        raw = KEY.public_key().public_bytes_raw()  # 1952 bytes: one "=" of padding, two spare bits
        b = base64.b64encode(raw).decode()
        loose = b[:-2] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".index(b[-2]) ^ 1)] + "="
        self.assertNotEqual(loose, b)
        self.assertEqual(base64.b64decode(loose), raw)
        self.assertEqual(load_public_key(b).public_bytes_raw(), raw)
        with self.assertRaises(ValueError):
            load_public_key(loose)


class WebhookTest(unittest.TestCase):
    def test_secret_format(self):
        self.assertRegex(generate_webhook_secret(), r"^whsec_[A-Za-z0-9+/]{43}=$")
        with self.assertRaisesRegex(ValueError, "whsec_"):
            sign_webhook("m", NOW, "", "abc")
        with self.assertRaisesRegex(ValueError, "base64"):
            sign_webhook("m", NOW, "", "whsec_***")

    def test_seen_store_retention(self):
        s = MemorySeenStore(100)
        s.remember("a", NOW)
        self.assertTrue(s.seen_before("a", NOW + 99))
        self.assertFalse(s.seen_before("a", NOW + 100))

    def test_timestamp_with_trailing_newline_is_refused(self):
        secret = generate_webhook_secret()
        h = {"webhook-id": "m", "webhook-timestamp": f"{NOW}\n", "webhook-signature": sign_webhook("m", NOW, "{}", secret)}
        self.assertEqual(verify_webhook(h, "{}", secret, now=NOW).code, "invalid_timestamp")

    def test_seen_store_sweeps_expired_ids(self):
        s = MemorySeenStore(100)
        for i in range(50):
            s.remember(f"m{i}", NOW)
        self.assertFalse(s.seen_before("x", NOW + 100))
        self.assertEqual(len(s), 0)

    def test_extra_spaces(self):
        secret = generate_webhook_secret()
        h = {"webhook-id": "m", "webhook-timestamp": str(NOW), "webhook-signature": "v1,AAAA  " + sign_webhook("m", NOW, "{}", secret)}
        self.assertTrue(verify_webhook(h, "{}", secret, now=NOW).ok)


class CliTest(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli(args)
        return code, out.getvalue().splitlines()

    def test_keygen_proof_request(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "k.pem")
            code, out = self.run_cli(["keygen", "--out", f])
            self.assertEqual(code, 0)
            self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o600)
            with open(f) as fh:
                key = load_private_key(fh.read())
            self.assertEqual(out[0], public_key_b64(key))
            self.assertEqual(self.run_cli(["keygen", "--out", f])[0], 1)

            code, out = self.run_cli(["proof", "--key", f, "--entity-id", ENTITY, "--key-id", "pk_t"])
            self.assertTrue(verify_registration_proof(key, ENTITY, "pk_t", out[0]))

            code, out = self.run_cli(["request", "--key", f, "--key-id", "pk_t", "-X", "POST", "--data", "{}", "--entity-id", ENTITY, "https://h.example/v1/x"])
            headers = [tuple(line.split(": ", 1)) for line in out]
            self.assertEqual([n for n, _ in headers], ["Content-Digest", "x-entity-id", "Signature-Input", "Signature"])
            r = verify_request("POST", "https://h.example/v1/x", headers, "{}", keys={"pk_t": key}, nonce_store=MemoryNonceStore())
            self.assertTrue(r.ok, r.message)
            code, out = self.run_cli(["request", "--key", f, "--key-id", "pk_t", "--sandbox", "/v1/x"])
            self.assertIn('tag="meow-sandbox-api-v1"', "\n".join(out))


if __name__ == "__main__":
    unittest.main()
