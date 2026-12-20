"""Helper for ts/test/crosscheck.test.ts: reads one JSON job on stdin, prints a JSON answer.

Jobs: {"op": "sign", ...sign_request kwargs}, {"op": "verify", ...}, {"op": "proof", ...},
{"op": "verify_proof", ...}, {"op": "sign_webhook", ...}, {"op": "verify_webhook", ...}.
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from meow_signing import (  # noqa: E402
    MemoryNonceStore,
    MemorySeenStore,
    build_registration_proof,
    sign_request,
    sign_webhook,
    verify_registration_proof,
    verify_request,
    verify_webhook,
)


def main() -> None:
    job = json.load(sys.stdin)
    op = job.pop("op")
    if op == "sign":
        out = sign_request(
            job["method"], job["url"], [tuple(p) for p in job.get("headers", [])], job.get("body", ""),
            key=job["key_pem"], keyid=job["keyid"], tag=job.get("tag", "meow-api-v1"), now=job["now"],
            nonce=job.get("nonce"), entity_id=job.get("entity_id"), idempotency_key=job.get("idempotency_key"),
        )
        print(json.dumps(out))
    elif op == "verify":
        # fresh_store: each request gets its own nonce store (used by the differential fuzz test).
        # Exceptions are reported per request, so the fuzz test can compare them too.
        store = MemoryNonceStore()
        results = []
        for req in job["requests"]:
            try:
                r = verify_request(
                    req["method"], req["url"], [tuple(p) for p in req["headers"]], req.get("body", ""),
                    keys=job["keys"], nonce_store=MemoryNonceStore() if job.get("fresh_store") else store,
                    tag=job.get("tag", "meow-api-v1"), now=req["now"],
                )
            except Exception as e:  # noqa: BLE001
                results.append({"error": type(e).__name__})
                continue
            results.append({"ok": r.ok, "code": r.code, "status": r.status, "detail": r.detail})
        print(json.dumps(results))
    elif op == "proof":
        p = build_registration_proof(job["key_pem"], job["entity_id"], job["keyid"])
        print(json.dumps({"message": p.message, "public_key": p.public_key, "proof": p.proof}))
    elif op == "verify_proof":
        print(json.dumps(verify_registration_proof(job["public_key"], job["entity_id"], job["keyid"], job["proof"])))
    elif op == "verify_proofs":
        out = []
        for c in job["cases"]:
            try:
                out.append(verify_registration_proof(c["public_key"], c["entity_id"], c["keyid"], c["proof"]))
            except Exception as e:  # noqa: BLE001
                out.append({"error": type(e).__name__})
        print(json.dumps(out))
    elif op == "sign_webhook":
        print(json.dumps(sign_webhook(job["webhook_id"], job["timestamp"], job["body"], job["secret"])))
    elif op == "verify_webhook":
        seen = MemorySeenStore()
        out = []
        for d in job["deliveries"]:
            try:
                r = verify_webhook(
                    [tuple(p) for p in d["headers"]], d["body"], job["secrets"], now=d["now"],
                    seen=MemorySeenStore() if job.get("fresh_store") else seen,
                )
            except Exception as e:  # noqa: BLE001
                out.append({"error": type(e).__name__})
                continue
            out.append({"ok": r.ok, "code": r.code})
        print(json.dumps(out))
    else:
        raise SystemExit(f"unknown op {op}")


if __name__ == "__main__":
    main()
