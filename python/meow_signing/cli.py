"""Offline CLI mirroring the documented `meow sign keygen / proof / request` commands.

    python -m meow_signing keygen [--out meow_signing.pem] [--force]
    python -m meow_signing proof --key meow_signing.pem --entity-id <uuid> --key-id pk_prod_2026
    python -m meow_signing request --key meow_signing.pem --key-id pk_prod_2026 [-X POST]
        [--data BODY | --data-file PATH] [--entity-id ID] [--idempotency-key KEY] [--sandbox] URL

`request` prints "Name: value" lines, so it pipes into `curl -H @-` like the doc's example.
Nothing here talks to the network.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional, Sequence

from .keys import generate_private_key, load_private_key, private_key_to_pem, public_key_b64
from .proof import build_registration_proof
from .signing import LIVE_TAG, SANDBOX_TAG, sign_request


def _keygen(a: argparse.Namespace) -> int:
    if os.path.exists(a.out) and not a.force:
        print(f"{a.out} exists; pass --force to overwrite", file=sys.stderr)
        return 1
    key = generate_private_key()
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(private_key_to_pem(key))
    os.chmod(a.out, 0o600)
    print(f"Private key written to {a.out} (mode 600). Keep it secret.", file=sys.stderr)
    print("Public key (base64 DER, paste into the dashboard):", file=sys.stderr)
    print(public_key_b64(key))
    return 0


def _read_key(path: str):
    with open(path, "rb") as f:
        return load_private_key(f.read())


def _proof(a: argparse.Namespace) -> int:
    p = build_registration_proof(_read_key(a.key), a.entity_id, a.key_id)
    print(p.proof)
    return 0


def _request(a: argparse.Namespace) -> int:
    body: Optional[bytes] = None
    if a.data is not None:
        body = a.data.encode()
    elif a.data_file is not None:
        with open(a.data_file, "rb") as f:
            body = f.read()
    headers = sign_request(
        a.method,
        a.url,
        body=body,
        key=_read_key(a.key),
        keyid=a.key_id,
        tag=SANDBOX_TAG if a.sandbox else LIVE_TAG,
        entity_id=a.entity_id,
        idempotency_key=a.idempotency_key,
    )
    for k, v in headers.items():
        print(f"{k}: {v}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="meow-sign", description="Offline Meow request signing (unofficial)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="write a new ML-DSA-65 private key (PEM) and print the public key")
    k.add_argument("--out", default="meow_signing.pem")
    k.add_argument("--force", action="store_true")
    k.set_defaults(fn=_keygen)
    p = sub.add_parser("proof", help="print the base64 registration proof")
    p.add_argument("--key", required=True)
    p.add_argument("--entity-id", required=True)
    p.add_argument("--key-id", required=True)
    p.set_defaults(fn=_proof)
    r = sub.add_parser("request", help="print signature headers for a request")
    r.add_argument("--key", required=True)
    r.add_argument("--key-id", required=True)
    r.add_argument("-X", "--method", default="GET")
    g = r.add_mutually_exclusive_group()
    g.add_argument("--data")
    g.add_argument("--data-file")
    r.add_argument("--entity-id")
    r.add_argument("--idempotency-key")
    r.add_argument("--sandbox", action="store_true", help="tag meow-sandbox-api-v1")
    r.add_argument("url")
    r.set_defaults(fn=_request)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
