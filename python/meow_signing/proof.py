"""Signing-key registration proof.

Doc (https://developer.meow.com/guides/signed-requests.md), shell form of the message:
    printf '%s\\n%s\\n%s\\n%s' meow-signing-key-registration-v1 "$ENTITY_ID" pk_prod_2026 "$PUBLIC_KEY" > message.txt
Four fields joined with newlines, no newline at the end; the public key is base64 DER.
The proof is the base64 ML-DSA-65 signature over those bytes.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Union

from ._sf import strict_b64decode
from .keys import PrivateKey, PublicKey, load_private_key, load_public_key, public_key_b64, raw_sign, raw_verify

REGISTRATION_VERSION = "meow-signing-key-registration-v1"
# Use with fullmatch: in Python `$` also matches before a trailing newline.
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


@dataclass
class RegistrationProof:
    message: str
    public_key: str  # base64 DER SPKI
    proof: str  # base64 signature


def _check(entity_id: str, keyid: str) -> None:
    if not UUID_RE.fullmatch(entity_id):
        raise ValueError("entity_id must be a UUID")
    if not keyid or any(not 0x20 <= ord(c) <= 0x7E for c in keyid):
        raise ValueError("keyid must be non-empty printable ASCII")


def registration_message(entity_id: str, keyid: str, public_key: Union[PublicKey, PrivateKey, str, bytes]) -> str:
    _check(entity_id, keyid)
    pub_b64 = public_key_b64(load_public_key(public_key))
    return "\n".join([REGISTRATION_VERSION, entity_id, keyid, pub_b64])


def build_registration_proof(key: Union[PrivateKey, str, bytes], entity_id: str, keyid: str) -> RegistrationProof:
    priv = load_private_key(key)
    msg = registration_message(entity_id, keyid, priv)
    sig = raw_sign(priv, msg.encode())
    return RegistrationProof(msg, public_key_b64(priv), base64.b64encode(sig).decode())


def verify_registration_proof(public_key: Union[PublicKey, str, bytes], entity_id: str, keyid: str, proof_b64: str) -> bool:
    try:
        # Canonical base64 only, like the TypeScript twin: a proof string with non-zero padding
        # bits decodes to the same bytes but is not the string Meow was given.
        sig = strict_b64decode(proof_b64)
    except (binascii.Error, ValueError):
        return False
    pub = load_public_key(public_key)
    return raw_verify(pub, sig, registration_message(entity_id, keyid, pub).encode())
