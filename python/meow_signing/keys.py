"""ML-DSA-65 key handling (pyca/cryptography).

Private keys are PKCS#8 PEM. We write the seed-only form (what pyca emits).
Public keys travel as base64 DER SubjectPublicKeyInfo, which is what Meow's
registration message asks for ("use the base64 DER public key, not PEM").
"""

from __future__ import annotations

import base64
import os
from typing import Union

from cryptography.hazmat.primitives import serialization

from ._sf import strict_b64decode
from cryptography.hazmat.primitives.asymmetric import mldsa

PrivateKey = mldsa.MLDSA65PrivateKey
PublicKey = mldsa.MLDSA65PublicKey

PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
# DER prefix of SubjectPublicKeyInfo for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18).
SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")


def generate_private_key(seed: bytes | None = None) -> PrivateKey:
    """New key. A 32-byte seed makes it reproducible (FIPS 204 KeyGen from xi)."""
    if seed is None:
        seed = os.urandom(32)
    if len(seed) != 32:
        raise ValueError("ML-DSA-65 seed must be 32 bytes")
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)


def private_key_to_pem(key: PrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def load_private_key(data: Union[str, bytes, PrivateKey]) -> PrivateKey:
    if isinstance(data, mldsa.MLDSA65PrivateKey):
        return data
    if isinstance(data, str):
        data = data.encode()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, mldsa.MLDSA65PrivateKey):
        raise ValueError("PEM is not an ML-DSA-65 private key")
    return key


def public_key_der(key: Union[PrivateKey, PublicKey]) -> bytes:
    pub = key.public_key() if isinstance(key, mldsa.MLDSA65PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_b64(key: Union[PrivateKey, PublicKey]) -> str:
    """Base64 of the DER SubjectPublicKeyInfo (what goes in the registration message)."""
    return base64.b64encode(public_key_der(key)).decode()


def public_key_pem(key: Union[PrivateKey, PublicKey]) -> str:
    pub = key.public_key() if isinstance(key, mldsa.MLDSA65PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_public_key(data: Union[str, bytes, PublicKey, PrivateKey]) -> PublicKey:
    """Accepts a key object, PEM text, base64 DER SPKI text, DER bytes or raw 1952-byte keys."""
    if isinstance(data, mldsa.MLDSA65PublicKey):
        return data
    if isinstance(data, mldsa.MLDSA65PrivateKey):
        return data.public_key()
    if isinstance(data, str):
        text = data.strip()
        if text.startswith("-----BEGIN"):
            key = serialization.load_pem_public_key(text.encode())
            if not isinstance(key, mldsa.MLDSA65PublicKey):
                raise ValueError("PEM is not an ML-DSA-65 public key")
            return key
        data = strict_b64decode(text)
    if len(data) == PUBLIC_KEY_BYTES:
        return mldsa.MLDSA65PublicKey.from_public_bytes(data)
    if len(data) == len(SPKI_PREFIX) + PUBLIC_KEY_BYTES and data.startswith(SPKI_PREFIX):
        return mldsa.MLDSA65PublicKey.from_public_bytes(data[len(SPKI_PREFIX) :])
    raise ValueError("not an ML-DSA-65 public key (expected SPKI DER, PEM or 1952 raw bytes)")


def raw_sign(key: PrivateKey, message: bytes) -> bytes:
    """Pure ML-DSA-65 (FIPS 204 Algorithm 2), empty context. pyca signs hedged (randomized)."""
    return key.sign(message)


def raw_verify(key: PublicKey, signature: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(signature, message)
        return True
    except InvalidSignature:
        return False
