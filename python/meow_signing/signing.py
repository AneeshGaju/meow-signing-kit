"""Sign and verify Meow API requests: RFC 9421 HTTP Message Signatures with ML-DSA-65.

Source: https://developer.meow.com/guides/signed-requests.md (read 2026-12-20).
The TypeScript twin is ts/src/signing.ts; vectors/meow-vectors.json pins both.

Doc rules implemented here (quoted from the "What Meow checks" table):
  "Exactly one signature has `tag="meow-api-v1"`, or `tag="meow-sandbox-api-v1"` in sandbox."
  "`@method`, `@path` and `@query` always."
  "`content-digest` on `POST`, `PUT`, `PATCH` and `DELETE`, and whenever you send it."
  "`x-entity-id` and `idempotency-key` whenever you send them."
  "`Content-Digest` uses `sha-256` or `sha-512` and matches the body."
  "`created` is within 60 seconds of Meow's clock, so send each request within a minute of signing it."
  "`expires` is later than now and at most 300 seconds after `created`."
  "Each `nonce` (16 to 128 of `A-Z`, `a-z`, `0-9` and `-_.~+/=`) works once per signing key."
  "`keyid` names a signing key registered on this API key."
  "`alg`, when sent, is `ml-dsa-65`."
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Optional, Protocol, Union

from . import _sf
from .keys import (
    SIGNATURE_BYTES,
    PrivateKey,
    PublicKey,
    load_private_key,
    load_public_key,
    raw_sign,
    raw_verify,
)

LIVE_TAG = "meow-api-v1"
SANDBOX_TAG = "meow-sandbox-api-v1"
TAGS = (LIVE_TAG, SANDBOX_TAG)
ALG = "ml-dsa-65"
LABEL = "sig1"
MAX_SKEW = 60
MAX_VALIDITY = 300
BODY_METHODS = ("POST", "PUT", "PATCH", "DELETE")
# The doc's Python helper adds components in this order; we sign in it and verify against it.
COMPONENT_ORDER = ("@method", "@path", "@query", "content-digest", "x-entity-id", "idempotency-key")
# The doc's Python helper emits params in this order (alg is optional on the wire).
PARAM_ORDER = ("created", "expires", "nonce", "keyid", "alg", "tag")
REQUIRED_PARAMS = ("created", "expires", "nonce", "keyid", "tag")
# Use with fullmatch: in Python `$` also matches before a trailing newline.
NONCE_RE = re.compile(r"[A-Za-z0-9\-_.~+/=]{16,128}")
# RFC 9110 token: what an HTTP method may consist of.
METHOD_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Covered header values must be visible ASCII, space or tab. Control characters (CR, LF, NUL) are
# not valid in HTTP field values and would add lines to the signature base; non-ASCII has no single
# byte form (servers decode header bytes differently), so it is refused rather than guessed at.
FIELD_VALUE_RE = re.compile(r"[\t\x20-\x7e]*")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
DIGEST_ALGS = {"sha-256": hashlib.sha256, "sha-512": hashlib.sha512}

# ---- refusal codes -------------------------------------------------------------------
# Stable codes. `reason` is the doc's wording from its refusal-reason table (the reasons its
# dashboard shows under "Recent refused requests").
NOT_SIGNED = "not_signed"
SIGNATURE_UNREADABLE = "signature_unreadable"
TAG_MISSING_OR_WRONG = "tag_missing_or_wrong"
COMPONENT_MISSING = "component_missing"
CREATED_OUT_OF_WINDOW = "created_out_of_window"
SIGNATURE_EXPIRED = "signature_expired"
KEY_NOT_RECOGNIZED = "key_not_recognized"
SIGNATURE_MISMATCH = "signature_mismatch"
NONCE_REUSED = "nonce_reused"
IP_NOT_ALLOWED = "ip_not_allowed"
CONTENT_DIGEST_MISMATCH = "content_digest_mismatch"

REASONS = {
    NOT_SIGNED: (403, "Not signed"),
    SIGNATURE_UNREADABLE: (403, "Signature couldn't be read"),
    TAG_MISSING_OR_WRONG: (403, "Missing or wrong tag"),
    COMPONENT_MISSING: (403, "Signature leaves something out"),
    CREATED_OUT_OF_WINDOW: (403, "Signed too early or too late"),
    SIGNATURE_EXPIRED: (403, "Signature expired"),
    KEY_NOT_RECOGNIZED: (403, "Signing key not recognized"),
    SIGNATURE_MISMATCH: (403, "Signature doesn't match"),
    NONCE_REUSED: (403, "Sent twice"),
    IP_NOT_ALLOWED: (403, "IP address not allowed"),
    # Not in the doc's table: "A body that doesn't match its `Content-Digest` gets
    # `401 Unauthorized` with a message."
    CONTENT_DIGEST_MISMATCH: (401, "Body doesn't match its Content-Digest"),
}


@dataclass
class VerifyResult:
    ok: bool
    code: Optional[str] = None
    status: Optional[int] = None
    reason: Optional[str] = None
    detail: Optional[str] = None
    message: str = ""
    keyid: Optional[str] = None
    nonce: Optional[str] = None
    created: Optional[int] = None
    expires: Optional[int] = None
    covered: list[str] = field(default_factory=list)
    signature_base: Optional[str] = None

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.ok


def _refuse(code: str, detail: str, message: str, **kw) -> VerifyResult:
    status, reason = REASONS[code]
    return VerifyResult(False, code, status, reason, detail, message, **kw)


# ---- request model ----------------------------------------------------------------------

HeadersIn = Union[Mapping[str, Union[str, list[str]]], Iterable[tuple[str, str]], None]
_ABS_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*")


def normalize_headers(headers: HeadersIn) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if headers is None:
        return out
    pairs = headers.items() if isinstance(headers, Mapping) else headers
    for name, value in pairs:
        if value is None:
            continue
        # Header names are ASCII tokens; lowercase ASCII only, so that e.g. the Kelvin sign
        # (U+212A, which str.lower() maps to "k") can't make a header pass for idempotency-key.
        values = list(value) if isinstance(value, (list, tuple)) else [value]
        out.setdefault(name.translate(_ASCII_LOWER), []).extend(values)
    return out


def header_value(h: dict[str, list[str]], name: str) -> Optional[str]:
    """RFC 9421 section 2.1: strip each field line, join multiple lines with ", "."""
    vals = h.get(name)
    if vals is None:
        return None
    return ", ".join(v.strip(" \t") for v in vals)


def split_target(url: str) -> tuple[str, str]:
    """Return (@path, @query) exactly as sent: no decoding, no dot-segment removal.

    Accepts an absolute URL or an origin-form target ("/v1/x?y=1"). The fragment is dropped.
    """
    url = url.split("#", 1)[0]
    if url.startswith("/"):
        rest = url
    else:
        m = _ABS_URL.match(url)
        if not m:
            raise ValueError(f"not an absolute URL or origin-form target: {url!r}")
        rest = url[m.end() :]
    path, _, query = rest.partition("?")
    if path == "":
        path = "/"
    for ch in path + query:
        if not 0x21 <= ord(ch) <= 0x7E:
            raise ValueError("URL path and query must be visible ASCII (percent-encode the rest)")
    return path, "?" + query


def content_digest(body: Union[bytes, str], alg: str = "sha-256") -> str:
    if isinstance(body, str):
        body = body.encode()
    if alg not in DIGEST_ALGS:
        raise ValueError("Content-Digest algorithm must be sha-256 or sha-512")
    return f"{alg}=:{base64.b64encode(DIGEST_ALGS[alg](body).digest()).decode()}:"


class RequestFormError(ValueError):
    """The request itself cannot be turned into a signature base."""

    def __init__(self, detail: str, message: str):
        super().__init__(message)
        self.detail = detail


def component_values(method: str, url: str, headers: dict[str, list[str]], names: Iterable[str]) -> list[tuple[str, str]]:
    """Component values for the signature base.

    `@method` is the method exactly as given (RFC 9421 section 2.2.1: no case change; methods are
    case-sensitive). Raises RequestFormError when the method is not an HTTP token, the target
    can't be split, or a covered header value isn't visible ASCII.
    """
    if not METHOD_RE.fullmatch(method):
        raise RequestFormError("request_method", "the method is not an HTTP token")
    try:
        path, query = split_target(url)
    except ValueError as e:
        raise RequestFormError("request_target", str(e)) from None
    derived = {"@method": method, "@path": path, "@query": query}
    out = []
    for name in names:
        if name in derived:
            out.append((name, derived[name]))
        else:
            v = header_value(headers, name)
            if v is None:
                raise RequestFormError("covered_header_absent", f"missing header {name}")
            if not FIELD_VALUE_RE.fullmatch(v):
                raise RequestFormError("header_value", f"{name} must be visible ASCII, space or tab")
            out.append((name, v))
    return out


def serialize_signature_params(components: Iterable[str], params: Iterable[tuple[str, Union[int, str]]]) -> str:
    il = _sf.InnerList([_sf.Item(c) for c in components], list(params))
    return _sf.serialize_inner_list(il)


def signature_base(values: Iterable[tuple[str, str]], params_serialized: str) -> str:
    """Doc: "Lines are joined with `\\n`, and the last line has no newline after it."""
    lines = [f"{_sf.serialize_string(n)}: {v}" for n, v in values]
    lines.append(f'"@signature-params": {params_serialized}')
    return "\n".join(lines)


# ---- signing -------------------------------------------------------------------------------


def _check_keyid(keyid: str) -> None:
    if not keyid or any(not 0x20 <= ord(c) <= 0x7E for c in keyid):
        raise ValueError("keyid must be non-empty printable ASCII")


def new_nonce() -> str:
    """32 URL-safe characters, as the doc's helper does with secrets.token_urlsafe(24)."""
    return secrets.token_urlsafe(24)


def sign_request(
    method: str,
    url: str,
    headers: HeadersIn = None,
    body: Union[bytes, str, None] = None,
    *,
    key: Union[PrivateKey, str, bytes],
    keyid: str,
    tag: str = LIVE_TAG,
    now: Optional[int] = None,
    nonce: Optional[str] = None,
    expires_in: int = MAX_VALIDITY,
    entity_id: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    digest_alg: str = "sha-256",
    include_alg: bool = True,
) -> dict[str, str]:
    """Return the headers to add: Content-Digest (when needed), Signature-Input, Signature.

    Also returns x-entity-id / Idempotency-Key when passed as arguments (like the doc's helper).
    `headers` are the other headers you will send; x-entity-id and Idempotency-Key found there are
    covered too.
    """
    if tag not in TAGS:
        raise ValueError(f"tag must be {LIVE_TAG!r} or {SANDBOX_TAG!r}")
    _check_keyid(keyid)
    if not 1 <= expires_in <= MAX_VALIDITY:
        raise ValueError("expires_in must be 1..300 seconds")
    nonce = new_nonce() if nonce is None else nonce
    if not NONCE_RE.fullmatch(nonce):
        raise ValueError("nonce must be 16 to 128 of A-Z a-z 0-9 -_.~+/=")
    created = int(time.time()) if now is None else int(now)
    # Check before uppercasing: str.upper() would turn e.g. "po\u017ft" (long s) into "POST".
    if not METHOD_RE.fullmatch(method):
        raise RequestFormError("request_method", "the method is not an HTTP token")
    method = method.upper()
    body_bytes = body.encode() if isinstance(body, str) else (body or b"")
    priv = load_private_key(key)

    h = normalize_headers(headers)
    added: dict[str, str] = {}
    if method in BODY_METHODS or body_bytes or "content-digest" in h:
        cd = content_digest(body_bytes, digest_alg)
        existing = header_value(h, "content-digest")
        if existing is not None and existing != cd:
            raise ValueError("headers already carry a Content-Digest that differs from the body's")
        h["content-digest"] = [cd]
        if existing is None:
            added["Content-Digest"] = cd
    for arg, wire, comp in ((entity_id, "x-entity-id", "x-entity-id"), (idempotency_key, "Idempotency-Key", "idempotency-key")):
        if arg is not None:
            if comp in h:
                if header_value(h, comp) != arg.strip(" \t"):
                    raise ValueError(f"{wire} given twice with different values")
            else:
                h[comp] = [arg]
                added[wire] = arg

    names = [c for c in COMPONENT_ORDER if c.startswith("@") or c in h]
    params: list[tuple[str, Union[int, str]]] = [
        ("created", created),
        ("expires", created + expires_in),
        ("nonce", nonce),
        ("keyid", keyid),
    ]
    if include_alg:
        params.append(("alg", ALG))
    params.append(("tag", tag))
    serialized = serialize_signature_params(names, params)
    base = signature_base(component_values(method, url, h, names), serialized)
    sig = raw_sign(priv, base.encode())
    added["Signature-Input"] = f"{LABEL}={serialized}"
    added["Signature"] = f"{LABEL}=:{base64.b64encode(sig).decode()}:"
    return added


# ---- replay store ------------------------------------------------------------------------------


class NonceStore(Protocol):
    def check_and_spend(self, keyid: str, nonce: str, expires: int, now: int) -> bool:
        """Return True and remember (keyid, nonce) until `expires`, or False if already seen."""


class MemoryNonceStore:
    """In-process store. Entries are forgotten once their signature has expired, since an
    expired signature is refused before the nonce is looked at. Expired entries are swept at most
    once per clock second, so a busy verifier doesn't rescan the whole dict on every request."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], int] = {}
        self._last_sweep: Optional[int] = None

    def __len__(self) -> int:
        return len(self._seen)

    def check_and_spend(self, keyid: str, nonce: str, expires: int, now: int) -> bool:
        if now != self._last_sweep:
            for k in [k for k, exp in self._seen.items() if exp <= now]:
                del self._seen[k]
            self._last_sweep = now
        exp = self._seen.get((keyid, nonce))
        if exp is not None and exp > now:
            return False
        self._seen[(keyid, nonce)] = expires
        return True


# ---- verification -------------------------------------------------------------------------------

KeysIn = Union[Mapping[str, object], Callable[[str], object]]


def _lookup_key(keys: KeysIn, keyid: str) -> Optional[PublicKey]:
    k = keys(keyid) if callable(keys) else keys.get(keyid)
    return None if k is None else load_public_key(k)  # type: ignore[arg-type]


def verify_request(
    method: str,
    url: str,
    headers: HeadersIn,
    body: Union[bytes, str, None],
    *,
    keys: KeysIn,
    nonce_store: NonceStore,
    tag: str = LIVE_TAG,
    now: Optional[int] = None,
    client_ip: Optional[str] = None,
    ip_allowlist: Optional[Iterable[str]] = None,
) -> VerifyResult:
    """Check a request the way Meow's docs say Meow does. Order of checks:

    ip -> presence -> parse -> tag -> params -> components -> key -> signature -> created
    -> expires -> Content-Digest vs body -> nonce (spent last, only for an otherwise good request).
    Nothing read from the payload decides anything beyond refusing until the signature verifies.
    """
    if tag not in TAGS:
        raise ValueError(f"tag must be {LIVE_TAG!r} or {SANDBOX_TAG!r}")
    now = int(time.time()) if now is None else int(now)
    # RFC 9421 section 2.2.1: @method is the method as received, with no case change.
    body_bytes = body.encode() if isinstance(body, str) else (body or b"")
    h = normalize_headers(headers)

    if ip_allowlist is not None:
        allowed = {ip.strip().lower() for ip in ip_allowlist}
        if client_ip is None or client_ip.strip().lower() not in allowed:
            return _refuse(IP_NOT_ALLOWED, "ip", f"{client_ip!r} is not on the allowlist")

    si_raw = header_value(h, "signature-input")
    sig_raw = header_value(h, "signature")
    if si_raw is None and sig_raw is None:
        return _refuse(NOT_SIGNED, "no_signature_headers", "no Signature or Signature-Input header")
    if si_raw is None or sig_raw is None:
        return _refuse(SIGNATURE_UNREADABLE, "missing_header", "Signature and Signature-Input must both be sent")

    try:
        si = _sf.parse_dictionary(si_raw)
    except _sf.SFError as e:
        return _refuse(SIGNATURE_UNREADABLE, "signature_input_" + e.detail, f"Signature-Input: {e}")
    try:
        sigs = _sf.parse_dictionary(sig_raw)
    except _sf.SFError as e:
        return _refuse(SIGNATURE_UNREADABLE, "signature_" + e.detail, f"Signature: {e}")
    for label, m in si:
        if not isinstance(m, _sf.InnerList):
            return _refuse(SIGNATURE_UNREADABLE, "signature_input_member", f"Signature-Input {label} is not an inner list")
    for label, m in sigs:
        if not isinstance(m, _sf.Item) or not isinstance(m.value, bytes):
            return _refuse(SIGNATURE_UNREADABLE, "signature_member", f"Signature {label} is not a byte sequence")

    def tag_of(m: _sf.InnerList) -> Optional[object]:
        return dict(m.params).get("tag")

    matching = [(label, m) for label, m in si if tag_of(m) == tag]  # type: ignore[arg-type]
    if len(matching) == 0:
        other = [tag_of(m) for _, m in si if tag_of(m) in TAGS]  # type: ignore[arg-type]
        detail = "wrong_environment" if other else "no_tag"
        return _refuse(TAG_MISSING_OR_WRONG, detail, f"no signature with tag={tag!r}")
    if len(matching) > 1:
        return _refuse(TAG_MISSING_OR_WRONG, "multiple", f"more than one signature has tag={tag!r}")
    label, member = matching[0]
    assert isinstance(member, _sf.InnerList)

    # params
    pnames = [k for k, _ in member.params]
    for k in pnames:
        if k not in PARAM_ORDER:
            return _refuse(SIGNATURE_UNREADABLE, "unknown_param", f"unsupported signature parameter {k!r}")
    for k in REQUIRED_PARAMS:
        if k not in pnames:
            return _refuse(SIGNATURE_UNREADABLE, "missing_param", f"missing signature parameter {k!r}")
    p = dict(member.params)
    for k in ("created", "expires"):
        if isinstance(p[k], bool) or not isinstance(p[k], int):
            return _refuse(SIGNATURE_UNREADABLE, "param_type", f"{k} must be an integer")
    for k in ("nonce", "keyid", "alg"):
        if k in p and not isinstance(p[k], str):
            return _refuse(SIGNATURE_UNREADABLE, "param_type", f"{k} must be a string")
    if pnames != [k for k in PARAM_ORDER if k in pnames]:
        return _refuse(SIGNATURE_UNREADABLE, "param_order", "parameters must be in the order created, expires, nonce, keyid, alg, tag")
    if "alg" in p and p["alg"] != ALG:
        return _refuse(SIGNATURE_UNREADABLE, "alg", f"alg must be {ALG!r}")
    created: int = p["created"]  # type: ignore[assignment]
    expires: int = p["expires"]  # type: ignore[assignment]
    nonce: str = p["nonce"]  # type: ignore[assignment]
    keyid: str = p["keyid"]  # type: ignore[assignment]
    if not NONCE_RE.fullmatch(nonce):
        return _refuse(SIGNATURE_UNREADABLE, "nonce_format", "nonce must be 16 to 128 of A-Z a-z 0-9 -_.~+/=")
    ctx = dict(keyid=keyid, nonce=nonce, created=created, expires=expires)

    sig_by_label = dict(sigs)
    if label not in sig_by_label:
        return _refuse(SIGNATURE_UNREADABLE, "missing_signature", f"Signature has no {label!r} member", **ctx)
    signature: bytes = sig_by_label[label].value  # type: ignore[union-attr,assignment]

    # covered components
    # Unsupported components are refused as they are met, so `covered` never holds more than six
    # entries and the duplicate check stays cheap however long the list is.
    covered: list[str] = []
    for it in member.items:
        if not isinstance(it.value, str) or it.params:
            return _refuse(SIGNATURE_UNREADABLE, "component_params", "components must be plain strings", **ctx)
        if it.value not in COMPONENT_ORDER:
            return _refuse(SIGNATURE_UNREADABLE, "unsupported_component", f"component {it.value!r} is not part of Meow's scheme", covered=covered, **ctx)
        if it.value in covered:
            return _refuse(SIGNATURE_UNREADABLE, "duplicate_component", f"{it.value!r} covered twice", covered=covered, **ctx)
        covered.append(it.value)
    ctx["covered"] = covered

    # Content-Digest header shape (before deciding what must be covered)
    cd_raw = header_value(h, "content-digest")
    digests: dict[str, bytes] = {}
    if cd_raw is not None:
        try:
            cd = _sf.parse_dictionary(cd_raw)
        except _sf.SFError as e:
            return _refuse(SIGNATURE_UNREADABLE, "content_digest_format", f"Content-Digest: {e}", **ctx)
        for alg, m in cd:
            if not isinstance(m, _sf.Item) or not isinstance(m.value, bytes):
                return _refuse(SIGNATURE_UNREADABLE, "content_digest_format", "Content-Digest values must be byte sequences", **ctx)
            if alg not in DIGEST_ALGS:
                return _refuse(SIGNATURE_UNREADABLE, "content_digest_alg", "Content-Digest must use only sha-256 or sha-512", **ctx)
            if len(m.value) != DIGEST_ALGS[alg]().digest_size:
                return _refuse(SIGNATURE_UNREADABLE, "content_digest_format", f"{alg} digest has the wrong length", **ctx)
            digests[alg] = m.value

    required = ["@method", "@path", "@query"]
    # Stricter reading: any non-empty body needs a covered Content-Digest, whatever the method.
    if method in BODY_METHODS or cd_raw is not None or body_bytes:
        required.append("content-digest")
    for hname in ("x-entity-id", "idempotency-key"):
        if hname in h:
            required.append(hname)
    for c in required:
        if c not in covered:
            return _refuse(COMPONENT_MISSING, c, f"signature does not cover {c!r}", **ctx)
    if covered != [c for c in COMPONENT_ORDER if c in covered]:
        return _refuse(SIGNATURE_UNREADABLE, "component_order", "components must be in the order " + " ".join(COMPONENT_ORDER), **ctx)
    for c in covered:
        if not c.startswith("@") and c not in h:
            return _refuse(SIGNATURE_UNREADABLE, "covered_header_absent", f"covered header {c!r} was not sent", **ctx)

    # key
    pub = _lookup_key(keys, keyid)
    if pub is None:
        return _refuse(KEY_NOT_RECOGNIZED, "keyid", f"no signing key {keyid!r}", **ctx)

    # signature
    if len(signature) != SIGNATURE_BYTES:
        return _refuse(SIGNATURE_UNREADABLE, "signature_length", f"ML-DSA-65 signatures are {SIGNATURE_BYTES} bytes", **ctx)
    try:
        values = component_values(method, url, h, covered)
    except RequestFormError as e:
        return _refuse(SIGNATURE_UNREADABLE, e.detail, str(e), **ctx)
    base = signature_base(values, _sf.serialize_inner_list(member))
    if not raw_verify(pub, signature, base.encode()):
        return _refuse(SIGNATURE_MISMATCH, "signature", "ML-DSA-65 signature does not verify", signature_base=base, **ctx)

    # time (doc: within 60 s of Meow's clock; expires later than now, <= created + 300)
    if abs(now - created) > MAX_SKEW:
        return _refuse(CREATED_OUT_OF_WINDOW, "too_late" if created < now else "too_early", f"created={created} now={now}", **ctx)
    if expires <= created:
        return _refuse(SIGNATURE_EXPIRED, "expires_before_created", "expires must be after created", **ctx)
    if expires - created > MAX_VALIDITY:
        return _refuse(SIGNATURE_EXPIRED, "validity_too_long", "expires is more than 300 seconds after created", **ctx)
    if expires <= now:
        return _refuse(SIGNATURE_EXPIRED, "expired", f"expires={expires} now={now}", **ctx)

    # body
    for alg, want in digests.items():
        if not hmac.compare_digest(DIGEST_ALGS[alg](body_bytes).digest(), want):
            return _refuse(CONTENT_DIGEST_MISMATCH, alg, f"body does not match its {alg} Content-Digest", **ctx)

    # replay, spent last
    if not nonce_store.check_and_spend(keyid, nonce, expires, now):
        return _refuse(NONCE_REUSED, "nonce", "nonce already used with this signing key", **ctx)

    return VerifyResult(True, signature_base=base, **ctx)
