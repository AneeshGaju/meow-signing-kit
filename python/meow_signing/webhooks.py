"""Verify (and, for tests, sign) Meow webhooks. Standard Webhooks, HMAC-SHA-256.

Doc (https://developer.meow.com/guides/webhooks.md):
  "Sign `f"{webhook-id}.{webhook-timestamp}.{body}"` with HMAC-SHA-256."
  "The HMAC key is the **base64-decoded** body of your `whsec_<base64>` secret," "not the raw string."
  "Reject anything more than 5 minutes off. That is the replay window."
  webhook-signature: "One or more `v1,<base64-hmac>` entries, space-separated."
  webhook-id: "Delivery ID. Same value on every retry."  -> deduplicate on it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass
from typing import Iterable, Optional, Protocol, Union

from .signing import HeadersIn, header_value, normalize_headers

TOLERANCE = 300
# Doc: "Meow retries up to **10 times** over ~91 hours." Remember delivery ids a little longer.
DEFAULT_RETENTION = 96 * 3600

MISSING_HEADERS = "missing_headers"
INVALID_TIMESTAMP = "invalid_timestamp"
TIMESTAMP_OUT_OF_WINDOW = "timestamp_out_of_window"
NO_MATCHING_SIGNATURE = "no_matching_signature"
DUPLICATE_DELIVERY = "duplicate_delivery"

# Use with fullmatch: in Python `$` also matches before a trailing newline.
_TS_RE = re.compile(r"[0-9]{1,15}")


@dataclass
class WebhookResult:
    ok: bool
    code: Optional[str] = None
    detail: Optional[str] = None
    webhook_id: Optional[str] = None
    timestamp: Optional[int] = None


def _secret_key(secret: str) -> bytes:
    if not secret.startswith("whsec_"):
        raise ValueError("webhook secret must look like whsec_<base64>")
    try:
        key = base64.b64decode(secret[len("whsec_") :], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("webhook secret is not valid base64 after whsec_") from None
    if not key:
        raise ValueError("webhook secret is empty")
    return key


def generate_webhook_secret() -> str:
    return "whsec_" + base64.b64encode(os.urandom(32)).decode()


def sign_webhook(webhook_id: str, timestamp: int, body: Union[bytes, str], secret: str) -> str:
    if isinstance(body, str):
        body = body.encode()
    signed = f"{webhook_id}.{int(timestamp)}.".encode() + body
    mac = hmac.new(_secret_key(secret), signed, hashlib.sha256).digest()
    return "v1," + base64.b64encode(mac).decode()


class SeenStore(Protocol):
    def seen_before(self, webhook_id: str, now: int) -> bool: ...

    def remember(self, webhook_id: str, now: int) -> None: ...


class MemorySeenStore:
    """In-process store. Expired ids are swept at most once per clock second. A shared store
    (Redis, a database) should make seen_before + remember one atomic step, or two concurrent
    copies of a delivery can both get through."""

    def __init__(self, retention: int = DEFAULT_RETENTION) -> None:
        self.retention = retention
        self._ids: dict[str, int] = {}
        self._last_sweep: Optional[int] = None

    def __len__(self) -> int:
        return len(self._ids)

    def seen_before(self, webhook_id: str, now: int) -> bool:
        if now != self._last_sweep:
            for k in [k for k, t in self._ids.items() if t + self.retention <= now]:
                del self._ids[k]
            self._last_sweep = now
        t = self._ids.get(webhook_id)
        return t is not None and t + self.retention > now

    def remember(self, webhook_id: str, now: int) -> None:
        self._ids[webhook_id] = now


def verify_webhook(
    headers: HeadersIn,
    body: Union[bytes, str],
    secrets: Union[str, Iterable[str]],
    *,
    now: Optional[int] = None,
    tolerance: int = TOLERANCE,
    seen: Optional[SeenStore] = None,
) -> WebhookResult:
    """Order: headers -> timestamp -> window -> HMAC -> dedupe (recorded only once it verified)."""
    keys = [_secret_key(s) for s in ([secrets] if isinstance(secrets, str) else list(secrets))]
    if not keys:
        raise ValueError("at least one webhook secret is required")
    now = int(time.time()) if now is None else int(now)
    h = normalize_headers(headers)
    wid, wts, wsig = (header_value(h, n) for n in ("webhook-id", "webhook-timestamp", "webhook-signature"))
    if not wid or not wts or not wsig:
        return WebhookResult(False, MISSING_HEADERS, "webhook-id, webhook-timestamp and webhook-signature are required")
    if not _TS_RE.fullmatch(wts):
        return WebhookResult(False, INVALID_TIMESTAMP, "webhook-timestamp must be epoch seconds", wid)
    ts = int(wts)
    if abs(now - ts) > tolerance:
        return WebhookResult(False, TIMESTAMP_OUT_OF_WINDOW, f"timestamp {ts} is more than {tolerance}s from now {now}", wid, ts)
    if isinstance(body, str):
        body = body.encode()
    signed = f"{wid}.{wts}.".encode() + body
    expected = [base64.b64encode(hmac.new(k, signed, hashlib.sha256).digest()).decode() for k in keys]
    matched = False
    for entry in wsig.split(" "):
        version, sep, value = entry.partition(",")
        if not sep or version != "v1" or not value.isascii():
            continue  # a non-ASCII entry can't be base64, so it can't match
        for exp in expected:
            if hmac.compare_digest(value.encode(), exp.encode()):
                matched = True
    if not matched:
        return WebhookResult(False, NO_MATCHING_SIGNATURE, "no v1 signature matches", wid, ts)
    if seen is not None:
        if seen.seen_before(wid, now):
            return WebhookResult(False, DUPLICATE_DELIVERY, "webhook-id already processed", wid, ts)
        seen.remember(wid, now)
    return WebhookResult(True, None, None, wid, ts)
