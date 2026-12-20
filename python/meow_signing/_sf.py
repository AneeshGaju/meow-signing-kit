"""Strict subset of RFC 8941 Structured Field Values, enough for RFC 9421 headers.

The TypeScript twin is ts/src/sf.ts. Both must accept and refuse the same inputs;
the shared vectors pin this.

Deliberately stricter than RFC 8941 in two places (see SPEC_FEEDBACK.md):
  * duplicate dictionary keys and duplicate parameter keys are refused
    (RFC 8941 says the last one wins);
  * decimals are refused (nothing in Meow's scheme uses them).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Union


class SFError(ValueError):
    def __init__(self, detail: str, message: str):
        super().__init__(message)
        self.detail = detail


@dataclass(frozen=True)
class Token:
    value: str


BareItem = Union[int, str, bytes, bool, Token]


@dataclass
class Item:
    value: BareItem
    params: list[tuple[str, BareItem]] = field(default_factory=list)


@dataclass
class InnerList:
    items: list[Item]
    params: list[tuple[str, BareItem]] = field(default_factory=list)


Member = Union[Item, InnerList]

_KEY_FIRST = re.compile(r"[a-z*]")
_KEY_REST = re.compile(r"[a-z0-9_\-.*]")
_TCHAR = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z:/]")
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def strict_b64decode(s: str) -> bytes:
    """Standard base64 with padding, canonical only (re-encoding must give s back)."""
    if len(s) % 4 != 0 or not _B64.fullmatch(s):
        raise ValueError("not canonical base64")
    raw = base64.b64decode(s, validate=True)
    if base64.b64encode(raw).decode() != s:
        raise ValueError("not canonical base64")
    return raw


class _Parser:
    def __init__(self, text: str):
        for ch in text:
            if not (0x20 <= ord(ch) <= 0x7E or ch == "\t"):
                raise SFError("parse", "non-ASCII or control character in structured field")
        self.s = text
        self.i = 0

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def eof(self) -> bool:
        return self.i >= len(self.s)

    def skip_sp(self) -> None:
        while self.peek() == " ":
            self.i += 1

    def skip_ows(self) -> None:
        while self.peek() in (" ", "\t") and not self.eof():
            self.i += 1

    def fail(self, msg: str) -> SFError:
        return SFError("parse", f"{msg} at offset {self.i}")

    def key(self) -> str:
        if not _KEY_FIRST.fullmatch(self.peek() or "!"):
            raise self.fail("bad key")
        start = self.i
        self.i += 1
        while not self.eof() and _KEY_REST.fullmatch(self.peek()):
            self.i += 1
        return self.s[start : self.i]

    def bare_item(self) -> BareItem:
        c = self.peek()
        if c == "-" or c.isdigit():
            return self.integer()
        if c == '"':
            return self.string()
        if c == ":":
            return self.byte_seq()
        if c == "?":
            return self.boolean()
        if c and (c.isalpha() or c == "*") and c.isascii():
            return self.token()
        raise self.fail("bad bare item")

    def integer(self) -> int:
        start = self.i
        if self.peek() == "-":
            self.i += 1
        dstart = self.i
        while not self.eof() and self.peek().isdigit():
            self.i += 1
        digits = self.s[dstart : self.i]
        if not digits:
            raise self.fail("bad integer")
        if self.peek() == ".":
            raise self.fail("decimals are not accepted")
        if len(digits) > 15:
            raise self.fail("integer too long")
        return int(self.s[start : self.i])

    def string(self) -> str:
        self.i += 1
        out = []
        while True:
            if self.eof():
                raise self.fail("unterminated string")
            c = self.s[self.i]
            self.i += 1
            if c == "\\":
                if self.eof():
                    raise self.fail("bad escape")
                n = self.s[self.i]
                self.i += 1
                if n not in ('"', "\\"):
                    raise self.fail("bad escape")
                out.append(n)
            elif c == '"':
                return "".join(out)
            elif c == "\t":
                raise self.fail("tab in string")
            else:
                out.append(c)

    def token(self) -> Token:
        start = self.i
        self.i += 1
        while not self.eof() and _TCHAR.fullmatch(self.peek()):
            self.i += 1
        return Token(self.s[start : self.i])

    def byte_seq(self) -> bytes:
        self.i += 1
        end = self.s.find(":", self.i)
        if end < 0:
            raise self.fail("unterminated byte sequence")
        body = self.s[self.i : end]
        self.i = end + 1
        try:
            return strict_b64decode(body)
        except ValueError:
            raise self.fail("bad base64 in byte sequence") from None

    def boolean(self) -> bool:
        self.i += 1
        c = self.peek()
        if c == "1":
            self.i += 1
            return True
        if c == "0":
            self.i += 1
            return False
        raise self.fail("bad boolean")

    def params(self) -> list[tuple[str, BareItem]]:
        out: list[tuple[str, BareItem]] = []
        seen: set[str] = set()
        while self.peek() == ";":
            self.i += 1
            self.skip_sp()
            k = self.key()
            v: BareItem = True
            if self.peek() == "=":
                self.i += 1
                v = self.bare_item()
            if k in seen:
                raise SFError("duplicate_param", f"duplicate parameter {k!r}")
            seen.add(k)
            out.append((k, v))
        return out

    def item_or_inner_list(self) -> Member:
        if self.peek() == "(":
            self.i += 1
            items: list[Item] = []
            while True:
                self.skip_sp()
                if self.peek() == ")":
                    self.i += 1
                    return InnerList(items, self.params())
                if self.eof():
                    raise self.fail("unterminated inner list")
                v = self.bare_item()
                items.append(Item(v, self.params()))
                if self.peek() not in (" ", ")"):
                    raise self.fail("bad inner list")
        v = self.bare_item()
        return Item(v, self.params())

    def dictionary(self) -> list[tuple[str, Member]]:
        out: list[tuple[str, Member]] = []
        seen: set[str] = set()
        self.skip_sp()
        while not self.eof():
            k = self.key()
            if self.peek() == "=":
                self.i += 1
                m = self.item_or_inner_list()
            else:
                m = Item(True, self.params())
            if k in seen:
                raise SFError("duplicate_label", f"duplicate dictionary key {k!r}")
            seen.add(k)
            out.append((k, m))
            self.skip_ows()
            if self.eof():
                return out
            if self.peek() != ",":
                raise self.fail("expected comma")
            self.i += 1
            self.skip_ows()
            if self.eof():
                raise self.fail("trailing comma")
        raise self.fail("empty dictionary")


def parse_dictionary(text: str) -> list[tuple[str, Member]]:
    p = _Parser(text.rstrip(" "))
    return p.dictionary()


def serialize_string(s: str) -> str:
    for ch in s:
        if not 0x20 <= ord(ch) <= 0x7E:
            raise ValueError("string must be printable ASCII")
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def serialize_bare(v: BareItem) -> str:
    if isinstance(v, bool):
        return "?1" if v else "?0"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return serialize_string(v)
    if isinstance(v, bytes):
        return ":" + base64.b64encode(v).decode() + ":"
    if isinstance(v, Token):
        return v.value
    raise TypeError(f"cannot serialize {type(v)}")


def serialize_params(params: list[tuple[str, BareItem]]) -> str:
    out = []
    for k, v in params:
        if v is True:
            out.append(f";{k}")
        else:
            out.append(f";{k}={serialize_bare(v)}")
    return "".join(out)


def serialize_inner_list(il: InnerList) -> str:
    inner = " ".join(serialize_bare(it.value) + serialize_params(it.params) for it in il.items)
    return f"({inner}){serialize_params(il.params)}"
