// Strict subset of RFC 8941 Structured Field Values, enough for RFC 9421 headers.
// Twin of python/meow_signing/_sf.py: both must accept and refuse the same inputs.
// Stricter than RFC 8941 on purpose: duplicate dictionary/parameter keys are refused
// (RFC 8941 lets the last one win) and decimals are refused. See SPEC_FEEDBACK.md.

export class SFError extends Error {
  constructor(
    readonly detail: string,
    message: string,
  ) {
    super(message);
  }
}

export class Token {
  constructor(readonly value: string) {}
}

export type BareItem = number | string | Uint8Array | boolean | Token;
export type Params = Array<[string, BareItem]>;
export interface Item {
  kind: "item";
  value: BareItem;
  params: Params;
}
export interface InnerList {
  kind: "inner";
  items: Item[];
  params: Params;
}
export type Member = Item | InnerList;

const KEY_FIRST = /^[a-z*]$/;
const KEY_REST = /^[a-z0-9_\-.*]$/;
const TCHAR = /^[!#$%&'*+\-.^_`|~0-9A-Za-z:/]$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;
const DIGIT = /^[0-9]$/;
const ALPHA = /^[A-Za-z]$/;

/** Standard base64 with padding, canonical only (re-encoding must give s back). */
export function strictB64Decode(s: string): Uint8Array {
  if (s.length % 4 !== 0 || !B64.test(s)) throw new Error("not canonical base64");
  const raw = Buffer.from(s, "base64");
  if (raw.toString("base64") !== s) throw new Error("not canonical base64");
  return new Uint8Array(raw);
}

export function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

class Parser {
  i = 0;
  constructor(readonly s: string) {
    for (const ch of s) {
      const c = ch.codePointAt(0)!;
      if (!((c >= 0x20 && c <= 0x7e) || ch === "\t")) {
        throw new SFError("parse", "non-ASCII or control character in structured field");
      }
    }
  }
  peek(): string {
    return this.i < this.s.length ? this.s[this.i]! : "";
  }
  eof(): boolean {
    return this.i >= this.s.length;
  }
  skipSp(): void {
    while (this.peek() === " ") this.i++;
  }
  skipOws(): void {
    while (this.peek() === " " || this.peek() === "\t") this.i++;
  }
  fail(msg: string): SFError {
    return new SFError("parse", `${msg} at offset ${this.i}`);
  }
  key(): string {
    if (!KEY_FIRST.test(this.peek())) throw this.fail("bad key");
    const start = this.i++;
    while (!this.eof() && KEY_REST.test(this.peek())) this.i++;
    return this.s.slice(start, this.i);
  }
  bareItem(): BareItem {
    const c = this.peek();
    if (c === "-" || DIGIT.test(c)) return this.integer();
    if (c === '"') return this.string();
    if (c === ":") return this.byteSeq();
    if (c === "?") return this.boolean();
    if (ALPHA.test(c) || c === "*") return this.token();
    throw this.fail("bad bare item");
  }
  integer(): number {
    const start = this.i;
    if (this.peek() === "-") this.i++;
    const dstart = this.i;
    while (!this.eof() && DIGIT.test(this.peek())) this.i++;
    const digits = this.s.slice(dstart, this.i);
    if (!digits) throw this.fail("bad integer");
    if (this.peek() === ".") throw this.fail("decimals are not accepted");
    if (digits.length > 15) throw this.fail("integer too long");
    return Number(this.s.slice(start, this.i));
  }
  string(): string {
    this.i++;
    let out = "";
    for (;;) {
      if (this.eof()) throw this.fail("unterminated string");
      const c = this.s[this.i++]!;
      if (c === "\\") {
        if (this.eof()) throw this.fail("bad escape");
        const n = this.s[this.i++]!;
        if (n !== '"' && n !== "\\") throw this.fail("bad escape");
        out += n;
      } else if (c === '"') {
        return out;
      } else if (c === "\t") {
        throw this.fail("tab in string");
      } else {
        out += c;
      }
    }
  }
  token(): Token {
    const start = this.i++;
    while (!this.eof() && TCHAR.test(this.peek())) this.i++;
    return new Token(this.s.slice(start, this.i));
  }
  byteSeq(): Uint8Array {
    this.i++;
    const end = this.s.indexOf(":", this.i);
    if (end < 0) throw this.fail("unterminated byte sequence");
    const body = this.s.slice(this.i, end);
    this.i = end + 1;
    try {
      return strictB64Decode(body);
    } catch {
      throw this.fail("bad base64 in byte sequence");
    }
  }
  boolean(): boolean {
    this.i++;
    const c = this.peek();
    if (c === "1") {
      this.i++;
      return true;
    }
    if (c === "0") {
      this.i++;
      return false;
    }
    throw this.fail("bad boolean");
  }
  params(): Params {
    const out: Params = [];
    const seen = new Set<string>();
    while (this.peek() === ";") {
      this.i++;
      this.skipSp();
      const k = this.key();
      let v: BareItem = true;
      if (this.peek() === "=") {
        this.i++;
        v = this.bareItem();
      }
      if (seen.has(k)) throw new SFError("duplicate_param", `duplicate parameter '${k}'`);
      seen.add(k);
      out.push([k, v]);
    }
    return out;
  }
  itemOrInnerList(): Member {
    if (this.peek() === "(") {
      this.i++;
      const items: Item[] = [];
      for (;;) {
        this.skipSp();
        if (this.peek() === ")") {
          this.i++;
          return { kind: "inner", items, params: this.params() };
        }
        if (this.eof()) throw this.fail("unterminated inner list");
        const v = this.bareItem();
        items.push({ kind: "item", value: v, params: this.params() });
        if (this.peek() !== " " && this.peek() !== ")") throw this.fail("bad inner list");
      }
    }
    const v = this.bareItem();
    return { kind: "item", value: v, params: this.params() };
  }
  dictionary(): Array<[string, Member]> {
    const out: Array<[string, Member]> = [];
    const seen = new Set<string>();
    this.skipSp();
    while (!this.eof()) {
      const k = this.key();
      let m: Member;
      if (this.peek() === "=") {
        this.i++;
        m = this.itemOrInnerList();
      } else {
        m = { kind: "item", value: true, params: this.params() };
      }
      if (seen.has(k)) throw new SFError("duplicate_label", `duplicate dictionary key '${k}'`);
      seen.add(k);
      out.push([k, m]);
      this.skipOws();
      if (this.eof()) return out;
      if (this.peek() !== ",") throw this.fail("expected comma");
      this.i++;
      this.skipOws();
      if (this.eof()) throw this.fail("trailing comma");
    }
    throw this.fail("empty dictionary");
  }
}

export function parseDictionary(text: string): Array<[string, Member]> {
  return new Parser(text.replace(/ +$/, "")).dictionary();
}

export function serializeString(s: string): string {
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c < 0x20 || c > 0x7e) throw new Error("string must be printable ASCII");
  }
  return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

export function serializeBare(v: BareItem): string {
  if (typeof v === "boolean") return v ? "?1" : "?0";
  if (typeof v === "number") return String(v);
  if (typeof v === "string") return serializeString(v);
  if (v instanceof Uint8Array) return ":" + b64(v) + ":";
  return v.value;
}

export function serializeParams(params: Params): string {
  return params.map(([k, v]) => (v === true ? `;${k}` : `;${k}=${serializeBare(v)}`)).join("");
}

export function serializeInnerList(il: { items: Item[]; params: Params }): string {
  const inner = il.items.map((it) => serializeBare(it.value) + serializeParams(it.params)).join(" ");
  return `(${inner})${serializeParams(il.params)}`;
}
