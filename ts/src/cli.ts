#!/usr/bin/env node
// Offline CLI mirroring the documented `meow sign keygen / proof / request` commands.
//   meow-sign keygen [--out meow_signing.pem] [--force]
//   meow-sign proof --key meow_signing.pem --entity-id <uuid> --key-id pk_prod_2026
//   meow-sign request --key meow_signing.pem --key-id pk_prod_2026 [-X POST]
//       [--data BODY | --data-file PATH] [--entity-id ID] [--idempotency-key KEY] [--sandbox] URL
// `request` prints "Name: value" lines, so it pipes into `curl -H @-` like the doc's example.
// Nothing here talks to the network.
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { generatePrivateKey, loadPrivateKey, privateKeyToPem, publicKeyB64 } from "./keys.js";
import { buildRegistrationProof } from "./proof.js";
import { LIVE_TAG, SANDBOX_TAG, signRequest } from "./signing.js";

const USAGE = `usage:
  meow-sign keygen [--out meow_signing.pem] [--force]
  meow-sign proof --key FILE --entity-id UUID --key-id ID
  meow-sign request --key FILE --key-id ID [-X METHOD] [--data BODY | --data-file PATH]
                    [--entity-id ID] [--idempotency-key KEY] [--sandbox] URL`;

const FLAGS_WITH_VALUE = new Set(["--out", "--key", "--entity-id", "--key-id", "-X", "--method", "--data", "--data-file", "--idempotency-key"]);

function parse(argv: string[]): { flags: Map<string, string | true>; pos: string[] } {
  const flags = new Map<string, string | true>();
  const pos: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("-")) {
      if (FLAGS_WITH_VALUE.has(a)) {
        const v = argv[++i];
        if (v === undefined) throw new Error(`${a} needs a value`);
        flags.set(a === "--method" ? "-X" : a, v);
      } else if (a === "--force" || a === "--sandbox") flags.set(a, true);
      else throw new Error(`unknown flag ${a}`);
    } else pos.push(a);
  }
  return { flags, pos };
}

function need(flags: Map<string, string | true>, name: string): string {
  const v = flags.get(name);
  if (typeof v !== "string") throw new Error(`${name} is required`);
  return v;
}

export function main(argv: string[], out: (s: string) => unknown = (s) => process.stdout.write(s + "\n"), err: (s: string) => unknown = (s) => process.stderr.write(s + "\n")): number {
  const [cmd, ...rest] = argv;
  try {
    const { flags, pos } = parse(rest);
    if (cmd === "keygen") {
      const file = (flags.get("--out") as string | undefined) ?? "meow_signing.pem";
      if (existsSync(file) && !flags.has("--force")) {
        err(`${file} exists; pass --force to overwrite`);
        return 1;
      }
      const key = generatePrivateKey();
      writeFileSync(file, privateKeyToPem(key), { mode: 0o600 });
      chmodSync(file, 0o600);
      err(`Private key written to ${file} (mode 600). Keep it secret.`);
      err("Public key (base64 DER, paste into the dashboard):");
      out(publicKeyB64(key));
      return 0;
    }
    if (cmd === "proof") {
      const key = loadPrivateKey(readFileSync(need(flags, "--key"), "utf8"));
      out(buildRegistrationProof(key, need(flags, "--entity-id"), need(flags, "--key-id")).proof);
      return 0;
    }
    if (cmd === "request") {
      if (pos.length !== 1) throw new Error("request needs exactly one URL");
      if (flags.has("--data") && flags.has("--data-file")) throw new Error("use --data or --data-file, not both");
      const body = flags.has("--data")
        ? (flags.get("--data") as string)
        : flags.has("--data-file")
          ? new Uint8Array(readFileSync(flags.get("--data-file") as string))
          : undefined;
      const headers = signRequest({
        method: (flags.get("-X") as string | undefined) ?? "GET",
        url: pos[0]!,
        body,
        key: readFileSync(need(flags, "--key"), "utf8"),
        keyid: need(flags, "--key-id"),
        tag: flags.has("--sandbox") ? SANDBOX_TAG : LIVE_TAG,
        entityId: flags.get("--entity-id") as string | undefined,
        idempotencyKey: flags.get("--idempotency-key") as string | undefined,
      });
      for (const [k, v] of Object.entries(headers)) out(`${k}: ${v}`);
      return 0;
    }
    err(USAGE);
    return cmd === undefined || cmd === "--help" || cmd === "-h" ? 0 : 1;
  } catch (e) {
    err(`error: ${(e as Error).message}`);
    return 1;
  }
}

const invokedDirectly = process.argv[1] !== undefined && /cli\.(ts|js)$/.test(process.argv[1]);
if (invokedDirectly) process.exitCode = main(process.argv.slice(2));
