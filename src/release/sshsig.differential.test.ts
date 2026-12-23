// biome-ignore lint/style/noRestrictedImports: test only. The shell half is the real launcher/sshsig-ok.sh under dash with the real ssh-keygen the test stage installs; nothing under src/ spawns at run time
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { testKey } from "./__fixtures__/sshsig/keys.js";
import {
  armour,
  ED25519,
  encodeSshsig,
  keyId,
  publicKeyBlob,
  SK_ED25519,
  type SshKeyType,
  signatureBlob,
  signedData,
  skSignedData,
  verifySshsig,
} from "./sshsig.js";

// Two parsers must agree. The whole shell verdict (`sshsig_ok`: real ssh-keygen plus the
// shell's own armour, structure, flag and counter reader, under dash) and the TypeScript verifier must agree on every
// case: random messages and single-bit mutations of message, signature, armour, namespace, flags and counter, plus
// validly signed blobs whose fields ssh-keygen tolerates and the TypeScript verifier refuses.

const SRC = join(import.meta.dirname, "..", "..", "launcher", "sshsig-ok.sh");
const APP = "ssh:wardensec-release";
const NAMESPACES = ["wardensec-release-v1", "wardensec-root-v1", "wardensec-index-witness-v1"];
const CASES = 500;

type Key = {
  type: SshKeyType;
  raw: Buffer;
  blob: Buffer;
  kid: string;
  line: string;
  signRaw: (d: Buffer) => Buffer;
};

function key(label: string, type: SshKeyType): Key {
  const k = testKey(label);
  const blob = publicKeyBlob(type, k.raw, APP);
  return { type, raw: k.raw, blob, kid: keyId(k.raw), line: `${type} ${blob.toString("base64")}`, signRaw: k.signRaw };
}

const SK = key("differential-sk", SK_ED25519);
const SK2 = key("differential-sk-2", SK_ED25519);
const ED = key("differential-ed", ED25519);

function str(b: Buffer | string): Buffer {
  const body = typeof b === "string" ? Buffer.from(b) : b;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(body.length, 0);
  return Buffer.concat([len, body]);
}

type Make = {
  k: Key;
  message: Buffer;
  namespace: string;
  flags?: number;
  counter?: number;
  hash?: "sha512" | "sha256";
  reserved?: Buffer;
  version?: number;
  tailSig?: Buffer;
};

/** A blob whose signature is cryptographically valid over exactly what the blob says. */
function make(m: Make): Buffer {
  const hash = m.hash ?? "sha512";
  const data =
    hash === "sha512" && m.reserved === undefined
      ? signedData(m.message, m.namespace)
      : Buffer.concat([
          Buffer.from("SSHSIG"),
          str(m.namespace),
          str(m.reserved ?? Buffer.alloc(0)),
          str(hash),
          str(createHash(hash).update(m.message).digest()),
        ]);
  let sigBlob: Buffer;
  if (m.k.type === ED25519) {
    sigBlob = signatureBlob(ED25519, m.k.signRaw(data));
  } else {
    const flags = m.flags ?? 0x05;
    const counter = m.counter ?? 1;
    sigBlob = signatureBlob(SK_ED25519, m.k.signRaw(skSignedData(APP, flags, counter, data)), flags, counter);
  }
  if (m.tailSig) sigBlob = Buffer.concat([sigBlob, m.tailSig]);
  return encodeSshsig({
    keyBlob: m.k.blob,
    namespace: m.namespace,
    sigBlob,
    hash,
    ...(m.reserved !== undefined ? { reserved: m.reserved } : {}),
    ...(m.version !== undefined ? { version: m.version } : {}),
  });
}

function rnd(n: number): number {
  return randomBytes(4).readUInt32BE(0) % n;
}

function pick<T>(xs: readonly T[]): T {
  return xs[rnd(xs.length)] as T;
}

function flipBit(b: Buffer): Buffer {
  const out = Buffer.from(b);
  if (out.length === 0) return Buffer.from([1 << rnd(8)]);
  const i = rnd(out.length);
  out[i] = (out[i] as number) ^ (1 << rnd(8));
  return out;
}

function randomCounter(): number {
  return pick([0, 1, 2, 7, 0xffffffff, 0x80000000, 1 + rnd(0xfffffffe), 1 << rnd(32)]) >>> 0;
}

function randomFlags(): number {
  return pick([0x05, 0x05, 0x00, 0x01, 0x04, 0x05 ^ (1 << rnd(8)), rnd(256)]);
}

/** One verification case: what is verified, under which namespace, as which named key. */
type Case = {
  kind: string;
  message: Buffer;
  sig: Buffer;
  namespace: string;
  /** The key the caller trusts under this kid. */
  trusted: Key;
};

function makeCase(i: number): Case {
  const k = i % 20 === 0 ? ED : SK;
  const namespace = pick(NAMESPACES);
  const message = randomBytes(rnd(300));
  const kind = i % 10;
  const base = (over: Partial<Make> = {}): Make => ({ k, message, namespace, counter: randomCounter(), ...over });
  switch (kind) {
    case 0:
      return {
        kind: "flags",
        message,
        namespace,
        trusted: k,
        sig: Buffer.from(armour(make(base({ flags: randomFlags() })))),
      };
    case 1:
      return { kind: "counter", message, namespace, trusted: k, sig: Buffer.from(armour(make(base()))) };
    case 2:
      return {
        kind: "message bit",
        message: flipBit(message),
        namespace,
        trusted: k,
        sig: Buffer.from(armour(make(base()))),
      };
    case 3:
      return { kind: "blob bit", message, namespace, trusted: k, sig: Buffer.from(armour(flipBit(make(base())))) };
    case 4:
      return { kind: "armour bit", message, namespace, trusted: k, sig: flipBit(Buffer.from(armour(make(base())))) };
    case 5: {
      // Signed under a namespace one bit away; verified under the real one.
      const signedNs = flipBit(Buffer.from(namespace)).toString("latin1");
      return {
        kind: "namespace bit",
        message,
        namespace,
        trusted: k,
        sig: Buffer.from(armour(make(base({ namespace: signedNs })))),
      };
    }
    case 6:
      return {
        kind: "armour width",
        message,
        namespace,
        trusted: k,
        sig: Buffer.from(armour(make(base()), 1 + rnd(80))),
      };
    case 7: {
      const other = k === ED ? SK : SK2;
      return { kind: "other key", message, namespace, trusted: k, sig: Buffer.from(armour(make(base({ k: other })))) };
    }
    case 8: {
      const variant = pick([
        { hash: "sha256" as const },
        { reserved: randomBytes(1 + rnd(4)) },
        { version: pick([0, 2]) },
        { tailSig: randomBytes(1 + rnd(3)) },
      ]);
      return { kind: "fields", message, namespace, trusted: k, sig: Buffer.from(armour(make(base(variant)))) };
    }
    default: {
      // A flag mutation that only the shell's reader (and TypeScript) can see: ssh-keygen accepts every one.
      const flags = 0x05 ^ (1 << rnd(8));
      return {
        kind: "flag bit",
        message,
        namespace,
        trusted: SK,
        sig: Buffer.from(armour(make(base({ k: SK, flags, counter: 1 + rnd(1000) })))),
      };
    }
  }
}

describe("sshsig_ok (dash, real ssh-keygen) and verifySshsig agree", () => {
  it(`on ${CASES} random messages and single-bit mutations`, { timeout: 300_000 }, () => {
    const dir = makeTempDir("wd-sshsig-diff-");
    try {
      const cases = Array.from({ length: CASES }, (_, i) => makeCase(i));
      const list: string[] = [];
      cases.forEach((c, i) => {
        writeFileSync(join(dir, `${i}.m`), c.message);
        writeFileSync(join(dir, `${i}.sig`), c.sig);
        writeFileSync(join(dir, `${i}.a`), `${c.trusted.kid} namespaces="${c.namespace}" ${c.trusted.line}\n`);
        list.push(`${i} ${c.namespace} ${c.trusted.kid}`);
      });
      writeFileSync(join(dir, "cases"), `${list.join("\n")}\n`);
      const driver = [
        `. '${SRC}'`,
        'D="$1"',
        "while read -r n ns kid; do",
        '  if sshsig_ok "$ns" "$kid" "$D/$n.a" "$D/$n.sig" "$D/$n.m" </dev/null; then',
        '    echo "$n ok $SSHSIG_COUNTER"',
        "  else",
        '    echo "$n no $SSHSIG_REFUSED"',
        "  fi",
        'done < "$D/cases"',
      ].join("\n");
      const r = spawnSync("dash", ["-c", driver, "wd-diff", dir], { encoding: "utf8", cwd: dir, timeout: 280_000 });
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const shell = new Map<number, string>();
      for (const line of r.stdout.trim().split("\n")) {
        const [n, ...rest] = line.split(" ");
        shell.set(Number(n), rest.join(" ").trim());
      }
      expect(shell.size).toBe(CASES);

      const disagreements: string[] = [];
      const kinds = new Map<string, { ok: number; no: number }>();
      cases.forEach((c, i) => {
        const ts = verifySshsig({
          message: c.message,
          sig: c.sig,
          namespace: c.namespace,
          application: APP,
          key: c.trusted.blob,
        });
        const want = ts.ok ? `ok ${ts.counter ?? ""}`.trim() : "no";
        const got = shell.get(i) ?? "missing";
        const gotVerdict = got.startsWith("no ") ? "no" : got;
        // ARGS would mean the harness, not the signature, was refused.
        if (got === "no ARGS" || gotVerdict !== want) {
          disagreements.push(`${i} ${c.kind}: ts=${ts.ok ? want : ts.code} shell=${got}`);
        }
        const tally = kinds.get(c.kind) ?? { ok: 0, no: 0 };
        tally[ts.ok ? "ok" : "no"]++;
        kinds.set(c.kind, tally);
      });
      expect(disagreements).toEqual([]);
      // The run covered both verdicts, and every kind of case ran.
      const all = [...kinds.values()];
      expect(all.reduce((s, t) => s + t.ok, 0)).toBeGreaterThan(50);
      expect(all.reduce((s, t) => s + t.no, 0)).toBeGreaterThan(200);
      expect(kinds.size).toBe(10);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("on the committed vectors, where ssh-keygen alone accepts all six", () => {
    const fix = join(import.meta.dirname, "__fixtures__", "sshsig");
    const vectors = JSON.parse(readFileSync(join(fix, "vectors.json"), "utf8")) as {
      namespace: string;
      vectors: { file: string; pub: string; expect: string }[];
    };
    const dir = makeTempDir("wd-sshsig-diff-v-");
    try {
      for (const v of vectors.vectors) {
        const line = readFileSync(join(fix, v.pub), "utf8").trim();
        const blob = Buffer.from(line.split(" ")[1] as string, "base64");
        const raw = blob.subarray(blob.readUInt32BE(0) + 8, blob.readUInt32BE(0) + 40);
        const kid = keyId(raw);
        writeFileSync(join(dir, "a"), `${kid} namespaces="${vectors.namespace}" ${line}\n`);
        const r = spawnSync(
          "dash",
          [
            "-c",
            `. '${SRC}'\nif sshsig_ok "$1" "$2" "$3" "$4" "$5"; then echo ok; else echo no; fi`,
            "wd",
            vectors.namespace,
            kid,
            join(dir, "a"),
            join(fix, v.file),
            join(fix, "message.txt"),
          ],
          { encoding: "utf8" },
        );
        expect([v.file, r.stdout.trim()]).toEqual([v.file, v.expect === "ok" ? "ok" : "no"]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
