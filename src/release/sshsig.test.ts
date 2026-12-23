// biome-ignore lint/style/noRestrictedImports: test only. The committed vectors are re-checked by the real `ssh-keygen -Y verify` the test stage installs; nothing under src/ spawns at run time
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { testKey } from "./__fixtures__/sshsig/keys.js";
import {
  armour,
  baseKeyClass,
  ED25519,
  encodeSshsig,
  KEY_CLASSES,
  keyId,
  parseArmoured,
  parsePublicKeyLine,
  publicKeyBlob,
  SK_ED25519,
  signatureBlob,
  signedData,
  skSignedData,
  verifySshsig,
} from "./sshsig.js";

const FIX = join(import.meta.dirname, "__fixtures__", "sshsig");
const VECTORS = JSON.parse(readFileSync(join(FIX, "vectors.json"), "utf8")) as {
  namespace: string;
  application: string;
  message: string;
  vectors: { file: string; pub: string; ssh_keygen_accepts: boolean; expect: string }[];
};
const MESSAGE = readFileSync(join(FIX, VECTORS.message));
const NS = "wardensec-release-v1";
const APP = "ssh:wardensec-release";
const sk = testKey("sshsig-test");
const SK_BLOB = publicKeyBlob(SK_ED25519, sk.raw, APP);

type Opts = {
  message?: Buffer;
  namespace?: string;
  signedNamespace?: string;
  application?: string;
  flags?: number;
  counter?: number;
  hash?: string;
  reserved?: Buffer;
  version?: number;
  keyBlob?: Buffer;
  sigType?: string;
  tailSig?: Buffer;
  tailOuter?: Buffer;
};

function skSig(o: Opts = {}): Buffer {
  const flags = o.flags ?? 0x05;
  const counter = o.counter ?? 9;
  const data = skSignedData(
    o.application ?? APP,
    flags,
    counter,
    signedData(o.message ?? MESSAGE, o.signedNamespace ?? o.namespace ?? NS),
  );
  let sigBlob = signatureBlob(SK_ED25519, sk.signRaw(data), flags, counter);
  if (o.sigType !== undefined) {
    sigBlob = Buffer.concat([str(o.sigType), sigBlob.subarray(4 + SK_ED25519.length)]);
  }
  if (o.tailSig) sigBlob = Buffer.concat([sigBlob, o.tailSig]);
  const blob = encodeSshsig({
    keyBlob: o.keyBlob ?? SK_BLOB,
    namespace: o.namespace ?? NS,
    sigBlob,
    ...(o.hash !== undefined ? { hash: o.hash } : {}),
    ...(o.reserved !== undefined ? { reserved: o.reserved } : {}),
    ...(o.version !== undefined ? { version: o.version } : {}),
  });
  return o.tailOuter ? Buffer.concat([blob, o.tailOuter]) : blob;
}

function str(s: string): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(Buffer.byteLength(s), 0);
  return Buffer.concat([len, Buffer.from(s)]);
}

function check(blob: Buffer, over: Partial<{ message: Buffer; namespace: string; application: string }> = {}) {
  return verifySshsig({
    message: over.message ?? MESSAGE,
    sig: armour(blob),
    namespace: over.namespace ?? NS,
    application: over.application ?? APP,
  });
}

function code(r: ReturnType<typeof verifySshsig>): string {
  return r.ok ? "ok" : r.code;
}

describe("committed vectors", () => {
  it("each gives its recorded verdict, and ssh-keygen accepted every one of them when they were made", () => {
    for (const v of VECTORS.vectors) {
      const key = parsePublicKeyLine(readFileSync(join(FIX, v.pub), "utf8").trim());
      if (!key.ok) throw new Error(`${v.pub}: ${key.code}`);
      const r = verifySshsig({
        message: MESSAGE,
        sig: readFileSync(join(FIX, v.file)),
        namespace: VECTORS.namespace,
        application: VECTORS.application,
        key: key.key.blob,
      });
      expect([v.file, code(r)]).toEqual([v.file, v.expect]);
      // H1: the shell tool enforces no flags and no counter; only the flag reader does.
      expect([v.file, v.ssh_keygen_accepts]).toEqual([v.file, true]);
      if (r.ok) expect(r.kid).toBe(keyId(key.key.raw));
    }
    expect(VECTORS.vectors.map((v) => v.file).sort()).toEqual([
      "ed25519-agent.sig",
      "ed25519.sig",
      "sk-counter-0.sig",
      "sk-flags-00.sig",
      "sk-flags-01.sig",
      "sk-flags-04.sig",
      "sk-flags-05.sig",
    ]);
  });

  it("are still accepted by this machine's ssh-keygen -Y verify (the test stage installs it)", () => {
    const dir = makeTempDir("wd-sshsig-");
    try {
      for (const v of VECTORS.vectors) {
        writeFileSync(
          join(dir, "allowed"),
          `fixture namespaces="${NS}" ${readFileSync(join(FIX, v.pub), "utf8").trim()}\n`,
        );
        const r = spawnSync(
          "ssh-keygen",
          ["-Y", "verify", "-f", join(dir, "allowed"), "-I", "fixture", "-n", NS, "-s", join(FIX, v.file)],
          { input: MESSAGE },
        );
        expect([v.file, r.error?.message ?? r.status]).toEqual([v.file, 0]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("sk-ssh-ed25519 signatures over the exact authenticator structure", () => {
  it("verify for random messages, flags UP|UV and any counter above zero, with the kid of the key in the blob", () => {
    for (let i = 0; i < 64; i++) {
      const message = randomBytes(i * 7);
      const counter = 1 + (randomBytes(4).readUInt32BE(0) % 0xfffffffe);
      const r = check(skSig({ message, counter }), { message });
      expect(r.ok).toBe(true);
      if (!r.ok) continue;
      expect(r.flags).toBe(0x05);
      expect(r.counter).toBe(counter);
      expect(r.kid).toBe(`wdr-${createHash("sha256").update(sk.raw).digest("hex").slice(0, 16)}`);
      expect(r.key.application).toBe(APP);
    }
  });

  it("refuse every single-bit change of message or signature", () => {
    const blob = skSig();
    for (let i = 0; i < MESSAGE.length * 8; i += 3) {
      const m = Buffer.from(MESSAGE);
      m[i >> 3] = (m[i >> 3] as number) ^ (1 << (i & 7));
      expect(check(blob, { message: m }).ok).toBe(false);
    }
    for (let i = 0; i < blob.length * 8; i++) {
      const b = Buffer.from(blob);
      b[i >> 3] = (b[i >> 3] as number) ^ (1 << (i & 7));
      expect(check(b).ok).toBe(false);
    }
  });

  it("refuse each closed case with its own code", () => {
    expect(code(check(skSig(), { namespace: "wardensec-index-v1" }))).toBe("SSHSIG_NAMESPACE");
    expect(code(check(skSig({ namespace: "wardensec-index-v1" })))).toBe("SSHSIG_NAMESPACE");
    expect(code(check(skSig(), { application: "ssh:wardensec-root" }))).toBe("SSHSIG_APPLICATION");
    expect(code(check(skSig({ hash: "sha256" })))).toBe("SSHSIG_HASH");
    expect(code(check(skSig({ reserved: Buffer.from("x") })))).toBe("SSHSIG_RESERVED");
    expect(code(check(skSig({ flags: 0x04 })))).toBe("SSHSIG_FLAG_UP");
    expect(code(check(skSig({ flags: 0x01 })))).toBe("SSHSIG_FLAG_UV");
    expect(code(check(skSig({ flags: 0x00 })))).toBe("SSHSIG_FLAG_UP");
    expect(code(check(skSig({ flags: 0x25 })))).toBe("SSHSIG_FLAG_UNKNOWN");
    expect(code(check(skSig({ counter: 0 })))).toBe("SSHSIG_COUNTER_ZERO");
    expect(code(check(skSig({ tailOuter: Buffer.from([0]) })))).toBe("SSHSIG_TRAILING");
    expect(code(check(skSig({ tailSig: Buffer.from([0]) })))).toBe("SSHSIG_TRAILING");
    expect(code(check(skSig({ version: 2 })))).toBe("SSHSIG_VERSION");
    expect(code(check(skSig({ sigType: ED25519 })))).toBe("SSHSIG_KEY_TYPE_MISMATCH");
    expect(code(check(skSig({ keyBlob: Buffer.concat([str("ssh-rsa"), str("x")]) })))).toBe("SSHSIG_KEY_TYPE");
    expect(code(check(skSig({ keyBlob: Buffer.concat([SK_BLOB, Buffer.from([1])]) })))).toBe("SSHSIG_TRAILING");
    expect(code(check(skSig({ application: "ssh:other" })))).toBe("SSHSIG_BAD_SIGNATURE");
  });

  it("refuse a signature by another key than the one asked for", () => {
    const other = publicKeyBlob(SK_ED25519, testKey("someone-else").raw, APP);
    const r = verifySshsig({ message: MESSAGE, sig: armour(skSig()), namespace: NS, application: APP, key: other });
    expect(code(r)).toBe("SSHSIG_KEY_MISMATCH");
    // A blob naming another key cannot borrow this key's signature.
    expect(code(check(skSig({ keyBlob: other })))).toBe("SSHSIG_BAD_SIGNATURE");
  });

  it("refuse a blob over 1 KiB", () => {
    expect(code(check(skSig({ reserved: Buffer.alloc(900) })))).toBe("SSHSIG_OVERSIZE");
  });
});

describe("software ssh-ed25519 signatures", () => {
  it("verify with no flags and no counter, and say so", () => {
    const ed = testKey("ed-test");
    const sig = ed.signRaw(signedData(MESSAGE, NS));
    const blob = encodeSshsig({
      keyBlob: publicKeyBlob(ED25519, ed.raw),
      namespace: NS,
      sigBlob: signatureBlob(ED25519, sig),
    });
    const r = check(blob);
    expect(r.ok && [r.key.type, r.flags, r.counter, r.kid]).toEqual([ED25519, null, null, keyId(ed.raw)]);
  });
});

describe("software keys in the root and release roles", () => {
  it("a key held only by an SSH agent signs through SSH_AUTH_SOCK, and the signature verifies as a software key", () => {
    // The recorded vector: ssh-keygen -Y sign -f <key>.pub with the private half only in an agent, as a password
    // manager's agent signs. It verifies with neither flags nor counter, and nothing pretends it has them.
    const key = parsePublicKeyLine(readFileSync(join(FIX, "ed25519-agent.pub"), "utf8").trim());
    if (!key.ok) throw new Error(key.code);
    const r = verifySshsig({
      message: MESSAGE,
      sig: readFileSync(join(FIX, "ed25519-agent.sig")),
      namespace: VECTORS.namespace,
      application: VECTORS.application,
      key: key.key.blob,
    });
    expect(r.ok && [r.key.type, r.flags, r.counter, baseKeyClass(r.key.type)]).toEqual([
      ED25519,
      null,
      null,
      "software",
    ]);
    // The same signature under the root namespace is refused: the namespace binds it to what was signed.
    expect(
      code(
        verifySshsig({
          message: MESSAGE,
          sig: readFileSync(join(FIX, "ed25519-agent.sig")),
          namespace: "wardensec-root-v1",
          application: "ssh:wardensec-root",
          key: key.key.blob,
        }),
      ),
    ).toBe("SSHSIG_NAMESPACE");
  });

  it("classes a key by its type alone: software or security key, never attested in this build", () => {
    expect([baseKeyClass(ED25519), baseKeyClass(SK_ED25519)]).toEqual(["software", "security_key"]);
    expect(KEY_CLASSES).toEqual(["software", "security_key", "security_key_attested"]);
  });
});

describe("the armour", () => {
  const good = armour(skSig());

  it("is strict", () => {
    const lines = good.trimEnd().split("\n");
    const body = lines.slice(1, -1).join("");
    const bad: string[] = [
      good.replace(/\n/g, "\r\n"),
      good.replace("BEGIN SSH SIGNATURE", "BEGIN SSH  SIGNATURE"),
      good.replace("-----END SSH SIGNATURE-----\n", ""),
      `${good}\n`,
      `${good}x`,
      ` ${good}`,
      `${lines[0]}\n${body}\n${lines[lines.length - 1]}\n`,
      `${lines[0]}\n${body.slice(0, 40)}\n\n${body.slice(40)}\n${lines[lines.length - 1]}\n`,
      good.replace(/[A-Za-z0-9]/, "*"),
      good.replace(/[A-Za-z0-9]/, "é"),
    ];
    for (const text of bad) expect(parseArmoured(text).ok).toBe(false);
    expect(parseArmoured(good).ok).toBe(true);
    expect(parseArmoured(good.trimEnd()).ok).toBe(true);
  });

  it("accepts lines up to 76 characters and refuses longer", () => {
    expect(parseArmoured(armour(skSig(), 76)).ok).toBe(true);
    expect(code(check(skSig()))).toBe("ok");
    const b64 = skSig().toString("base64");
    expect(b64.length).toBeGreaterThan(77);
    const long = `-----BEGIN SSH SIGNATURE-----\n${b64.slice(0, 77)}\n${b64.slice(77)}\n-----END SSH SIGNATURE-----\n`;
    expect(parseArmoured(long)).toEqual({ ok: false, code: "SSHSIG_ARMOUR" });
  });

  it("refuses non-canonical base64", () => {
    let blob = skSig();
    while (blob.length % 3 !== 1) blob = Buffer.concat([blob, Buffer.from([0])]);
    let b64 = blob.toString("base64");
    // Set the low (unused) bits of the last significant character.
    const at = b64.indexOf("=") - 1;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b64 = b64.slice(0, at) + alphabet[alphabet.indexOf(b64[at] as string) | 1] + b64.slice(at + 1);
    const text = `-----BEGIN SSH SIGNATURE-----\n${b64.match(/.{1,70}/g)?.join("\n")}\n-----END SSH SIGNATURE-----\n`;
    expect(parseArmoured(text)).toEqual({ ok: false, code: "SSHSIG_ARMOUR" });
  });
});
