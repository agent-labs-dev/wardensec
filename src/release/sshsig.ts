import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

// OpenSSH signatures (PROTOCOL.sshsig) over node:crypto, no dependency. So this verifier reads the flags and the
// counter itself and refuses what the shell tool lets through.

export const SK_ED25519 = "sk-ssh-ed25519@openssh.com";
export const ED25519 = "ssh-ed25519";
export type SshKeyType = typeof SK_ED25519 | typeof ED25519;

/**
 * What a root or release key is, from its key type and attestation only, never from a label in a file: `software` (no
 * proof of where it lives), `security_key` (as the key reports), `security_key_attested` (an attestation that verifies
 * to a listed model; builds that check, so this build never yields it).
 */
export const KEY_CLASSES = ["software", "security_key", "security_key_attested"] as const;
export type KeyClass = (typeof KEY_CLASSES)[number];

/** The class a key type gives before any attestation is checked. */
export function baseKeyClass(type: SshKeyType): KeyClass {
  return type === SK_ED25519 ? "security_key" : "software";
}

/** Flag bits of a security-key assertion: user presence and user verification. */
export const FLAG_UP = 0x01;
export const FLAG_UV = 0x04;

/** The largest decoded SSHSIG blob accepted. A real sk-ed25519 signature is about 230 bytes. */
export const MAX_SIG_BLOB = 1024;
/** The longest armour line accepted (ssh-keygen writes 70). */
export const MAX_ARMOUR_LINE = 76;

const BEGIN = "-----BEGIN SSH SIGNATURE-----";
const END = "-----END SSH SIGNATURE-----";
const MAGIC = Buffer.from("SSHSIG", "ascii");
const MAX_ARMOUR_TEXT = 4096;

export type SshsigCode =
  | "SSHSIG_ARMOUR"
  | "SSHSIG_OVERSIZE"
  | "SSHSIG_MALFORMED"
  | "SSHSIG_TRAILING"
  | "SSHSIG_VERSION"
  | "SSHSIG_KEY_TYPE"
  | "SSHSIG_KEY_TYPE_MISMATCH"
  | "SSHSIG_KEY_MISMATCH"
  | "SSHSIG_NAMESPACE"
  | "SSHSIG_RESERVED"
  | "SSHSIG_HASH"
  | "SSHSIG_APPLICATION"
  | "SSHSIG_FLAG_UP"
  | "SSHSIG_FLAG_UV"
  | "SSHSIG_FLAG_UNKNOWN"
  | "SSHSIG_COUNTER_ZERO"
  | "SSHSIG_BAD_SIGNATURE";

export type Refused = { ok: false; code: SshsigCode };

export type PublicKey = {
  type: SshKeyType;
  /** The raw 32-byte Ed25519 public key. */
  raw: Buffer;
  /** The FIDO application string; sk keys only. */
  application: string | null;
  /** The exact wire blob the key was read from. */
  blob: Buffer;
};

export type Verified = {
  ok: true;
  kid: string;
  key: PublicKey;
  /** Assertion flags and counter; null for a software `ssh-ed25519` key, which has neither. */
  flags: number | null;
  counter: number | null;
};

class Reader {
  private at = 0;
  constructor(private readonly buf: Buffer) {}
  done(): boolean {
    return this.at === this.buf.length;
  }
  bytes(n: number): Buffer | null {
    if (n < 0 || this.at + n > this.buf.length) return null;
    const out = this.buf.subarray(this.at, this.at + n);
    this.at += n;
    return out;
  }
  u32(): number | null {
    const b = this.bytes(4);
    return b === null ? null : b.readUInt32BE(0);
  }
  byte(): number | null {
    const b = this.bytes(1);
    return b === null ? null : (b[0] as number);
  }
  string(): Buffer | null {
    const n = this.u32();
    return n === null ? null : this.bytes(n);
  }
}

function sshString(b: Buffer | string): Buffer {
  const body = typeof b === "string" ? Buffer.from(b, "utf8") : b;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(body.length, 0);
  return Buffer.concat([len, body]);
}

function sha256(b: Buffer | string): Buffer {
  return createHash("sha256").update(b).digest();
}

const B64_BODY = /^[A-Za-z0-9+/]+={0,2}$/;

/** The decoded SSHSIG blob from its armoured text. Strict: LF only, ASCII, canonical base64, no trailing text. */
export function parseArmoured(text: string | Uint8Array): { ok: true; blob: Buffer } | Refused {
  const s = typeof text === "string" ? text : Buffer.from(text).toString("latin1");
  if (s.length > MAX_ARMOUR_TEXT) return { ok: false, code: "SSHSIG_OVERSIZE" };
  if (/[^\n\x20-\x7e]/.test(s)) return { ok: false, code: "SSHSIG_ARMOUR" };
  const lines = s.endsWith("\n") ? s.slice(0, -1).split("\n") : s.split("\n");
  if (lines.length < 3 || lines[0] !== BEGIN || lines[lines.length - 1] !== END)
    return { ok: false, code: "SSHSIG_ARMOUR" };
  const body = lines.slice(1, -1);
  if (body.some((line) => line.length === 0 || line.length > MAX_ARMOUR_LINE))
    return { ok: false, code: "SSHSIG_ARMOUR" };
  const joined = body.join("");
  if (!B64_BODY.test(joined) || joined.length % 4 !== 0) return { ok: false, code: "SSHSIG_ARMOUR" };
  const blob = Buffer.from(joined, "base64");
  if (blob.toString("base64") !== joined) return { ok: false, code: "SSHSIG_ARMOUR" };
  if (blob.length > MAX_SIG_BLOB) return { ok: false, code: "SSHSIG_OVERSIZE" };
  return { ok: true, blob };
}

/** A public key from its SSH wire blob; anything but the two Ed25519 types, or any trailing byte, is refused. */
export function parsePublicKeyBlob(blob: Buffer): { ok: true; key: PublicKey } | Refused {
  const r = new Reader(blob);
  const type = r.string();
  if (type === null) return { ok: false, code: "SSHSIG_MALFORMED" };
  const name = type.toString("latin1");
  if (name !== SK_ED25519 && name !== ED25519) return { ok: false, code: "SSHSIG_KEY_TYPE" };
  const raw = r.string();
  if (raw === null || raw.length !== 32) return { ok: false, code: "SSHSIG_MALFORMED" };
  let application: string | null = null;
  if (name === SK_ED25519) {
    const app = r.string();
    if (app === null) return { ok: false, code: "SSHSIG_MALFORMED" };
    application = app.toString("latin1");
  }
  if (!r.done()) return { ok: false, code: "SSHSIG_TRAILING" };
  return { ok: true, key: { type: name, raw: Buffer.from(raw), application, blob: Buffer.from(blob) } };
}

/** A public key from an OpenSSH line `<type> <base64 blob>`; the type word must equal the blob's own type. */
export function parsePublicKeyLine(line: string): { ok: true; key: PublicKey } | Refused {
  const m = /^(\S+) ([A-Za-z0-9+/]+={0,2})$/.exec(line);
  if (m === null) return { ok: false, code: "SSHSIG_MALFORMED" };
  const blob = Buffer.from(m[2] as string, "base64");
  if (blob.toString("base64") !== m[2]) return { ok: false, code: "SSHSIG_MALFORMED" };
  const parsed = parsePublicKeyBlob(blob);
  if (!parsed.ok) return parsed;
  if (parsed.key.type !== m[1]) return { ok: false, code: "SSHSIG_KEY_TYPE_MISMATCH" };
  return parsed;
}

/** `wdr-` (or another role prefix) plus the first 16 hex of SHA-256 over the raw 32-byte Ed25519 key. */
export function keyId(raw: Buffer, prefix: "wdr-" | "wdw-" = "wdr-"): string {
  return `${prefix}${sha256(raw).toString("hex").slice(0, 16)}`;
}

/** The bytes an SSHSIG signs before any key-type wrapping: the magic, namespace, reserved, hash name and digest. */
export function signedData(message: Uint8Array, namespace: string): Buffer {
  const digest = createHash("sha512").update(message).digest();
  return Buffer.concat([MAGIC, sshString(namespace), sshString(""), sshString("sha512"), sshString(digest)]);
}

/** What an sk-ed25519 authenticator signs: sha256(application) ‖ flags ‖ counter_be32 ‖ sha256(signedData). */
export function skSignedData(application: string, flags: number, counter: number, data: Buffer): Buffer {
  const fc = Buffer.alloc(5);
  fc.writeUInt8(flags, 0);
  fc.writeUInt32BE(counter, 1);
  return Buffer.concat([sha256(application), fc, sha256(data)]);
}

export type VerifyInput = {
  message: Uint8Array;
  /** The armoured signature file. */
  sig: string | Uint8Array;
  namespace: string;
  /** The FIDO application an sk key must carry (`ssh:wardensec-release`, `ssh:wardensec-root`). */
  application: string;
  /** When given, the wire blob the signature's key must equal byte for byte. */
  key?: Uint8Array;
};

export function verifySshsig(input: VerifyInput): Verified | Refused {
  const arm = parseArmoured(input.sig);
  if (!arm.ok) return arm;
  const r = new Reader(arm.blob);
  const magic = r.bytes(MAGIC.length);
  if (magic === null || !magic.equals(MAGIC)) return { ok: false, code: "SSHSIG_MALFORMED" };
  const version = r.u32();
  if (version === null) return { ok: false, code: "SSHSIG_MALFORMED" };
  if (version !== 1) return { ok: false, code: "SSHSIG_VERSION" };
  const keyBlob = r.string();
  const namespace = r.string();
  const reserved = r.string();
  const hash = r.string();
  const sigBlob = r.string();
  if (keyBlob === null || namespace === null || reserved === null || hash === null || sigBlob === null) {
    return { ok: false, code: "SSHSIG_MALFORMED" };
  }
  if (!r.done()) return { ok: false, code: "SSHSIG_TRAILING" };

  const parsedKey = parsePublicKeyBlob(keyBlob);
  if (!parsedKey.ok) return parsedKey;
  const key = parsedKey.key;
  if (input.key !== undefined && !Buffer.from(input.key).equals(keyBlob))
    return { ok: false, code: "SSHSIG_KEY_MISMATCH" };
  if (input.namespace === "" || !namespace.equals(Buffer.from(input.namespace, "utf8"))) {
    return { ok: false, code: "SSHSIG_NAMESPACE" };
  }
  if (reserved.length !== 0) return { ok: false, code: "SSHSIG_RESERVED" };
  if (hash.toString("latin1") !== "sha512") return { ok: false, code: "SSHSIG_HASH" };

  const s = new Reader(sigBlob);
  const sigType = s.string();
  if (sigType === null) return { ok: false, code: "SSHSIG_MALFORMED" };
  if (sigType.toString("latin1") !== key.type) return { ok: false, code: "SSHSIG_KEY_TYPE_MISMATCH" };
  const sig = s.string();
  if (sig === null || sig.length !== 64) return { ok: false, code: "SSHSIG_MALFORMED" };
  let flags: number | null = null;
  let counter: number | null = null;
  if (key.type === SK_ED25519) {
    flags = s.byte();
    counter = s.u32();
    if (flags === null || counter === null) return { ok: false, code: "SSHSIG_MALFORMED" };
  }
  if (!s.done()) return { ok: false, code: "SSHSIG_TRAILING" };

  let data = signedData(input.message, input.namespace);
  if (key.type === SK_ED25519) {
    if (key.application !== input.application) return { ok: false, code: "SSHSIG_APPLICATION" };
    const f = flags as number;
    if ((f & FLAG_UP) === 0) return { ok: false, code: "SSHSIG_FLAG_UP" };
    if ((f & FLAG_UV) === 0) return { ok: false, code: "SSHSIG_FLAG_UV" };
    // Any other bit (extension data, attested credential data, backup state) is a shape the release keys never produce;
    // refusing it keeps the TypeScript and shell flag readers on one closed rule.
    if ((f & ~(FLAG_UP | FLAG_UV)) !== 0) return { ok: false, code: "SSHSIG_FLAG_UNKNOWN" };
    if (counter === 0) return { ok: false, code: "SSHSIG_COUNTER_ZERO" };
    data = skSignedData(key.application, f, counter as number, data);
  }

  let ok = false;
  try {
    const pub = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: key.raw.toString("base64url") },
      format: "jwk",
    });
    ok = cryptoVerify(null, data, pub, sig);
  } catch {
    ok = false;
  }
  if (!ok) return { ok: false, code: "SSHSIG_BAD_SIGNATURE" };
  return { ok: true, kid: keyId(key.raw), key, flags, counter };
}

/** Encodes an SSHSIG blob and its armour. Used to build signatures in tests and by the vendor's own tooling. */
export function encodeSshsig(parts: {
  keyBlob: Buffer;
  namespace: string;
  reserved?: Buffer;
  hash?: string;
  sigBlob: Buffer;
  version?: number;
}): Buffer {
  const v = Buffer.alloc(4);
  v.writeUInt32BE(parts.version ?? 1, 0);
  return Buffer.concat([
    MAGIC,
    v,
    sshString(parts.keyBlob),
    sshString(parts.namespace),
    sshString(parts.reserved ?? Buffer.alloc(0)),
    sshString(parts.hash ?? "sha512"),
    sshString(parts.sigBlob),
  ]);
}

export function armour(blob: Buffer, width = 70): string {
  const b64 = blob.toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += width) lines.push(b64.slice(i, i + width));
  return `${BEGIN}\n${lines.join("\n")}\n${END}\n`;
}

export function publicKeyBlob(type: SshKeyType, raw: Buffer, application?: string): Buffer {
  const parts = [sshString(type), sshString(raw)];
  if (type === SK_ED25519) parts.push(sshString(application ?? ""));
  return Buffer.concat(parts);
}

export function signatureBlob(type: SshKeyType, sig: Buffer, flags?: number, counter?: number): Buffer {
  const parts = [sshString(type), sshString(sig)];
  if (type === SK_ED25519) {
    const fc = Buffer.alloc(5);
    fc.writeUInt8(flags ?? 0, 0);
    fc.writeUInt32BE(counter ?? 0, 1);
    parts.push(fc);
  }
  return Buffer.concat(parts);
}
