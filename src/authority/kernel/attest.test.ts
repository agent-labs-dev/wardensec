import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
  sign,
  verify,
} from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import {
  ATTESTATION_FAULTS,
  ATTESTATION_REASONS,
  ATTESTATION_STATUSES,
  ENROLMENT_ALGS,
  ENROLMENT_REFUSALS,
  type EnrolmentInput,
  type EnrolmentRefusal,
  type EnrolmentResult,
  formatAaguid,
  type HardwareModel,
  KEY_CLASSES,
  type KeyClass,
  MAX_ATTESTATION_OBJECT_BYTES,
  MAX_RSA_BITS,
  MAX_X5C,
  MIN_RSA_BITS,
  verifyKeeperEnrolment,
} from "./attest.js";
import { bytesOf, type DerElement, parseDer } from "./der.js";
import type { Ceremony } from "./record.js";
import { keeperKeyFromSpki } from "./webauthn.js";

// amended. The keeper enrolment check and the attestation classifier.
//
// Any passkey enrols. The check refuses only what the closed list of enrolment refusals names: a ceremony that is
// not this record's, a key it cannot check, a claim that names anything but this key, an id with history, a model
// whose verified chain the trust data or the install denies, and a class below the estate's raised enrolment
// minimum. Everything else enrols at its class: `synced` when BE is set, `attested_hardware` only from a verified
// `packed` chain to a trusted listed model, and `device_bound` otherwise, with the reason it is not attested.
//
// The tests cover: refusals that were steps 2 to 6 (synced_credential, attestation_format, the
// leaf and chain words, unlisted_model) are now a class with a reason, pinned to the same exact word as a fault;
// model_restricted is model_denied; bad_algorithm is algorithm, and -257 now enrols.
//
// The certificates come from tools/gen-attest-fixtures.sh (the system openssl). The tests sign attestation
// statements with the leaf keys there, as a hardware key signs with its attestation key, and build every other byte
// the way an authenticator and a browser do.

const FIXTURES = fileURLToPath(new URL("./__fixtures__/attest/", import.meta.url));
const DEVICES = join(FIXTURES, "devices");

function pemDer(name: string): Buffer {
  const text = readFileSync(join(FIXTURES, `${name}.pem`), "utf8");
  return Buffer.from(text.replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, ""), "base64");
}
function leafKey(name: string): KeyObject {
  return createPrivateKey(readFileSync(join(FIXTURES, `${name}.key.pem`), "utf8"));
}
const b64u = (bytes: Uint8Array | string) => Buffer.from(bytes).toString("base64url");
const sha = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest();

const AAGUID_A = "f1d0c0de-0000-4000-8000-00000000000a";
const AAGUID_B = "f1d0c0de-0000-4000-8000-00000000000b";
const aaguidBytes = (text: string) => Buffer.from(text.replaceAll("-", ""), "hex");

const RP_ID = "sign.wd.example.test";
const ORIGIN = `https://${RP_ID}`;
const PARTY = Object.freeze({ rp_id: RP_ID, origin: ORIGIN });
const CHALLENGE = b64u(sha("an enrolment body"));
const T = Date.UTC(2026, 9, 3, 12, 0, 0);
const LEAF_FROM = Date.UTC(2025, 0, 1);
const LEAF_TO = Date.UTC(2030, 0, 1);

const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;
const AT = 0x40;
const ED = 0x80;

// ---------------------------------------------------------------------------------------------------------------
// A CBOR writer, as an authenticator encodes.

type CborIn = number | string | Uint8Array | CborIn[] | Map<number | string, CborIn>;

function head(major: number, n: number): number[] {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 0xff];
  return [(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}
function cbor(v: CborIn): Buffer {
  if (typeof v === "number") return Buffer.from(v >= 0 ? head(0, v) : head(1, -1 - v));
  if (typeof v === "string") return Buffer.concat([Buffer.from(head(3, Buffer.byteLength(v))), Buffer.from(v)]);
  if (v instanceof Uint8Array) return Buffer.concat([Buffer.from(head(2, v.length)), v]);
  if (Array.isArray(v)) return Buffer.concat([Buffer.from(head(4, v.length)), ...v.map(cbor)]);
  const parts: Buffer[] = [Buffer.from(head(5, v.size))];
  for (const [k, x] of v) parts.push(cbor(k), cbor(x));
  return Buffer.concat(parts);
}

// ---------------------------------------------------------------------------------------------------------------
// A ceremony, built the way a key and a browser build one, with a knob for each part.

type Alg = -7 | -8 | -257;

interface CredentialKey {
  readonly alg: Alg;
  readonly cose: Map<number, CborIn>;
  readonly spki: string;
  readonly priv?: KeyObject;
}

function credentialKey(alg: Alg, bits = 2048): CredentialKey {
  if (alg === -257) {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: bits, publicExponent: 65537 });
    const jwk = publicKey.export({ format: "jwk" });
    const cose = new Map<number, CborIn>([
      [1, 3],
      [3, -257],
      [-1, Buffer.from(jwk.n ?? "", "base64url")],
      [-2, Buffer.from(jwk.e ?? "", "base64url")],
    ]);
    return { alg, cose, spki: b64u(publicKey.export({ type: "spki", format: "der" })), priv: privateKey };
  }
  if (alg === -7) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" });
    const x = Buffer.from(jwk.x ?? "", "base64url");
    const y = Buffer.from(jwk.y ?? "", "base64url");
    const cose = new Map<number, CborIn>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, x],
      [-3, y],
    ]);
    return { alg, cose, spki: b64u(publicKey.export({ type: "spki", format: "der" })), priv: privateKey };
  }
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const x = Buffer.from(publicKey.export({ format: "jwk" }).x ?? "", "base64url");
  const cose = new Map<number, CborIn>([
    [1, 1],
    [3, -8],
    [-1, 6],
    [-2, x],
  ]);
  return { alg, cose, spki: b64u(publicKey.export({ type: "spki", format: "der" })), priv: privateKey };
}

const P256_KEY = credentialKey(-7);
const ED_KEY = credentialKey(-8);
const RSA_KEY = credentialKey(-257);
const CREDENTIAL_ID = Buffer.from("keeper-credential-attested-0001");

// The attestation statement algorithm for each leaf key the fixtures hold.
const STATEMENT_ALG: Record<string, number> = {
  "leaf-a-p384": -35,
  "leaf-a-p521": -36,
  "leaf-a-ed25519": -8,
  "leaf-a-rsa": -257,
};
const STATEMENT_HASH: Record<number, string | null> = {
  [-7]: "sha256",
  [-35]: "sha384",
  [-36]: "sha512",
  [-8]: null,
  [-257]: "sha256",
};

interface Knobs {
  key?: CredentialKey;
  cose?: CborIn;
  flags?: number;
  counter?: number;
  rpId?: string;
  aaguid?: string;
  credentialId?: Uint8Array;
  extensions?: Buffer;
  authTail?: Buffer;
  clientData?: Record<string, unknown> | string;
  fmt?: string;
  leaf?: string;
  signer?: string;
  x5c?: Uint8Array[];
  alg?: number;
  attStmt?: Map<number | string, CborIn>;
  object?: Map<number | string, CborIn>;
  tamperSig?: boolean;
}

function authData(k: Knobs): Buffer {
  const key = k.key ?? P256_KEY;
  const id = k.credentialId ?? CREDENTIAL_ID;
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(k.counter ?? 0);
  const parts = [
    sha(k.rpId ?? RP_ID),
    Buffer.from([k.flags ?? UP | UV | AT]),
    counter,
    aaguidBytes(k.aaguid ?? AAGUID_A),
    Buffer.from([id.length >> 8, id.length & 0xff]),
    Buffer.from(id),
    cbor(k.cose ?? key.cose),
  ];
  if (k.extensions !== undefined) parts.push(k.extensions);
  if (k.authTail !== undefined) parts.push(k.authTail);
  return Buffer.concat(parts);
}

function ceremony(k: Knobs = {}): Ceremony {
  const auth = authData(k);
  const client =
    typeof k.clientData === "string"
      ? Buffer.from(k.clientData)
      : Buffer.from(JSON.stringify(k.clientData ?? { type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN }));
  const leaf = k.leaf ?? "leaf-a";
  // The leaves that break one rule each share leaf A's key.
  const signer = k.signer ?? (existsSync(join(FIXTURES, `${leaf}.key.pem`)) ? leaf : "leaf-a");
  const alg = k.alg ?? STATEMENT_ALG[signer] ?? -7;
  const hash = alg in STATEMENT_HASH ? (STATEMENT_HASH[alg] ?? null) : "sha256";
  let sig = sign(hash, Buffer.concat([auth, sha(client)]), leafKey(signer));
  if (k.tamperSig === true) {
    sig = Buffer.from(sig);
    sig[sig.length - 1] = (sig[sig.length - 1] ?? 0) ^ 1;
  }
  const x5c = k.x5c ?? [pemDer(leaf), ...(leaf.startsWith("leaf-a") ? [pemDer("inter-a")] : [])];
  const attStmt =
    k.attStmt ??
    new Map<number | string, CborIn>([
      ["alg", alg],
      ["sig", sig],
      ["x5c", x5c],
    ]);
  const object =
    k.object ??
    new Map<number | string, CborIn>([
      ["fmt", k.fmt ?? "packed"],
      ["attStmt", attStmt],
      ["authData", auth],
    ]);
  return {
    credential_id: b64u(k.credentialId ?? CREDENTIAL_ID),
    client_data_json: b64u(client),
    attestation_object: b64u(cbor(object)),
  };
}

function model(over: Partial<HardwareModel> = {}): HardwareModel {
  return {
    aaguid: AAGUID_A,
    status: "trusted",
    aaguid_ext: "optional",
    roots: [b64u(pemDer("root-a"))],
    ...over,
  };
}

function input(k: Knobs = {}, over: Partial<EnrolmentInput> = {}): EnrolmentInput {
  const key = k.key ?? P256_KEY;
  return {
    ceremony: ceremony(k),
    challenge: CHALLENGE,
    claim: {
      credential_id: b64u(k.credentialId ?? CREDENTIAL_ID),
      alg: key.alg,
      spki: key.spki,
      aaguid: k.aaguid ?? AAGUID_A,
    },
    last_modified_ms: T,
    party: PARTY,
    models: [model()],
    restricted_aaguids: [],
    known_credential_ids: new Set(),
    tombstoned_credential_ids: new Set(),
    ...over,
  };
}

// One word for a result: the refusal, or "class:status", with ":fault" when a chain failed.
function refusal(result: EnrolmentResult): string {
  if (!result.ok) return result.reason;
  const a = result.attestation;
  return a.status === "chain_failed"
    ? `${result.key_class}:chain_failed:${a.fault}`
    : `${result.key_class}:${a.status}`;
}

const ATTESTED = "attested_hardware:verified";
const failed = (fault: string, cls: KeyClass = "device_bound") => `${cls}:chain_failed:${fault}`;

const check = (k: Knobs = {}, over: Partial<EnrolmentInput> = {}) => refusal(verifyKeeperEnrolment(input(k, over)));

// ---------------------------------------------------------------------------------------------------------------

describe("a genuine key of a listed model", () => {
  it("enrols the good chain as attested hardware and returns the credential, its class and its first counter", () => {
    const result = verifyKeeperEnrolment(input({ counter: 7 }));
    expect(result).toEqual({
      ok: true,
      credential_id: b64u(CREDENTIAL_ID),
      alg: -7,
      spki: P256_KEY.spki,
      aaguid: AAGUID_A,
      aaguid_proven: true,
      key_class: "attested_hardware",
      backup_eligible: false,
      backed_up: false,
      attestation: { status: "verified", model: AAGUID_A },
      counter: 7,
    });
    expect(Object.isFrozen(result)).toBe(true);
    if (result.ok) expect(Object.isFrozen(result.attestation)).toBe(true);
  });

  it("accepts an Ed25519 credential", () => {
    expect(check({ key: ED_KEY })).toBe(ATTESTED);
  });

  it.each(Object.entries(STATEMENT_ALG))("accepts a %s attestation key (alg %i)", (leaf) => {
    expect(check({ leaf })).toBe(ATTESTED);
  });

  it.each(["es384", "es512", "rs256", "rs384", "rs512", "ed25519"])(
    "accepts a chain whose root signs with %s",
    (alg) => {
      const models = [model({ roots: [b64u(pemDer(`root-${alg}`))] })];
      expect(check({ leaf: `leaf-${alg}` }, { models })).toBe(ATTESTED);
    },
  );

  it("accepts an x5c that carries its listed root", () => {
    expect(check({ x5c: [pemDer("leaf-a"), pemDer("inter-a"), pemDer("root-a")] })).toBe(ATTESTED);
  });

  it("finds the root among several listed for the model", () => {
    const roots = [b64u(pemDer("root-other")), b64u(pemDer("root-es384")), b64u(pemDer("root-a"))];
    expect(check({}, { models: [model({ roots })] })).toBe(ATTESTED);
  });

  it("accepts authenticator extensions when every byte is a CBOR map", () => {
    const extensions = cbor(new Map([["credProtect", 1]]));
    expect(check({ flags: UP | UV | AT | ED, extensions })).toBe(ATTESTED);
  });

  it("enrols a signed hmac-secret extension and accepts only the three supported simple values", () => {
    const withValue = (...bytes: number[]) =>
      check({
        flags: UP | UV | AT | ED,
        extensions: Buffer.concat([Buffer.from([0xa1]), cbor("hmac-secret"), Buffer.from(bytes)]),
      });
    for (const simple of [0xf5, 0xf4, 0xf6]) expect(withValue(simple)).toBe(ATTESTED);
    for (const refused of [[0xf7], [0xf8, 0x15], [0xf9, 0x3c, 0], [0xff], [0xf5, 0]]) {
      expect(withValue(...refused)).toBe("bad_authenticator_data");
    }
  });

  it("ignores the reserved flag bits", () => {
    expect(check({ flags: UP | UV | AT | 0x02 | 0x20 })).toBe(ATTESTED);
  });

  it("judges validity at the record's LastModified, inclusive at both ends", () => {
    expect(check({}, { last_modified_ms: LEAF_FROM })).toBe(ATTESTED);
    expect(check({}, { last_modified_ms: LEAF_TO })).toBe(ATTESTED);
  });
});

describe("1. client data, the attestation object and authenticator data", () => {
  it("refuses the derived challenge of another body", () => {
    expect(check({}, { challenge: b64u(sha("another body")) })).toBe("wrong_challenge");
  });

  it.each<[string, Record<string, unknown> | string, EnrolmentRefusal]>([
    ["an assertion's type", { type: "webauthn.get", challenge: CHALLENGE, origin: ORIGIN }, "wrong_type"],
    [
      "another origin",
      { type: "webauthn.create", challenge: CHALLENGE, origin: "https://console.wd.example.test" },
      "wrong_origin",
    ],
    [
      "crossOrigin true",
      { type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN, crossOrigin: true },
      "cross_origin",
    ],
    ["a topOrigin", { type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN, topOrigin: ORIGIN }, "top_origin"],
    ["text that is not JSON", "{", "bad_client_data"],
    ["duplicate keys", `{"type":"webauthn.create","type":"webauthn.create"}`, "bad_client_data"],
    [
      "over 2 KiB",
      { type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN, pad: "x".repeat(2100) },
      "bad_client_data",
    ],
  ])("refuses client data with %s", (_name, clientData, reason) => {
    expect(check({ clientData })).toBe(reason);
  });

  it("accepts crossOrigin false", () => {
    expect(
      check({ clientData: { type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN, crossOrigin: false } }),
    ).toBe(ATTESTED);
  });

  it("refuses fields that are not base64url", () => {
    const base = input();
    const cases: Ceremony[] = [
      { ...base.ceremony, client_data_json: "not base64url!" },
      { ...base.ceremony, attestation_object: "=" },
    ];
    expect(cases.map((c) => refusal(verifyKeeperEnrolment({ ...base, ceremony: c })))).toEqual([
      "bad_client_data",
      "bad_attestation_object",
    ]);
  });

  it("refuses an attestation object that is not exactly fmt, attStmt and authData", () => {
    const auth = authData({});
    const stmt = new Map<number | string, CborIn>([["alg", -7]]);
    const objects: Map<number | string, CborIn>[] = [
      new Map<number | string, CborIn>([
        ["fmt", "packed"],
        ["attStmt", stmt],
      ]),
      new Map<number | string, CborIn>([
        ["fmt", "packed"],
        ["attStmt", stmt],
        ["authData", auth],
        ["epAtt", 1],
      ]),
      new Map<number | string, CborIn>([
        ["fmt", 1],
        ["attStmt", stmt],
        ["authData", auth],
      ]),
      new Map<number | string, CborIn>([
        ["fmt", "packed"],
        ["attStmt", [1]],
        ["authData", auth],
      ]),
      new Map<number | string, CborIn>([
        ["fmt", "packed"],
        ["attStmt", stmt],
        ["authData", "text"],
      ]),
    ];
    for (const object of objects) expect(check({ object })).toBe("bad_attestation_object");
  });

  it("refuses CBOR that is not strict", () => {
    const good = Buffer.from(input().ceremony.attestation_object, "base64url");
    const variants: Buffer[] = [
      Buffer.concat([good, Buffer.from([0x00])]),
      good.subarray(0, good.length - 1),
      // An indefinite-length map.
      Buffer.concat([Buffer.from([0xbf]), good.subarray(1), Buffer.from([0xff])]),
      // A map head spelled long: 0xb8 0x03 instead of 0xa3.
      Buffer.concat([Buffer.from([0xb8, 0x03]), good.subarray(1)]),
      // A tagged value.
      Buffer.concat([Buffer.from([0xc0]), good]),
      // A float.
      Buffer.from([0xfa, 0, 0, 0, 0]),
      // Nothing at all.
      Buffer.alloc(0),
    ];
    const dup = Buffer.concat([Buffer.from([0xa2]), cbor("fmt"), cbor("packed"), cbor("fmt"), cbor("packed")]);
    variants.push(dup);
    const base = input();
    for (const bytes of variants) {
      const c = { ...base.ceremony, attestation_object: b64u(bytes) };
      expect(refusal(verifyKeeperEnrolment({ ...base, ceremony: c }))).toBe("bad_attestation_object");
    }
  });

  it("refuses an attestation object over the cap, however well formed", () => {
    // Authenticator extensions carry the size: the same well-formed ceremony at the cap and one byte over. An
    // Ed25519 attestation key keeps the signature's length fixed.
    const size = (pad: number) => {
      const extensions = cbor(new Map([["x", new Uint8Array(pad)]]));
      const k: Knobs = { flags: UP | UV | AT | ED, extensions, leaf: "leaf-a-ed25519" };
      return [Buffer.from(ceremony(k).attestation_object, "base64url").length, check(k)] as const;
    };
    const [baseSize] = size(1000);
    const room = MAX_ATTESTATION_OBJECT_BYTES - baseSize + 1000;
    expect(size(room)).toEqual([MAX_ATTESTATION_OBJECT_BYTES, ATTESTED]);
    expect(size(room + 1)).toEqual([MAX_ATTESTATION_OBJECT_BYTES + 1, "bad_attestation_object"]);
  });

  it("refuses a key named twice in a map", () => {
    const k: Knobs = {};
    const c = ceremony(k);
    const object = Buffer.from(c.attestation_object, "base64url");
    // attStmt {alg, sig, x5c} becomes {alg, sig, x5c, alg} with the same alg: four entries, three keys.
    const at = object.indexOf(Buffer.concat([cbor("attStmt"), Buffer.from([0xa3])]));
    const stmtHead = at + cbor("attStmt").length;
    const auth = object.indexOf(cbor("authData"));
    const doubled = Buffer.concat([
      object.subarray(0, stmtHead),
      Buffer.from([0xa4]),
      object.subarray(stmtHead + 1, auth),
      cbor("alg"),
      cbor(-7),
      object.subarray(auth),
    ]);
    const base = input(k);
    const result = verifyKeeperEnrolment({ ...base, ceremony: { ...c, attestation_object: b64u(doubled) } });
    expect(refusal(result)).toBe("bad_attestation_object");
  });

  it("refuses the wrong relying party, and missing UP, UV or AT", () => {
    expect(check({ rpId: "console.wd.example.test" })).toBe("wrong_rp_id");
    expect(check({ flags: UV | AT })).toBe("user_not_present");
    expect(check({ flags: UP | AT })).toBe("user_not_verified");
    expect(check({ flags: UP | UV })).toBe("no_attested_credential");
  });

  it("refuses authenticator data with a byte unaccounted for", () => {
    expect(check({ authTail: Buffer.from([0]) })).toBe("bad_authenticator_data");
    expect(check({ flags: UP | UV | AT | ED })).toBe("bad_authenticator_data");
    expect(check({ flags: UP | UV | AT | ED, extensions: cbor([1]) })).toBe("bad_authenticator_data");
    expect(check({ credentialId: new Uint8Array(0) })).toBe("bad_authenticator_data");
    expect(check({ credentialId: new Uint8Array(1024) })).toBe("bad_authenticator_data");
  });

  it("refuses authenticator data shorter than its fixed part", () => {
    const object = new Map<number | string, CborIn>([
      ["fmt", "packed"],
      ["attStmt", new Map()],
      ["authData", Buffer.alloc(36)],
    ]);
    expect(check({ object })).toBe("bad_authenticator_data");
  });

  it("refuses a credential key that is not exactly a -7, -8 or -257 COSE key", () => {
    const p = P256_KEY.cose;
    const with_ = (k: number, v: CborIn) => new Map([...p, [k, v]]);
    const without = (k: number) => new Map([...p].filter(([key]) => key !== k));
    // An algorithm outside the three: "This device made a key Warden cannot check."
    expect(check({ cose: with_(3, -35) })).toBe("algorithm");
    expect(check({ cose: with_(3, -36) })).toBe("algorithm");
    expect(check({ cose: with_(3, -65535) })).toBe("algorithm");
    expect(check({ cose: with_(3, "ES256") })).toBe("algorithm");
    expect(check({ cose: without(3) })).toBe("algorithm");
    // -257 named on a P-256 key's fields is not an RSA key.
    expect(check({ cose: with_(3, -257) })).toBe("bad_credential_key");
    expect(check({ cose: with_(1, 1) })).toBe("bad_credential_key");
    expect(check({ cose: with_(-1, 2) })).toBe("bad_credential_key");
    expect(check({ cose: with_(-2, new Uint8Array(31)) })).toBe("bad_credential_key");
    expect(check({ cose: with_(-3, new Uint8Array(33)) })).toBe("bad_credential_key");
    expect(check({ cose: with_(4, 1) })).toBe("bad_credential_key");
    // A point off the curve.
    expect(check({ cose: with_(-3, new Uint8Array(32).fill(1)) })).toBe("bad_credential_key");
    expect(check({ cose: [1, 2] })).toBe("bad_credential_key");
    const e = ED_KEY.cose;
    expect(check({ key: ED_KEY, cose: new Map([...e, [-1, 1]]) })).toBe("bad_credential_key");
    expect(check({ key: ED_KEY, cose: new Map([...e, [-3, new Uint8Array(32)]]) })).toBe("bad_credential_key");
  });
});

describe("RS256 credentials", () => {
  const r = RSA_KEY.cose;
  const with_ = (k: number, v: CborIn) => new Map([...r, [k, v]]);

  it("enrols a 2048-bit RS256 key in the one SPKI spelling the platform writes", () => {
    expect(ENROLMENT_ALGS).toEqual([-7, -8, -257]);
    expect(MIN_RSA_BITS).toBe(2048);
    const result = verifyKeeperEnrolment(input({ key: RSA_KEY }));
    expect(result.ok && result.alg).toBe(-257);
    expect(result.ok && result.spki).toBe(RSA_KEY.spki);
    expect(refusal(result)).toBe(ATTESTED);
  });

  // A key from a modulus alone, in the platform's own SPKI spelling. Generating 4096-bit keys is slow; the check
  // never needs the private half.
  const fromModulus = (bytes: number): CredentialKey => {
    const n = createHash("sha512").update(String(bytes)).digest();
    const mod = Buffer.alloc(bytes);
    for (let i = 0; i < bytes; i += 1) mod[i] = n[i % n.length] ?? 0;
    mod[0] = 0xc1;
    mod[bytes - 1] = (mod[bytes - 1] ?? 0) | 1;
    const e = Buffer.from([1, 0, 1]);
    const pub = createPublicKey({ key: { kty: "RSA", n: b64u(mod), e: b64u(e) }, format: "jwk" });
    const cose = new Map<number, CborIn>([
      [1, 3],
      [3, -257],
      [-1, mod],
      [-2, e],
    ]);
    return { alg: -257, cose, spki: b64u(pub.export({ type: "spki", format: "der" })) };
  };

  it("enrols a 4096-bit key and refuses one past the cap", () => {
    expect(MAX_RSA_BITS).toBe(4096);
    expect(check({ key: fromModulus(512) })).toBe(ATTESTED);
    expect(check({ key: fromModulus(384) })).toBe(ATTESTED);
    expect(check({ key: fromModulus(513) })).toBe("bad_credential_key");
  });

  it("refuses a modulus under 2048 bits", () => {
    expect(check({ key: credentialKey(-257, 1024) })).toBe("bad_credential_key");
    expect(check({ key: credentialKey(-257, 2040) })).toBe("bad_credential_key");
  });

  it("stores the same public key for minimal and fixed-width encodings of 65537", () => {
    const minimal = verifyKeeperEnrolment(input({ key: RSA_KEY }));
    const padded = verifyKeeperEnrolment(input({ key: RSA_KEY, cose: with_(-2, Buffer.from([0, 1, 0, 1])) }));
    if (!minimal.ok || !padded.ok) throw new Error("expected both exponent encodings to enrol");
    expect(padded.spki).toBe(minimal.spki);
    expect(padded.spki).toBe(RSA_KEY.spki);
  });

  it("refuses any other spelling of the key", () => {
    const n = r.get(-1) as Buffer;
    expect(check({ key: RSA_KEY, cose: with_(-1, Buffer.concat([Buffer.from([0]), n])) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(-2, Buffer.from([0, 0, 1, 0, 1])) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(-2, Buffer.from([1, 0, 0])) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(-2, Buffer.from([1])) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(-2, Buffer.from([1, 0, 0, 0, 1])) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(-2, 65537) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(1, 2) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: with_(4, 1) })).toBe("bad_credential_key");
    expect(check({ key: RSA_KEY, cose: new Map([...r].filter(([k]) => k !== -2)) })).toBe("bad_credential_key");
  });

  // One RSA rule for the whole kernel: a key enrolment admits is a key an assertion can use. An exponent other than
  // 65537 would enrol, be counted in the census, and then never sign.
  it("refuses any exponent but 65537, so an enrolled key can always assert", () => {
    for (const e of [[3], [17], [1, 0, 3], [0x01, 0x00, 0x00, 0x01]])
      expect(check({ key: RSA_KEY, cose: with_(-2, Buffer.from(e)) }), `e=${e}`).toBe("bad_credential_key");
    const result = verifyKeeperEnrolment(input({ key: RSA_KEY }));
    if (!result.ok) throw new Error("the 65537 key must enrol");
    const stored = keeperKeyFromSpki(-257, Buffer.from(result.spki, "base64url"));
    expect(stored).not.toBeNull();
    const data = Buffer.from("signed by the enrolled key");
    const sig = sign("sha256", data, RSA_KEY.priv as KeyObject);
    expect(verify("sha256", data, stored as KeyObject, sig)).toBe(true);
  });

  it("refuses a claim that spells the RSA key another way", () => {
    const base = input({ key: RSA_KEY });
    const der = Buffer.from(RSA_KEY.spki, "base64url");
    const claim = { ...base.claim, spki: b64u(Buffer.concat([der, Buffer.from([0])])) };
    expect(refusal(verifyKeeperEnrolment({ ...base, claim }))).toBe("claim_mismatch");
  });
});

describe("2. the flags decide the class: BE decides, BS informs", () => {
  it("enrols a backup-eligible key as synced, backed up or not", () => {
    const one = verifyKeeperEnrolment(input({ flags: UP | UV | AT | BE }));
    expect(one.ok && [one.key_class, one.backup_eligible, one.backed_up]).toEqual(["synced", true, false]);
    const two = verifyKeeperEnrolment(input({ flags: UP | UV | AT | BE | BS }));
    expect(two.ok && [two.key_class, two.backup_eligible, two.backed_up]).toEqual(["synced", true, true]);
  });

  it("keeps the verified model of a synced key with a good chain, but never calls it attested hardware", () => {
    const result = verifyKeeperEnrolment(input({ flags: UP | UV | AT | BE | BS }));
    expect(refusal(result)).toBe("synced:verified");
    expect(result.ok && result.aaguid_proven).toBe(true);
    expect(result.ok && result.attestation).toEqual({ status: "verified", model: AAGUID_A });
  });

  it("refuses BS set with BE clear as malformed", () => {
    expect(check({ flags: UP | UV | AT | BS })).toBe("bad_authenticator_data");
    expect(check({ flags: UP | UV | AT | BS, fmt: "none", attStmt: new Map() })).toBe("bad_authenticator_data");
  });
});

describe("3. any format enrols; only packed is read", () => {
  const stmt = (entries: [string, CborIn][]) => new Map<number | string, CborIn>(entries);
  const sig = new Uint8Array(70);
  const x5c = [pemDer("leaf-a"), pemDer("inter-a")];

  it.each(["tpm", "fido-u2f", "android-key", "android-safetynet", "apple", "Packed", "a-format-from-later"])(
    "enrols the format %s at its flag class without reading it",
    (fmt) => {
      expect(check({ fmt })).toBe("device_bound:format_not_read");
      expect(check({ fmt, flags: UP | UV | AT | BE })).toBe("synced:format_not_read");
    },
  );

  it("enrols none with an empty statement", () => {
    const result = verifyKeeperEnrolment(input({ fmt: "none", attStmt: new Map() }));
    expect(refusal(result)).toBe("device_bound:none");
    expect(result.ok && result.aaguid_proven).toBe(false);
    expect(result.ok && result.aaguid).toBe(AAGUID_A);
  });

  // The unattested cap: data no attestation authenticated never raises the class above synced, and the key
  // still enrols. Without the cap (a record the folding kernel's rules may not judge) the old class stands.
  it("caps an unattested clear BE at synced, never above it, and still enrols", () => {
    const cap = { cap_unattested: true } as const;
    const none = verifyKeeperEnrolment(input({ fmt: "none", attStmt: new Map() }, cap));
    expect(refusal(none)).toBe("synced:none");
    expect(none.ok && [none.key_class, none.backup_eligible, none.aaguid_proven]).toEqual(["synced", false, false]);
    expect(check({ fmt: "tpm" }, cap)).toBe("synced:format_not_read");
    expect(check({}, { ...cap, models: [] })).toBe("synced:unlisted_model");
    expect(check({ fmt: "none", attStmt: stmt([["sig", sig]]) }, cap)).toBe(failed("bad_statement", "synced"));
    expect(check({}, cap)).toBe(ATTESTED);
    expect(check({ flags: UP | UV | AT | BE }, cap)).toBe("synced:verified");
    expect(check({ fmt: "none", attStmt: new Map() }, { ...cap, enrol_min: "device_bound" })).toBe("below_enrol_min");
  });

  it("does not read none with anything in its statement", () => {
    expect(check({ fmt: "none", attStmt: stmt([["sig", sig]]) })).toBe(failed("bad_statement"));
  });

  it("enrols packed self attestation, its signature checked with the credential's own key", () => {
    const self = (key: CredentialKey, alg: number, signWith?: KeyObject, over: Partial<EnrolmentInput> = {}) => {
      const k: Knobs = { key };
      const auth = authData(k);
      const client = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN }));
      const priv = signWith ?? key.priv;
      const hash = priv?.asymmetricKeyType === "ed25519" ? null : "sha256";
      const s = priv === undefined ? new Uint8Array(70) : sign(hash, Buffer.concat([auth, sha(client)]), priv);
      return check(
        {
          ...k,
          attStmt: stmt([
            ["alg", alg],
            ["sig", s],
          ]),
        },
        over,
      );
    };
    for (const key of [P256_KEY, ED_KEY, RSA_KEY]) expect(self(key, key.alg)).toBe("device_bound:self");
    // Self attestation signs the authenticator data, so its BE is authenticated by the credential key: no cap.
    expect(self(P256_KEY, -7, undefined, { cap_unattested: true })).toBe("device_bound:self");
    expect(self(P256_KEY, -8)).toBe(failed("bad_attestation_signature"));
    expect(self(P256_KEY, -7, ED_KEY.priv)).toBe(failed("bad_attestation_signature"));
    expect(self(RSA_KEY, -7)).toBe(failed("bad_attestation_signature"));
  });

  it("does not read a packed statement with anything more, or a field of the wrong type", () => {
    const cases = [
      stmt([
        ["alg", -7],
        ["sig", sig],
        ["x5c", x5c],
        ["ecdaaKeyId", sig],
      ]),
      stmt([
        ["alg", "ES256"],
        ["sig", sig],
        ["x5c", x5c],
      ]),
      stmt([
        ["alg", -7],
        ["sig", "sig"],
        ["x5c", x5c],
      ]),
      stmt([
        ["alg", -7],
        ["sig", sig],
        ["x5c", pemDer("leaf-a")],
      ]),
      stmt([["alg", -7]]),
      stmt([]),
    ];
    for (const attStmt of cases) expect(check({ attStmt })).toBe(failed("bad_statement"));
  });

  it("does not read an empty x5c or a chain of five", () => {
    expect(MAX_X5C).toBe(4);
    expect(check({ x5c: [] })).toBe(failed("bad_statement"));
    const five = [pemDer("leaf-a"), pemDer("inter-a"), pemDer("inter-a"), pemDer("inter-a"), pemDer("root-a")];
    expect(check({ x5c: five })).toBe(failed("bad_statement"));
    expect(check({ x5c: five.slice(0, 4) })).not.toBe(failed("bad_statement"));
  });

  it("admits the statements platform authenticators send, within the CBOR bounds", () => {
    // Shapes as tpm, android-key, android-safetynet and apple send them, at realistic sizes, never parsed.
    const cert = pemDer("leaf-a");
    const tpm = stmt([
      ["ver", "2.0"],
      ["alg", -257],
      ["x5c", [cert, pemDer("inter-a"), pemDer("root-a")]],
      ["sig", new Uint8Array(256)],
      ["certInfo", new Uint8Array(161)],
      ["pubArea", new Uint8Array(310)],
    ]);
    expect(check({ key: RSA_KEY, fmt: "tpm", attStmt: tpm })).toBe("device_bound:format_not_read");
    const safetynet = stmt([
      ["ver", "241713000"],
      ["response", new Uint8Array(9000)],
    ]);
    expect(check({ fmt: "android-safetynet", attStmt: safetynet })).toBe("device_bound:format_not_read");
    const androidKey = stmt([
      ["alg", -7],
      ["sig", sig],
      ["x5c", [cert, cert, cert, cert]],
    ]);
    expect(check({ fmt: "android-key", attStmt: androidKey })).toBe("device_bound:format_not_read");
    expect(check({ fmt: "apple", attStmt: stmt([["x5c", [cert, cert]]]) })).toBe("device_bound:format_not_read");
  });

  it("still holds an unread statement to strict CBOR and the size cap", () => {
    const base = input({ fmt: "tpm", attStmt: stmt([["ver", "2.0"]]) });
    const object = Buffer.from(base.ceremony.attestation_object, "base64url");
    // "2.0" (63 2e 32 2e 30) spelled with a long head (78 03 ...).
    const at = object.indexOf(Buffer.from([0x63, 0x32, 0x2e, 0x30]));
    expect(at).toBeGreaterThan(0);
    const long = Buffer.concat([object.subarray(0, at), Buffer.from([0x78, 0x03]), object.subarray(at + 1)]);
    const c = { ...base.ceremony, attestation_object: b64u(long) };
    expect(refusal(verifyKeeperEnrolment({ ...base, ceremony: c }))).toBe("bad_attestation_object");
    expect(check({ fmt: "tpm", attStmt: stmt([["blob", new Uint8Array(MAX_ATTESTATION_OBJECT_BYTES)]]) })).toBe(
      "bad_attestation_object",
    );
  });
});

describe("4. the leaf", () => {
  it("refuses an x5c entry that is not a certificate", () => {
    expect(check({ x5c: [pemDer("leaf-a"), Buffer.from([0x30, 0x00])] })).toBe(failed("bad_certificate"));
    expect(check({ x5c: [pemDer("leaf-a").subarray(1)] })).toBe(failed("bad_certificate"));
  });

  it("refuses a leaf that is not X.509 v3", () => {
    // Leaf A rebuilt as version 1: no version field and no extensions. Its signature does not match, but the leaf
    // rule comes first.
    const cert = parseDer(pemDer("leaf-a"), 4096);
    const [tbs, alg, sig] = cert?.children ?? [];
    const fields = (tbs?.children ?? []).filter((f) => f.tag !== 0xa0 && f.tag !== 0xa3).map((f) => bytesOf(f));
    const seq = (parts: Uint8Array[]) => {
      const body = Buffer.concat(parts);
      const length =
        body.length < 0x80
          ? [body.length]
          : body.length < 0x100
            ? [0x81, body.length]
            : [0x82, body.length >> 8, body.length & 0xff];
      return Buffer.concat([Buffer.from([0x30, ...length]), body]);
    };
    const v1 = seq([seq(fields), bytesOf(alg as DerElement), bytesOf(sig as DerElement)]);
    expect(check({ x5c: [v1, pemDer("inter-a")] })).toBe(failed("leaf_not_v3"));
  });

  it("refuses a CA leaf", () => {
    expect(check({ leaf: "leaf-a-ca" })).toBe(failed("leaf_is_ca"));
  });

  it("refuses a leaf without the OU", () => {
    expect(check({ leaf: "leaf-a-noou" })).toBe(failed("leaf_ou"));
  });

  it("refuses a leaf with a critical extension the check does not read", () => {
    expect(check({ leaf: "leaf-a-critical" })).toBe(failed("critical_extension"));
  });

  it("refuses a leaf whose AAGUID is another model's", () => {
    expect(check({ leaf: "leaf-a-aaguid-b" })).toBe(failed("aaguid_mismatch"));
  });

  it("requires the AAGUID extension only where the model says so", () => {
    expect(check({ leaf: "leaf-a-noaaguid" })).toBe(ATTESTED);
    expect(check({ leaf: "leaf-a-noaaguid" }, { models: [model({ aaguid_ext: "required" })] })).toBe(
      failed("aaguid_extension_missing"),
    );
    expect(check({}, { models: [model({ aaguid_ext: "required" })] })).toBe(ATTESTED);
  });
});

describe("5. the chain to a listed root, valid at LastModified", () => {
  it("enrols a model the release does not list at its flag class, as unlisted", () => {
    expect(check({ leaf: "leaf-a-aaguid-b", aaguid: AAGUID_B })).toBe("device_bound:unlisted_model");
    const zero = "00000000-0000-0000-0000-000000000000";
    expect(check({ leaf: "leaf-a-noaaguid", aaguid: zero })).toBe("device_bound:unlisted_model");
    expect(check({ leaf: "leaf-a-aaguid-b", aaguid: AAGUID_B, flags: UP | UV | AT | BE })).toBe(
      "synced:unlisted_model",
    );
  });

  it("refuses the wrong root, even one with the right name", () => {
    expect(check({}, { models: [model({ roots: [b64u(pemDer("root-other"))] })] })).toBe(failed("chain_unverified"));
    expect(check({}, { models: [model({ roots: [b64u(pemDer("root-es384"))] })] })).toBe(failed("chain_unverified"));
  });

  it("refuses a root whose key signed the chain under another name", () => {
    expect(check({}, { models: [model({ roots: [b64u(pemDer("root-a-renamed"))] })] })).toBe(
      failed("chain_unverified"),
    );
  });

  it("lets a listed attestation certificate anchor itself, and nothing above it", () => {
    const models = [model({ roots: [b64u(pemDer("leaf-a"))] })];
    expect(check({ x5c: [pemDer("leaf-a")] }, { models })).toBe(ATTESTED);
    expect(check({ x5c: [pemDer("leaf-a"), pemDer("inter-a")] }, { models })).toBe(failed("chain_unverified"));
  });

  it("refuses an x5c that ends with an unlisted root", () => {
    const models = [model({ roots: [b64u(pemDer("root-other"))] })];
    expect(check({ x5c: [pemDer("leaf-a"), pemDer("inter-a"), pemDer("root-a")] }, { models })).toBe(
      failed("chain_unverified"),
    );
  });

  it("refuses a chain missing its intermediate, or out of order", () => {
    expect(check({ x5c: [pemDer("leaf-a")] })).toBe(failed("chain_unverified"));
    expect(check({ x5c: [pemDer("leaf-a"), pemDer("leaf-a")] })).not.toBe(ATTESTED);
  });

  it("refuses a leaf signature that does not verify", () => {
    const der = Buffer.from(pemDer("leaf-a"));
    der[der.length - 3] = (der[der.length - 3] ?? 0) ^ 1;
    expect(check({ x5c: [der, pemDer("inter-a")] })).toBe(failed("chain_unverified"));
  });

  it("refuses an intermediate without keyCertSign", () => {
    expect(check({ leaf: "leaf-nokcs", x5c: [pemDer("leaf-nokcs"), pemDer("inter-a-nokcs")] })).toBe(
      failed("intermediate_key_usage"),
    );
  });

  it("refuses an intermediate that is not a CA", () => {
    // leaf-a in the intermediate's place: CA false.
    expect(check({ x5c: [pemDer("leaf-a"), pemDer("leaf-a-noaaguid")] })).toBe(failed("intermediate_not_ca"));
  });

  it("refuses a path longer than an intermediate allows", () => {
    const x5c = [pemDer("leaf-deep"), pemDer("inter-a-deep"), pemDer("inter-a")];
    expect(check({ leaf: "leaf-deep", x5c })).toBe(failed("path_length_exceeded"));
  });

  it("refuses an expired or not yet valid leaf, judged at LastModified", () => {
    expect(check({}, { last_modified_ms: LEAF_TO + 1000 })).toBe(failed("outside_validity"));
    expect(check({}, { last_modified_ms: LEAF_FROM - 1000 })).toBe(failed("outside_validity"));
  });

  it("anchors at whatever certificate the release lists, if it may sign certificates", () => {
    const listed = (name: string) => [model({ roots: [b64u(pemDer(name))] })];
    expect(check({ x5c: [pemDer("leaf-a")] }, { models: listed("inter-a") })).toBe(ATTESTED);
    expect(check({ leaf: "leaf-nokcs", x5c: [pemDer("leaf-nokcs")] }, { models: listed("inter-a-nokcs") })).toBe(
      failed("chain_unverified"),
    );
  });

  it("holds a listed root to its own path length", () => {
    // Intermediate A (path length 0) listed as the root, with the deep intermediate below it.
    const models = [model({ roots: [b64u(pemDer("inter-a"))] })];
    expect(check({ leaf: "leaf-deep", x5c: [pemDer("leaf-deep"), pemDer("inter-a-deep")] }, { models })).toBe(
      failed("chain_unverified"),
    );
  });

  it("refuses a root that signs with an RSA key under 2048 bits", () => {
    const models = [model({ roots: [b64u(pemDer("root-rs1024"))] })];
    expect(check({ leaf: "leaf-rs1024" }, { models })).toBe(failed("chain_unverified"));
  });
});

describe("6. the statement's signature", () => {
  it("refuses a signature that does not verify", () => {
    expect(check({ tamperSig: true })).toBe(failed("bad_attestation_signature"));
  });

  it("refuses a signature by a key other than the leaf's", () => {
    expect(check({ signer: "leaf-nokcs", alg: -7 })).toBe(failed("bad_attestation_signature"));
  });

  it("refuses an algorithm that is not the leaf key's", () => {
    expect(check({ leaf: "leaf-a-p384", alg: -7 })).toBe(failed("bad_attestation_signature"));
    expect(check({ leaf: "leaf-a", alg: -35, signer: "leaf-a" })).toBe(failed("bad_attestation_signature"));
    expect(check({ leaf: "leaf-a", alg: -257 })).toBe(failed("bad_attestation_signature"));
  });

  it("refuses an algorithm outside the table", () => {
    expect(check({ alg: -9 })).toBe(failed("bad_attestation_signature"));
  });

  it("refuses a signature over other client data", () => {
    const k: Knobs = {};
    const good = ceremony(k);
    const other = ceremony({ clientData: { type: "webauthn.create", challenge: CHALLENGE, origin: ORIGIN, x: 1 } });
    const mixed = { ...good, client_data_json: other.client_data_json };
    expect(refusal(verifyKeeperEnrolment({ ...input(k), ceremony: mixed }))).toBe(failed("bad_attestation_signature"));
  });
});

describe("7. trusted and not restricted", () => {
  it("refuses a verified chain to a denied model", () => {
    expect(check({}, { models: [model({ status: "denied" })] })).toBe("model_denied");
    expect(check({ flags: UP | UV | AT | BE }, { models: [model({ status: "denied" })] })).toBe("model_denied");
  });

  it("refuses a verified chain to a model the install restricted", () => {
    expect(check({}, { restricted_aaguids: [AAGUID_A] })).toBe("model_denied");
    expect(check({}, { restricted_aaguids: [AAGUID_B] })).toBe(ATTESTED);
  });

  it("enrols a key that only claims a denied or restricted AAGUID at its flag class", () => {
    const denied = { models: [model({ status: "denied" })] };
    const restricted = { restricted_aaguids: [AAGUID_A] };
    const none = { fmt: "none", attStmt: new Map<number | string, CborIn>() };
    expect(check(none, denied)).toBe("device_bound:none");
    expect(check(none, restricted)).toBe("device_bound:none");
    expect(check({ ...none, flags: UP | UV | AT | BE }, restricted)).toBe("synced:none");
    expect(check({ fmt: "tpm" }, denied)).toBe("device_bound:format_not_read");
    // A packed chain that fails is no proof either way.
    expect(check({ tamperSig: true }, denied)).toBe(failed("bad_attestation_signature"));
    expect(check({}, { ...denied, last_modified_ms: LEAF_TO + 1000 })).toBe(failed("outside_validity"));
  });
});

describe("the estate's raised enrolment minimum", () => {
  const none = { fmt: "none", attStmt: new Map<number | string, CborIn>() };

  it("admits every class by default and at synced", () => {
    expect(check({ ...none, flags: UP | UV | AT | BE })).toBe("synced:none");
    expect(check({ ...none, flags: UP | UV | AT | BE }, { enrol_min: "synced" })).toBe("synced:none");
  });

  it("refuses a class below a raised minimum, and nothing at or above it", () => {
    expect(check({ ...none, flags: UP | UV | AT | BE }, { enrol_min: "device_bound" })).toBe("below_enrol_min");
    expect(check(none, { enrol_min: "device_bound" })).toBe("device_bound:none");
    expect(check(none, { enrol_min: "attested_hardware" })).toBe("below_enrol_min");
    expect(check({ flags: UP | UV | AT | BE }, { enrol_min: "attested_hardware" })).toBe("below_enrol_min");
    expect(check({}, { enrol_min: "attested_hardware" })).toBe(ATTESTED);
  });

  it("throws on a minimum that is not a class", () => {
    expect(() => check({}, { enrol_min: "hardware" as KeyClass })).toThrow(RangeError);
  });
});

describe("8. the claim and the id's history", () => {
  it("refuses a claim that names anything but this key", () => {
    const base = input();
    const claims = [
      { ...base.claim, spki: ED_KEY.spki },
      { ...base.claim, alg: -8 },
      { ...base.claim, aaguid: AAGUID_B },
      { ...base.claim, credential_id: b64u("another id") },
      { ...base.claim, credential_id: "not base64url!" },
      { ...base.claim, spki: "not base64url!" },
    ];
    for (const claim of claims) expect(refusal(verifyKeeperEnrolment({ ...base, claim }))).toBe("claim_mismatch");
    const ceremonyId = { ...base.ceremony, credential_id: b64u("another id") };
    expect(refusal(verifyKeeperEnrolment({ ...base, ceremony: ceremonyId }))).toBe("claim_mismatch");
  });

  it("refuses a ceremony and claim that agree on an id the key did not create", () => {
    const made = input({ credentialId: Buffer.from("the id the key made") });
    const id = b64u(CREDENTIAL_ID);
    const result = verifyKeeperEnrolment({
      ...made,
      ceremony: { ...made.ceremony, credential_id: id },
      claim: { ...made.claim, credential_id: id },
    });
    expect(refusal(result)).toBe("claim_mismatch");
  });

  it("refuses an id that was removed, or that a keeper holds", () => {
    const id = b64u(CREDENTIAL_ID);
    expect(check({}, { tombstoned_credential_ids: new Set([id]) })).toBe("credential_tombstoned");
    expect(check({}, { known_credential_ids: new Set([id]) })).toBe("credential_in_use");
    expect(check({}, { known_credential_ids: new Set([b64u("other")]) })).toBe(ATTESTED);
  });
});

describe("the order of the checks", () => {
  it("names the first failure", () => {
    // BS without BE, and a format nobody reads: the flags come first.
    expect(check({ flags: UP | UV | AT | BS, fmt: "none" })).toBe("bad_authenticator_data");
    // A key it cannot check, on a denied model: the key comes first.
    expect(check({ cose: new Map([...P256_KEY.cose, [3, -35]]) }, { models: [model({ status: "denied" })] })).toBe(
      "algorithm",
    );
    // A CA leaf on the wrong root: the leaf comes first.
    expect(check({ leaf: "leaf-a-ca" }, { models: [model({ roots: [b64u(pemDer("root-other"))] })] })).toBe(
      failed("leaf_is_ca"),
    );
    // Expired and denied: the chain comes first, and a failed chain proves no model.
    expect(check({}, { last_modified_ms: LEAF_TO + 1000, models: [model({ status: "denied" })] })).toBe(
      failed("outside_validity"),
    );
    // Denied and restricted and already in use: the model, then the id.
    const id = b64u(CREDENTIAL_ID);
    expect(
      check(
        {},
        { models: [model({ status: "denied" })], restricted_aaguids: [AAGUID_A], known_credential_ids: new Set([id]) },
      ),
    ).toBe("model_denied");
    // In use, and below the minimum: the id first.
    expect(
      check({ flags: UP | UV | AT | BE }, { known_credential_ids: new Set([id]), enrol_min: "device_bound" }),
    ).toBe("credential_in_use");
  });

  it("keeps two closed lists: enrolment refusals and attestation reasons", () => {
    expect(ENROLMENT_REFUSALS).toEqual([
      "bad_client_data",
      "wrong_type",
      "wrong_challenge",
      "wrong_origin",
      "cross_origin",
      "top_origin",
      "bad_attestation_object",
      "bad_authenticator_data",
      "wrong_rp_id",
      "user_not_present",
      "user_not_verified",
      "no_attested_credential",
      "algorithm",
      "bad_credential_key",
      "model_denied",
      "claim_mismatch",
      "credential_tombstoned",
      "credential_in_use",
      "below_enrol_min",
    ]);
    expect(ATTESTATION_REASONS).toEqual(["none", "self", "format_not_read", "unlisted_model", "chain_failed"]);
    expect(ATTESTATION_STATUSES).toEqual(["verified", ...ATTESTATION_REASONS]);
    expect(KEY_CLASSES).toEqual(["synced", "device_bound", "attested_hardware"]);
    for (const list of [
      ENROLMENT_REFUSALS,
      ATTESTATION_REASONS,
      ATTESTATION_STATUSES,
      ATTESTATION_FAULTS,
      KEY_CLASSES,
    ]) {
      expect(new Set(list).size).toBe(list.length);
      expect(Object.isFrozen(list)).toBe(true);
    }
    // The words that left: a synced key and an unread format enrol; a restricted model is model_denied.
    for (const gone of ["synced_credential", "attestation_format", "model_restricted", "bad_algorithm"]) {
      expect(ENROLMENT_REFUSALS as readonly string[]).not.toContain(gone);
    }
    // No fault is a refusal: a failed chain is a reason, never a refusal.
    for (const fault of ATTESTATION_FAULTS) expect(ENROLMENT_REFUSALS as readonly string[]).not.toContain(fault);
  });
});

describe("the trust data and the fold's inputs are not attacker input", () => {
  it("throws on a model listed twice or out of shape", () => {
    expect(() => check({}, { models: [model(), model()] })).toThrow(RangeError);
    expect(() => check({}, { models: [model({ status: "maybe" as "trusted" })] })).toThrow(RangeError);
    expect(() => check({}, { models: [model({ aaguid_ext: "sometimes" as "required" })] })).toThrow(RangeError);
    expect(() => check({}, { models: [model({ roots: [] })] })).toThrow(RangeError);
    expect(() => check({}, { models: [model({ roots: ["AAAA"] })] })).toThrow(RangeError);
  });

  it("throws on a malformed time or set", () => {
    expect(() => check({}, { last_modified_ms: -1 })).toThrow(RangeError);
    expect(() => check({}, { known_credential_ids: [] as unknown as Set<string> })).toThrow(RangeError);
    expect(() => check({}, { restricted_aaguids: [1] as unknown as string[] })).toThrow(RangeError);
  });

  it("formats an AAGUID as lower-case 8-4-4-4-12", () => {
    expect(formatAaguid(aaguidBytes(AAGUID_A))).toBe(AAGUID_A);
    expect(formatAaguid(Uint8Array.from({ length: 16 }, (_, i) => 0xf0 + (i % 16)))).toBe(
      "f0f1f2f3-f4f5-f6f7-f8f9-fafbfcfdfeff",
    );
  });
});

describe("attacker bytes", () => {
  // A mutated ceremony may now enrol at its flag class, so the property is that a mutation
  // never throws, refuses only with a word from the closed list, and never yields a verified model.
  const mutate = (object: Buffer, rand: Rand) => {
    let bytes = Buffer.from(object);
    const edits = rand.int(1, 3);
    for (let e = 0; e < edits && bytes.length > 0; e += 1) {
      const at = rand.int(0, bytes.length - 1);
      const choice = rand.int(0, 2);
      if (choice === 0) bytes[at] = (bytes[at] ?? 0) ^ (1 << rand.int(0, 7));
      else if (choice === 1) bytes = bytes.subarray(0, at);
      else bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from([rand.int(0, 255)]), bytes.subarray(at)]);
    }
    return bytes;
  };

  it.each<[string, Knobs]>([
    ["a verified chain", {}],
    ["a none ceremony", { fmt: "none", attStmt: new Map() }],
    ["an RS256 key", { key: RSA_KEY }],
  ])("never throw, refuse only from the closed list, and never prove a model, from %s", (_name, k) => {
    const base = input(k);
    const object = Buffer.from(base.ceremony.attestation_object, "base64url");
    property({ runs: 1000, seed: 0xa77e57 }, (rand) => {
      const bytes = mutate(object, rand);
      if (bytes.equals(object)) return;
      const result = verifyKeeperEnrolment({
        ...base,
        ceremony: { ...base.ceremony, attestation_object: b64u(bytes) },
      });
      if (!result.ok) {
        expect(ENROLMENT_REFUSALS).toContain(result.reason);
        return;
      }
      expect(result.attestation.status).not.toBe("verified");
      expect(result.key_class).not.toBe("attested_hardware");
      expect(result.aaguid_proven).toBe(false);
      expect(ATTESTATION_REASONS).toContain(result.attestation.status);
    });
  });
});

const CEREMONIES = join(FIXTURES, "ceremonies");

interface Recorded {
  readonly input: Omit<EnrolmentInput, "known_credential_ids" | "tombstoned_credential_ids">;
  readonly expect:
    | EnrolmentRefusal
    | { readonly key_class: KeyClass; readonly attestation: string; readonly backed_up?: boolean };
}

function replay(recorded: Recorded): EnrolmentResult {
  return verifyKeeperEnrolment({
    ...recorded.input,
    known_credential_ids: new Set(),
    tombstoned_credential_ids: new Set(),
  });
}

function expected(recorded: Recorded): string {
  const e = recorded.expect;
  return typeof e === "string" ? e : `${e.key_class}:${e.attestation}`;
}

// Synthetic creation ceremonies, one per format and class, written by tools/gen-attest-fixtures.sh ceremonies in the
// shapes platforms send. They stand until real ceremonies are recorded under `none` and `direct`.
describe("recorded ceremonies per format", () => {
  const files = existsSync(CEREMONIES) ? readdirSync(CEREMONIES).filter((f) => f.endsWith(".json")) : [];

  it("covers none, packed self, a packed chain, tpm, the platform formats, a synced none and an RS256 key", () => {
    expect(files.sort()).toEqual(
      [
        "android-key.json",
        "android-safetynet.json",
        "apple.json",
        "fido-u2f.json",
        "none.json",
        "packed-chain.json",
        "packed-self.json",
        "synced-none.json",
        "tpm-rs256.json",
      ].sort(),
    );
  });

  for (const file of files) {
    it(`gives the recorded verdict for ${file}`, () => {
      const recorded = JSON.parse(readFileSync(join(CEREMONIES, file), "utf8")) as Recorded;
      const result = replay(recorded);
      expect(refusal(result)).toBe(expected(recorded));
      if (typeof recorded.expect !== "string" && recorded.expect.backed_up !== undefined) {
        expect(result.ok && result.backed_up).toBe(recorded.expect.backed_up);
      }
    });
  }
});

// Real devices, recorded. Each file is one creation ceremony with the inputs the kernel saw and the verdict it must
// give. The directory holds only its README until the first hardware run records them.
describe("real-device fixtures", () => {
  const files = existsSync(DEVICES) ? readdirSync(DEVICES).filter((f) => f.endsWith(".json")) : [];

  it("has a home for them", () => {
    expect(existsSync(join(DEVICES, "README.md"))).toBe(true);
  });

  for (const file of files) {
    it(`gives the recorded verdict for ${file}`, () => {
      const recorded = JSON.parse(readFileSync(join(DEVICES, file), "utf8")) as Recorded;
      expect(refusal(replay(recorded))).toBe(expected(recorded));
    });
  }
});
