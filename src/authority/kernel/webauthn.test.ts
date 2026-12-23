import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { AUTHORITY_CTX } from "./body.js";
import { canon } from "./canon.js";
import { formatUtcSeconds } from "./clock.js";
import type { KeeperSig } from "./record.js";
import {
  ASSERTION_ALARMS,
  ASSERTION_REFUSALS,
  type AssertionInput,
  type AssertionRefusal,
  type AssertionResult,
  AUTH_DATA_BYTES,
  bodyChallenge,
  type CounterMark,
  isStrictDerEcdsa,
  KEEPER_ALGS,
  KEY_CLASSES,
  type KeyClass,
  MAX_CLIENT_DATA_BYTES,
  MAX_RSA_BITS,
  verifyKeeperAssertion,
} from "./webauthn.js";

// The keeper assertion check ("Assertion check" and "Counter rule").
//
// admits every passkey and holds each to its enrolled class.
//
// A keeper signs a body with a passkey. The browser or the bench asks the key for a WebAuthn assertion whose
// challenge is sha256(UTF-8(body_c14n)). The kernel accepts that signature only if every byte around it says it was
// made for this body, on the install's signing origin and relying party, by a person who was present and verified,
// by an authenticator whose backup-eligible flag is the one enrolled, under the algorithm the credential was enrolled
// with, and with a counter that follows its class's rule. Each refusal is one fixed word from a closed list.
//
// The real node:crypto is the oracle here: these tests make keys and sign the way an authenticator does.

const S = 1000;
const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);
const H = (c: string) => c.repeat(64);

const RP_ID = "sign.wd.example.test";
const ORIGIN = `https://${RP_ID}`;
const CONSOLE_HOST = "console.wd.example.test";
const PARTY = Object.freeze({ rp_id: RP_ID, origin: ORIGIN });

const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;
const AT = 0x40;
const ED = 0x80;

type Alg = -7 | -8 | -257;

interface TestKey {
  readonly alg: Alg;
  readonly privateKey: KeyObject;
  readonly spki: string;
}

function makeKey(alg: Alg, rsaBits = 2048): TestKey {
  const pair =
    alg === -7
      ? generateKeyPairSync("ec", { namedCurve: "P-256" })
      : alg === -8
        ? generateKeyPairSync("ed25519")
        : generateKeyPairSync("rsa", { modulusLength: rsaBits, publicExponent: 65537 });
  return {
    alg,
    privateKey: pair.privateKey,
    spki: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url"),
  };
}

const P256 = makeKey(-7);
const ED25519 = makeKey(-8);
const RSA2048 = makeKey(-257);
const CREDENTIAL_ID = Buffer.from("keeper-credential-0001").toString("base64url");

// A body with an exact link (suppress) or a floating link (veto), drafted at `createdMs`.
function body(link: "prev" | "anchor", createdMs = T0, over: Record<string, unknown> = {}): string {
  const target = { seq: 7, hash: H("b") };
  return canon({
    ctx: AUTHORITY_CTX,
    kind: link === "prev" ? "suppress" : "veto",
    instance_id: "prod-1",
    hub_account_id: "111122223333",
    generation: 1,
    epoch: 1,
    epoch_root: H("a"),
    link: link === "prev" ? { prev: target } : { anchor: target },
    created: formatUtcSeconds(createdMs),
    sign_by: formatUtcSeconds(createdMs + 900 * S),
    actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3",
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    note: "Signed by a keeper.",
    ...over,
  });
}

function challengeOf(bodyC14n: string): string {
  return createHash("sha256").update(bodyC14n, "utf8").digest("base64url");
}

function authData(flags: number, counter: number, rpId = RP_ID): Buffer {
  const out = Buffer.alloc(AUTH_DATA_BYTES);
  createHash("sha256").update(rpId, "utf8").digest().copy(out, 0);
  out[32] = flags;
  out.writeUInt32BE(counter, 33);
  return out;
}

function clientData(bodyC14n: string, over: Record<string, unknown> = {}, drop: string[] = []): Buffer {
  const c: Record<string, unknown> = { type: "webauthn.get", challenge: challengeOf(bodyC14n), origin: ORIGIN };
  c.crossOrigin = false;
  Object.assign(c, over);
  for (const k of drop) delete c[k];
  return Buffer.from(JSON.stringify(c), "utf8");
}

function signWith(key: TestKey, auth: Buffer, client: Buffer): Buffer {
  const data = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
  if (key.alg === -7) return sign("sha256", data, { key: key.privateKey, dsaEncoding: "der" });
  return key.alg === -257 ? sign("sha256", data, key.privateKey) : sign(null, data, key.privateKey);
}

interface Make {
  key?: TestKey;
  link?: "prev" | "anchor";
  created?: number;
  lastModified?: number;
  flags?: number;
  counter?: number;
  rpId?: string;
  client?: Buffer;
  auth?: Buffer;
  signature?: Buffer;
  mark?: CounterMark;
  bodyC14n?: string;
  credentialAlg?: number;
  credentialSpki?: string;
  // The stored class; BE in the default flags and the stored backup_eligible follow it.
  keyClass?: KeyClass;
}

function make(o: Make = {}): AssertionInput {
  const key = o.key ?? P256;
  const created = o.created ?? T0;
  const bodyC14n = o.bodyC14n ?? body(o.link ?? "prev", created);
  const keyClass = o.keyClass ?? "device_bound";
  const synced = keyClass === "synced";
  const auth = o.auth ?? authData(o.flags ?? UP | UV | (synced ? BE : 0), o.counter ?? 11, o.rpId);
  const client = o.client ?? clientData(bodyC14n);
  const signature = o.signature ?? signWith(key, auth, client);
  const sig: KeeperSig = {
    credential_id: CREDENTIAL_ID,
    authenticator_data: auth.toString("base64url"),
    client_data_json: client.toString("base64url"),
    signature: signature.toString("base64url"),
  };
  return {
    sig,
    body_c14n: bodyC14n,
    last_modified_ms: o.lastModified ?? created + 60 * S,
    credential: {
      credential_id: CREDENTIAL_ID,
      alg: o.credentialAlg ?? key.alg,
      spki: o.credentialSpki ?? key.spki,
      backup_eligible: synced,
      key_class: keyClass,
    },
    mark: o.mark ?? { last_counter: 10, last_counter_at: T0 - 3600 * S },
    party: PARTY,
  };
}

function outcome(r: AssertionResult): string {
  return r.ok ? `ok:${r.counter_outcome}` : r.reason;
}

const verdict = (o: Make = {}): string => outcome(verifyKeeperAssertion(make(o)));

// Re-signs after a change to the client data, so only the rule under test can refuse.
function withClient(over: Record<string, unknown>, drop: string[] = [], key: TestKey = P256): string {
  const b = body("prev");
  return verdict({ key, bodyC14n: b, client: clientData(b, over, drop) });
}

// ---------------------------------------------------------------------------------------------------------------

describe("the challenge", () => {
  it("is base64url of sha256 over the body's UTF-8 bytes, with no padding", () => {
    const b = body("prev");
    expect(bodyChallenge(b)).toBe(challengeOf(b));
    expect(bodyChallenge(b)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("matches the oracle for any text, including text outside ASCII", () => {
    const alphabet = ["a", "Z", "0", "-", "é", "漢", "😀", "\u0000", " ", '"', "\\"];
    property({ seed: 404, runs: 500 }, (rand) => {
      let text = "";
      const n = rand.int(0, 64);
      for (let i = 0; i < n; i += 1) text += rand.pick(alphabet);
      expect(bodyChallenge(text)).toBe(challengeOf(text));
    });
  });
});

describe("a good assertion", () => {
  for (const key of [P256, ED25519, RSA2048]) {
    it(`verifies for algorithm ${key.alg} and moves the counter mark to this record`, () => {
      const input = make({ key, counter: 11, lastModified: T0 + 60 * S });
      const r = verifyKeeperAssertion(input);
      expect(r).toEqual({
        ok: true,
        counter: 11,
        counter_outcome: "advanced",
        mark: { last_counter: 11, last_counter_at: T0 + 60 * S },
        key_class: "device_bound",
        backed_up: false,
      });
      expect(Object.isFrozen(r)).toBe(true);
    });
  }

  it("accepts client data with keys this check does not read, as browsers add them", () => {
    expect(withClient({ other_keys_can_be_added_here: "do not compare clientDataJSON against a template" })).toBe(
      "ok:advanced",
    );
    expect(withClient({}, ["crossOrigin"])).toBe("ok:advanced");
  });

  it("only these three algorithms are keeper algorithms", () => {
    expect([...KEEPER_ALGS]).toEqual([-7, -8, -257]);
  });

  it("does not change its input", () => {
    const input = make();
    const before = JSON.stringify(input);
    verifyKeeperAssertion(input);
    expect(JSON.stringify(input)).toBe(before);
  });
});

describe("the credential", () => {
  it("must be the one the signature names", () => {
    const input = make();
    const other = { ...input, credential: { ...input.credential, credential_id: "b3RoZXI" } };
    expect(outcome(verifyKeeperAssertion(other))).toBe("credential_mismatch");
  });
});

describe("the body", () => {
  it("must be an authority body, since created and the link are read from the signed text itself", () => {
    expect(verdict({ bodyC14n: canon({ hello: "world" }) })).toBe("bad_body");
    expect(verdict({ bodyC14n: '{"b":1,"a":2}' })).toBe("bad_body");
  });
});

describe("client data rules", () => {
  it("must be one strict JSON object in UTF-8, within the size cap", () => {
    const b = body("prev");
    const good = clientData(b);
    const cases: Buffer[] = [
      Buffer.from("not json"),
      Buffer.from("[]"),
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), good]),
      Buffer.from([0xff, 0xfe, 0x7b, 0x7d]),
      Buffer.concat([good, Buffer.from(" x")]),
      Buffer.from(`{"type":"webauthn.get","type":"webauthn.get","challenge":"${challengeOf(b)}","origin":"${ORIGIN}"}`),
      Buffer.from(JSON.stringify({ ...JSON.parse(good.toString()), pad: "x".repeat(MAX_CLIENT_DATA_BYTES) })),
    ];
    for (const client of cases) expect(verdict({ bodyC14n: b, client })).toBe("bad_client_data");
  });

  it("refuses a duplicated type, which a lenient parser would read as its last value", () => {
    const b = body("prev");
    const text = `{"type":"webauthn.create","type":"webauthn.get","challenge":"${challengeOf(b)}","origin":"${ORIGIN}"}`;
    expect(verdict({ bodyC14n: b, client: Buffer.from(text) })).toBe("bad_client_data");
  });

  it("type must be webauthn.get, so a creation ceremony is never an assertion", () => {
    expect(withClient({ type: "webauthn.create" })).toBe("wrong_type");
    expect(withClient({}, ["type"])).toBe("wrong_type");
    expect(withClient({ type: "payment.get" })).toBe("wrong_type");
  });

  it("challenge must be the hash of this body, spelled exactly", () => {
    const b = body("prev");
    const other = body("prev", T0 + S);
    expect(verdict({ bodyC14n: b, client: clientData(other) })).toBe("wrong_challenge");
    expect(withClient({ challenge: `${challengeOf(b)}=` })).toBe("wrong_challenge");
    expect(withClient({ challenge: Buffer.from(challengeOf(b), "base64url").toString("base64") })).toBe(
      "wrong_challenge",
    );
    expect(withClient({ challenge: createHash("sha256").update(b).digest("hex") })).toBe("wrong_challenge");
    expect(withClient({}, ["challenge"])).toBe("wrong_challenge");
  });

  it("origin must be the genesis signing origin, exactly", () => {
    for (const origin of [
      `https://${CONSOLE_HOST}`,
      `${ORIGIN}/`,
      `http://${RP_ID}`,
      `https://${RP_ID.toUpperCase()}`,
      `${ORIGIN}:443`,
      "",
      null,
      7,
    ]) {
      expect(withClient({ origin })).toBe("wrong_origin");
    }
    expect(withClient({}, ["origin"])).toBe("wrong_origin");
  });

  it("crossOrigin must be absent or false", () => {
    expect(withClient({ crossOrigin: true })).toBe("cross_origin");
    expect(withClient({ crossOrigin: "false" })).toBe("cross_origin");
    expect(withClient({ crossOrigin: 0 })).toBe("cross_origin");
    expect(withClient({ crossOrigin: null })).toBe("cross_origin");
    expect(withClient({ crossOrigin: false })).toBe("ok:advanced");
  });

  it("topOrigin must be absent, whatever it holds, because a frame inside another page is not the signer", () => {
    expect(withClient({ topOrigin: "https://elsewhere.example.test" })).toBe("top_origin");
    expect(withClient({ topOrigin: ORIGIN })).toBe("top_origin");
    expect(withClient({ topOrigin: null })).toBe("top_origin");
    expect(withClient({ crossOrigin: false, topOrigin: ORIGIN })).toBe("top_origin");
  });
});

describe("authenticator data and flags", () => {
  it("verifies the entire signed extension map and keeps the counter in the fixed header", () => {
    const header = authData(UP | UV | ED, 11);
    const outputs = Buffer.concat([Buffer.from([0xa1, 0x6b]), Buffer.from("hmac-secret"), Buffer.from([0xf5])]);
    const auth = Buffer.concat([header, outputs]);
    for (const key of [P256, ED25519, RSA2048]) {
      expect(verdict({ auth, key })).toBe("ok:advanced");
    }
    expect(verdict({ auth: Buffer.concat([header, Buffer.from([0xa0])]) })).toBe("ok:advanced");
    const changed = Buffer.from(auth);
    changed[changed.length - 1] = 0xf4;
    expect(verdict({ auth: changed, signature: signWith(P256, auth, clientData(body("prev"))) })).toBe("bad_signature");
  });

  it("requires exactly one bounded, canonical map when ED is set and no extra bytes otherwise", () => {
    const withOutputs = (bytes: number[], flags = UP | UV | ED) =>
      verdict({ auth: Buffer.concat([authData(flags, 11), Buffer.from(bytes)]) });
    expect(verdict({ auth: authData(UP | UV, 11).subarray(0, 36) })).toBe("bad_authenticator_data");
    expect(withOutputs([0xa0], UP | UV)).toBe("bad_authenticator_data");
    expect(withOutputs([0xa0], UP | UV | AT | ED)).toBe("bad_authenticator_data");
    expect(verdict({ flags: UP | UV | AT })).toBe("bad_authenticator_data");
    for (const bytes of [
      [],
      [0x80],
      [0xbf, 0xff],
      [0xa0, 0],
      [0xb8, 0],
      [0xa1, 1, 1],
      [0xa1, 0x61, 0x78],
      [0xa1, 0x61, 0xff, 1],
      [0xa1, 0x61, 0x78, 0xf7],
      [0xa1, 0x61, 0x78, 0xf9, 0x3c, 0],
      [0xa2, 0x61, 0x78, 1, 0x61, 0x78, 2],
      [0xa2, 0x61, 0x79, 1, 0x61, 0x78, 2],
    ])
      expect(withOutputs(bytes)).toBe("bad_authenticator_data");
    const sized = (n: number) => [0xa1, 0x61, 0x78, 0x59, n >> 8, n & 255, ...Buffer.alloc(n)];
    expect(withOutputs(sized(1024 - AUTH_DATA_BYTES - 6))).toBe("ok:advanced");
    expect(withOutputs(sized(1025 - AUTH_DATA_BYTES - 6))).toBe("bad_authenticator_data");
  });

  it("the relying party hash must be the genesis signing relying party", () => {
    expect(verdict({ rpId: CONSOLE_HOST })).toBe("wrong_rp_id");
    expect(verdict({ rpId: "wd.example.test" })).toBe("wrong_rp_id");
  });

  it("user presence and user verification must both be set", () => {
    expect(verdict({ flags: UV })).toBe("user_not_present");
    expect(verdict({ flags: UP })).toBe("user_not_verified");
    expect(verdict({ flags: 0 })).toBe("user_not_present");
  });

  it("backup-eligible must equal the enrolled backup-eligible, whatever the class", () => {
    expect(verdict({ flags: UP | UV | BE })).toBe("key_class_changed");
    expect(verdict({ flags: UP | UV | BE | BS })).toBe("key_class_changed");
    expect(verdict({ keyClass: "attested_hardware", flags: UP | UV | BE })).toBe("key_class_changed");
    expect(verdict({ keyClass: "synced", flags: UP | UV })).toBe("key_class_changed");
    expect(verdict({ keyClass: "synced", flags: UP | UV | 0x20 })).toBe("key_class_changed");
  });

  it("backup-state set with backup-eligible clear is malformed, for every class", () => {
    for (const keyClass of KEY_CLASSES) {
      expect(verdict({ keyClass, flags: UP | UV | BS })).toBe("bad_authenticator_data");
    }
    // Malformed before anything else in the authenticator data is read.
    expect(verdict({ flags: BS, rpId: CONSOLE_HOST })).toBe("bad_authenticator_data");
  });

  it("ignores the reserved flag bits, as the specification asks", () => {
    expect(verdict({ flags: UP | UV | 0x02 })).toBe("ok:advanced");
    expect(verdict({ flags: UP | UV | 0x20 })).toBe("ok:advanced");
  });
});

describe("algorithms and keys", () => {
  it("refuses any stored algorithm but -7 and -8", () => {
    for (const alg of [-35, -36, -37, -47, -258, 0, 7, Number.NaN]) {
      expect(verdict({ credentialAlg: alg })).toBe("bad_algorithm");
    }
    const input = make();
    const asString = { ...input, credential: { ...input.credential, alg: "-7" as unknown as number } };
    expect(outcome(verifyKeeperAssertion(asString))).toBe("bad_algorithm");
  });

  it("the stored key must be the algorithm's own key type, so a key is never read under another algorithm", () => {
    expect(verdict({ key: P256, credentialAlg: -8 })).toBe("bad_key");
    expect(verdict({ key: ED25519, credentialAlg: -7 })).toBe("bad_key");
    expect(verdict({ key: P256, credentialAlg: -257 })).toBe("bad_key");
    expect(verdict({ key: ED25519, credentialAlg: -257 })).toBe("bad_key");
    expect(verdict({ key: RSA2048, credentialAlg: -7 })).toBe("bad_key");
    expect(verdict({ key: RSA2048, credentialAlg: -8 })).toBe("bad_key");
  });

  it("refuses a key in any other form: another curve, a compressed point, an RSA key, junk", () => {
    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey;
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
    const compressed = (() => {
      const spki = Buffer.from(P256.spki, "base64url");
      const x = spki.subarray(27, 59);
      const y = spki.subarray(59, 91);
      const prefix = Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex");
      return Buffer.concat([prefix, Buffer.from([(y[31] ?? 0) & 1 ? 3 : 2]), x]).toString("base64url");
    })();
    const offCurve = (() => {
      const spki = Buffer.from(P256.spki, "base64url");
      spki[90] = (spki[90] ?? 0) ^ 1;
      return spki.toString("base64url");
    })();
    for (const spki of [
      p384.export({ type: "spki", format: "der" }).toString("base64url"),
      rsa.export({ type: "spki", format: "der" }).toString("base64url"),
      compressed,
      offCurve,
      `${P256.spki}AA`,
      "AAAA",
      "not base64url!",
      "",
    ]) {
      expect(verdict({ credentialSpki: spki })).toBe("bad_key");
    }
  });
});

describe("the signature", () => {
  it("must verify over authenticator data then the hash of the client data", () => {
    const b = body("prev");
    const auth = authData(UP | UV, 11);
    const client = clientData(b);
    const raw = Buffer.concat([auth, client]);
    const overRaw = sign("sha256", raw, { key: P256.privateKey, dsaEncoding: "der" });
    expect(verdict({ bodyC14n: b, auth, client, signature: overRaw })).toBe("bad_signature");
    expect(verdict({ signature: signWith(makeKey(-7), auth, client), bodyC14n: b, auth, client })).toBe(
      "bad_signature",
    );
  });

  it("covers the counter and the flags, so neither can be changed after signing", () => {
    const b = body("prev");
    const client = clientData(b);
    const signed = authData(UP | UV, 11);
    const signature = signWith(P256, signed, client);
    expect(verdict({ bodyC14n: b, client, signature, auth: authData(UP | UV, 12) })).toBe("bad_signature");
    expect(verdict({ bodyC14n: b, client, signature, auth: authData(UP | UV | 0x20, 11) })).toBe("bad_signature");
  });

  it("covers every byte of the client data", () => {
    const b = body("prev");
    const auth = authData(UP | UV, 11);
    const signature = signWith(P256, auth, clientData(b));
    expect(verdict({ bodyC14n: b, auth, signature, client: clientData(b, { extra: 1 }) })).toBe("bad_signature");
  });

  it("refuses an ECDSA signature that is not strict DER", () => {
    const b = body("prev");
    const auth = authData(UP | UV, 11);
    const client = clientData(b);
    const data = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
    const p1363 = sign("sha256", data, { key: P256.privateKey, dsaEncoding: "ieee-p1363" });
    const der = signWith(P256, auth, client);
    const trailing = Buffer.concat([der, Buffer.from([0])]);
    const longForm = Buffer.concat([Buffer.from([0x30, 0x81, der.length - 2]), der.subarray(2)]);
    const padded = (() => {
      // Prefix r with a needless zero byte: the same number, spelled a second way.
      const rLen = der[3] ?? 0;
      const r = der.subarray(4, 4 + rLen);
      const rest = der.subarray(4 + rLen);
      const body2 = Buffer.concat([Buffer.from([0x02, rLen + 1, 0x00]), r, rest]);
      return Buffer.concat([Buffer.from([0x30, body2.length]), body2]);
    })();
    for (const signature of [p1363, trailing, longForm, padded, Buffer.alloc(0), Buffer.from([0x30, 0x00])]) {
      expect(verdict({ bodyC14n: b, auth, client, signature })).toBe("bad_signature");
    }
  });

  it("reads strict DER itself, so the rule does not rest on the platform's DER reader alone", () => {
    const der = (r: number[], s: number[]): Uint8Array => {
      const inner = [0x02, r.length, ...r, 0x02, s.length, ...s];
      return Uint8Array.from([0x30, inner.length, ...inner]);
    };
    const big = [0x80, ...new Array<number>(31).fill(1)];
    expect(isStrictDerEcdsa(der([0x01, 0x02, 0x03], [0x04, 0x05, 0x06]))).toBe(true);
    expect(isStrictDerEcdsa(der([0x00, ...big], [0x7f, ...new Array<number>(31).fill(1)]))).toBe(true);
    expect(isStrictDerEcdsa(der([0x00], [0x01, 0x02, 0x03]))).toBe(false); // zero
    expect(isStrictDerEcdsa(der([0x00, 0x01, 0x02], [0x01, 0x02, 0x03]))).toBe(false); // needless leading zero
    expect(isStrictDerEcdsa(der([0x81, 0x02, 0x03], [0x01, 0x02, 0x03]))).toBe(false); // negative
    expect(isStrictDerEcdsa(der([0x01, ...big], [0x01, 0x02, 0x03]))).toBe(false); // 33 bytes without the zero
    const good = der([0x01, 0x02, 0x03], [0x04, 0x05, 0x06]);
    expect(isStrictDerEcdsa(Uint8Array.from([...good, 0x00]))).toBe(false); // trailing byte
    const wrongLength = Uint8Array.from(good);
    wrongLength[1] = (wrongLength[1] ?? 0) + 1;
    expect(isStrictDerEcdsa(wrongLength)).toBe(false);
    const wrongTag = Uint8Array.from(good);
    wrongTag[2] = 0x03;
    expect(isStrictDerEcdsa(wrongTag)).toBe(false);
  });

  it("accepts the high-S twin of an ECDSA signature, because authenticators do not normalise S", () => {
    const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    const b = body("prev");
    const auth = authData(UP | UV, 11);
    const client = clientData(b);
    const data = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
    const p1363 = sign("sha256", data, { key: P256.privateKey, dsaEncoding: "ieee-p1363" });
    const r = BigInt(`0x${p1363.subarray(0, 32).toString("hex")}`);
    const s = BigInt(`0x${p1363.subarray(32).toString("hex")}`);
    const derInt = (v: bigint): Buffer => {
      let hex = v.toString(16);
      if (hex.length % 2 === 1) hex = `0${hex}`;
      let bytes = Buffer.from(hex, "hex");
      if ((bytes[0] ?? 0) & 0x80) bytes = Buffer.concat([Buffer.from([0]), bytes]);
      return Buffer.concat([Buffer.from([0x02, bytes.length]), bytes]);
    };
    const twin = (sv: bigint): Buffer => {
      const inner = Buffer.concat([derInt(r), derInt(sv)]);
      return Buffer.concat([Buffer.from([0x30, inner.length]), inner]);
    };
    expect(verdict({ bodyC14n: b, auth, client, signature: twin(s) })).toBe("ok:advanced");
    expect(verdict({ bodyC14n: b, auth, client, signature: twin(n - s) })).toBe("ok:advanced");
  });

  it("refuses an Ed25519 signature whose scalar is not reduced, or of the wrong length", () => {
    const b = body("prev");
    const auth = authData(UP | UV, 11);
    const client = clientData(b);
    const good = signWith(ED25519, auth, client);
    const L = BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
    const sLe = good.subarray(32);
    const s = BigInt(`0x${Buffer.from(sLe).reverse().toString("hex")}`);
    const bumped = Buffer.from((s + L).toString(16).padStart(64, "0"), "hex").reverse();
    const malleated = Buffer.concat([good.subarray(0, 32), bumped]);
    expect(verdict({ key: ED25519, bodyC14n: b, auth, client, signature: good })).toBe("ok:advanced");
    expect(verdict({ key: ED25519, bodyC14n: b, auth, client, signature: malleated })).toBe("bad_signature");
    expect(verdict({ key: ED25519, bodyC14n: b, auth, client, signature: good.subarray(0, 63) })).toBe("bad_signature");
    expect(
      verdict({ key: ED25519, bodyC14n: b, auth, client, signature: Buffer.concat([good, Buffer.from([0])]) }),
    ).toBe("bad_signature");
  });
});

describe("the counter rule", () => {
  const LM_MARK = T0 + 600 * S;
  const mark = (last_counter: number, at = LM_MARK): CounterMark => ({ last_counter, last_counter_at: at });

  it("a key that keeps no counter reports zero every time and is accepted; the mark stays where it is", () => {
    const m = mark(0, T0 - 3600 * S);
    const r = verifyKeeperAssertion(make({ counter: 0, mark: m }));
    expect(r).toEqual({
      ok: true,
      counter: 0,
      counter_outcome: "no_counter",
      mark: m,
      key_class: "device_bound",
      backed_up: false,
    });
  });

  it("a key that starts counting after zero moves the mark", () => {
    const r = verifyKeeperAssertion(make({ counter: 1, mark: mark(0), lastModified: T0 + 60 * S }));
    expect(r).toEqual({
      ok: true,
      counter: 1,
      counter_outcome: "advanced",
      mark: { last_counter: 1, last_counter_at: T0 + 60 * S },
      key_class: "device_bound",
      backed_up: false,
    });
  });

  it("a strictly greater counter moves the mark, up to the largest 32-bit count", () => {
    expect(verdict({ counter: 11, mark: mark(10) })).toBe("ok:advanced");
    const r = verifyKeeperAssertion(make({ counter: 0xffffffff, mark: mark(10) }));
    expect(r.ok && r.counter).toBe(0xffffffff);
  });

  describe("two tabs signing at once: the record was drafted before the high mark landed", () => {
    it("an exact-link record is refused, sign again", () => {
      expect(verdict({ link: "prev", created: LM_MARK - 60 * S, counter: 10, mark: mark(10) })).toBe(
        "counter_not_increasing",
      );
      expect(verdict({ link: "prev", created: LM_MARK - 60 * S, counter: 3, mark: mark(10) })).toBe(
        "counter_not_increasing",
      );
    });

    it("a floating record is accepted, because a late veto must never be refused for landing late", () => {
      const m = mark(10);
      const r = verifyKeeperAssertion(make({ link: "anchor", created: LM_MARK - 60 * S, counter: 9, mark: m }));
      expect(r).toEqual({
        ok: true,
        counter: 9,
        counter_outcome: "parallel",
        mark: m,
        key_class: "device_bound",
        backed_up: false,
      });
      expect(verdict({ link: "anchor", created: LM_MARK - 60 * S, counter: 10, mark: m })).toBe("ok:parallel");
    });

    it("a record drafted in the same second the high mark landed is treated as a parallel tab", () => {
      expect(verdict({ link: "anchor", created: LM_MARK, counter: 9, mark: mark(10) })).toBe("ok:parallel");
      expect(verdict({ link: "prev", created: LM_MARK, counter: 9, mark: mark(10) })).toBe("counter_not_increasing");
    });
  });

  describe("a clone: the record was drafted after the high mark landed and still counts lower or equal", () => {
    for (const link of ["prev", "anchor"] as const) {
      it(`refuses a ${link === "prev" ? "exact" : "floating"} record and names the key cloned`, () => {
        for (const counter of [10, 9, 1, 0]) {
          expect(verdict({ link, created: LM_MARK + S, counter, mark: mark(10) })).toBe("key_cloned");
        }
      });
    }

    it("needs a real signature: a forged low counter is a bad signature, never a clone", () => {
      const b = body("prev", LM_MARK + 60 * S);
      const client = clientData(b);
      const signature = signWith(makeKey(-7), authData(UP | UV, 3), client);
      expect(verdict({ bodyC14n: b, client, counter: 3, signature, mark: mark(10) })).toBe("bad_signature");
    });

    it("needs every other check to pass first", () => {
      expect(verdict({ created: LM_MARK + 60 * S, counter: 3, mark: mark(10), flags: UP | UV | BE })).toBe(
        "key_class_changed",
      );
      expect(verdict({ created: LM_MARK + 60 * S, counter: 3, mark: mark(10), rpId: CONSOLE_HOST })).toBe(
        "wrong_rp_id",
      );
    });
  });

  it("follows a keeper's day: parallel tabs, a late veto, then a clone", () => {
    // Tab 1 drafts a suppress at t+0. Tab 2 drafts a veto at t+5. The key signs the veto first (counter 20) and the
    // suppress second (21). The suppress lands first, at t+60, and sets the mark. The veto lands from the mailbox at
    // t+300 with the lower counter: accepted. A third record signed after the mark with counter 22 lands at t+400. Then
    // a copy of the key signs a record drafted at t+900 with counter 21: a clone.
    let m: CounterMark = { last_counter: 19, last_counter_at: T0 - 86_400 * S };
    const step = (o: Make): string => {
      const r = verifyKeeperAssertion(make({ ...o, mark: m }));
      if (r.ok) m = r.mark;
      return outcome(r);
    };
    expect(step({ link: "prev", created: T0, counter: 21, lastModified: T0 + 60 * S })).toBe("ok:advanced");
    expect(m).toEqual({ last_counter: 21, last_counter_at: T0 + 60 * S });
    expect(step({ link: "anchor", created: T0 + 5 * S, counter: 20, lastModified: T0 + 300 * S })).toBe("ok:parallel");
    expect(m).toEqual({ last_counter: 21, last_counter_at: T0 + 60 * S });
    expect(step({ link: "prev", created: T0 + 5 * S, counter: 20, lastModified: T0 + 300 * S })).toBe(
      "counter_not_increasing",
    );
    expect(step({ link: "prev", created: T0 + 350 * S, counter: 22, lastModified: T0 + 400 * S })).toBe("ok:advanced");
    expect(step({ link: "anchor", created: T0 + 900 * S, counter: 21, lastModified: T0 + 960 * S })).toBe("key_cloned");
    expect(m).toEqual({ last_counter: 22, last_counter_at: T0 + 400 * S });
  });

  it("refuses a mark that is not a 32-bit count with a time, which only a broken fold could pass", () => {
    for (const bad of [
      { last_counter: -1, last_counter_at: T0 },
      { last_counter: 2 ** 32, last_counter_at: T0 },
      { last_counter: 1.5, last_counter_at: T0 },
      { last_counter: 1, last_counter_at: -1 },
      { last_counter: 1, last_counter_at: Number.NaN },
    ]) {
      expect(() => verifyKeeperAssertion(make({ mark: bad }))).toThrow(RangeError);
    }
    const input = make();
    expect(() => verifyKeeperAssertion({ ...input, last_modified_ms: 1.5 })).toThrow(RangeError);
  });
});

describe("order and shape of refusals", () => {
  it("the first failing check names itself", () => {
    const b = body("prev");
    const both = clientData(b, { type: "webauthn.create", origin: "https://elsewhere.example.test" });
    expect(verdict({ bodyC14n: b, client: both })).toBe("wrong_type");
    expect(verdict({ flags: UV | BE })).toBe("user_not_present");
    expect(verdict({ flags: UP | UV | BE, credentialAlg: -35 })).toBe("key_class_changed");
    expect(verdict({ credentialAlg: -35, signature: Buffer.alloc(8) })).toBe("bad_algorithm");
    expect(verdict({ credentialAlg: -257, signature: Buffer.alloc(8) })).toBe("bad_key");
    expect(verdict({ flags: UP | BS })).toBe("bad_authenticator_data");
    const wrongEverything = make({ rpId: CONSOLE_HOST, flags: 0, signature: Buffer.alloc(8) });
    expect(
      outcome(verifyKeeperAssertion({ ...wrongEverything, party: { rp_id: RP_ID, origin: "https://x.test" } })),
    ).toBe("wrong_origin");
  });

  it("every refusal is a word from the closed list, and no result carries input text", () => {
    const words = new Set<string>(ASSERTION_REFUSALS);
    const marker = "zz-attacker-text-zz";
    property({ seed: 4, runs: 400 }, (rand) => {
      const b = body(rand.chance(0.5) ? "prev" : "anchor", T0 + rand.int(0, 2000) * S);
      const over: Record<string, unknown> = {};
      if (rand.chance(0.2)) over.type = rand.pick(["webauthn.create", marker]);
      if (rand.chance(0.2)) over.origin = rand.pick([marker, `https://${CONSOLE_HOST}`]);
      if (rand.chance(0.1)) over.crossOrigin = rand.pick([true, marker]);
      if (rand.chance(0.1)) over.topOrigin = marker;
      if (rand.chance(0.1)) over.challenge = marker;
      const key = rand.chance(0.5) ? P256 : ED25519;
      const o: Make = {
        key,
        bodyC14n: b,
        client: clientData(b, over),
        flags: rand.pick([UP | UV, UP, UV, UP | UV | BE, UP | UV | AT, UP | UV | 0x20]),
        counter: rand.int(0, 30),
        rpId: rand.chance(0.9) ? RP_ID : CONSOLE_HOST,
        mark: { last_counter: rand.int(0, 20), last_counter_at: T0 + rand.int(0, 2000) * S },
        lastModified: T0 + rand.int(1000, 3000) * S,
      };
      if (rand.chance(0.1)) o.credentialAlg = rand.pick([-257, -7, -8]);
      const r = verifyKeeperAssertion(make(o));
      if (!r.ok) expect(words.has(r.reason)).toBe(true);
      expect(JSON.stringify(r)).not.toContain(marker);
    });
  });

  it("never throws and never accepts for arbitrary signature fields", () => {
    const b64 = (rand: { int(lo: number, hi: number): number }, max: number): string => {
      const n = rand.int(0, max);
      const bytes = Buffer.alloc(n);
      for (let i = 0; i < n; i += 1) bytes[i] = rand.int(0, 255);
      return bytes.toString("base64url");
    };
    const base = make();
    property({ seed: 44, runs: 1500 }, (rand) => {
      const sig: KeeperSig = {
        credential_id: base.sig.credential_id,
        authenticator_data: rand.chance(0.5) ? b64(rand, 80) : base.sig.authenticator_data,
        client_data_json: rand.chance(0.5) ? b64(rand, 300) : base.sig.client_data_json,
        signature: rand.chance(0.7) ? b64(rand, 80) : base.sig.signature,
      };
      if (
        sig.authenticator_data === base.sig.authenticator_data &&
        sig.client_data_json === base.sig.client_data_json
      ) {
        if (sig.signature === base.sig.signature) return;
      }
      const r = verifyKeeperAssertion({ ...base, sig });
      expect(r.ok).toBe(false);
    });
  });

  it("refuses base64url that is not in its one canonical spelling", () => {
    const input = make();
    const respell = (s: string): string => `${s}=`;
    for (const field of ["authenticator_data", "client_data_json", "signature"] as const) {
      const sig = { ...input.sig, [field]: respell(input.sig[field]) };
      const r = verifyKeeperAssertion({ ...input, sig });
      expect(r.ok).toBe(false);
    }
  });

  it("names the refusal words the fold and the mutation check rely on", () => {
    const expected: AssertionRefusal[] = [
      "credential_mismatch",
      "bad_body",
      "bad_client_data",
      "wrong_type",
      "wrong_challenge",
      "wrong_origin",
      "cross_origin",
      "top_origin",
      "bad_authenticator_data",
      "wrong_rp_id",
      "user_not_present",
      "user_not_verified",
      "key_class_changed",
      "bad_algorithm",
      "bad_key",
      "bad_signature",
      "counter_not_increasing",
      "key_cloned",
    ];
    expect([...ASSERTION_REFUSALS]).toEqual(expected);
    expect(Object.isFrozen(ASSERTION_REFUSALS)).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// key classes.

describe("key classes", () => {
  it("names exactly three classes", () => {
    expect([...KEY_CLASSES]).toEqual(["synced", "device_bound", "attested_hardware"]);
    expect(Object.isFrozen(KEY_CLASSES)).toBe(true);
  });

  it("a synced key is accepted with BE set at enrolment and in the assertion, and the result names its class", () => {
    const r = verifyKeeperAssertion(make({ keyClass: "synced", flags: UP | UV | BE }));
    expect(r).toMatchObject({ ok: true, counter_outcome: "advanced", key_class: "synced", backed_up: false });
  });

  it("each class is accepted when the assertion's BE matches the enrolment, and echoed in the result", () => {
    for (const keyClass of KEY_CLASSES) {
      for (const key of [P256, ED25519, RSA2048]) {
        const r = verifyKeeperAssertion(make({ key, keyClass }));
        expect(r).toMatchObject({ ok: true, key_class: keyClass, counter_outcome: "advanced" });
      }
    }
  });

  it("backup-state turning on is accepted and reported, never refused", () => {
    const before = verifyKeeperAssertion(make({ keyClass: "synced", flags: UP | UV | BE, counter: 11 }));
    const after = verifyKeeperAssertion(make({ keyClass: "synced", flags: UP | UV | BE | BS, counter: 12 }));
    expect(before).toMatchObject({ ok: true, backed_up: false });
    expect(after).toMatchObject({ ok: true, backed_up: true, counter_outcome: "advanced" });
  });

  it("is read from the stored credential, never from the assertion: flags cannot upgrade or downgrade a class", () => {
    // A synced key answering with BE clear claims to be device-bound; a device-bound key answering with BE set claims
    // to be synced. Both are something other than the enrolled authenticator.
    expect(
      verdict({ keyClass: "synced", flags: UP | UV, counter: 3, mark: { last_counter: 10, last_counter_at: 0 } }),
    ).toBe("key_class_changed");
    expect(verdict({ flags: UP | UV | BE, counter: 3, mark: { last_counter: 10, last_counter_at: 0 } })).toBe(
      "key_class_changed",
    );
  });

  it("a flag changed after signing is refused either way: a class change, or else a bad signature", () => {
    const b = body("prev");
    const client = clientData(b);
    const signature = signWith(P256, authData(UP | UV | BE, 11), client);
    expect(verdict({ bodyC14n: b, client, signature, auth: authData(UP | UV, 11), keyClass: "synced" })).toBe(
      "key_class_changed",
    );
    // The class check runs before the signature and needs none; it only ever refuses. A flag changed on a matching
    // class still fails the signature.
    const sig2 = signWith(P256, authData(UP | UV, 11), client);
    expect(
      verdict({ bodyC14n: b, client, signature: sig2, auth: authData(UP | UV | BS | BE, 11), keyClass: "synced" }),
    ).toBe("bad_signature");
  });

  it("throws for a stored class the fold could never hold: unknown, or disagreeing with the stored BE", () => {
    const input = make();
    const bad: unknown[] = [
      { backup_eligible: true, key_class: "device_bound" },
      { backup_eligible: true, key_class: "attested_hardware" },
      { backup_eligible: false, key_class: "hardware" },
      { backup_eligible: "false", key_class: "device_bound" },
      { backup_eligible: 0, key_class: "device_bound" },
      { backup_eligible: false, key_class: undefined },
    ];
    for (const over of bad) {
      const credential = { ...input.credential, ...(over as object) } as typeof input.credential;
      expect(() => verifyKeeperAssertion({ ...input, credential })).toThrow(RangeError);
    }
    // A key capped at synced because no attestation authenticated its clear BE is sound: synced may hold either BE.
    const capped = { ...input.credential, backup_eligible: false, key_class: "synced" } as typeof input.credential;
    expect(() => verifyKeeperAssertion({ ...input, credential: capped })).not.toThrow();
  });

  it("names the alarm the fold raises for a class change (high) beside a clone (critical)", () => {
    expect(ASSERTION_ALARMS).toEqual({
      key_class_changed: { code: "KEEPER_KEY_CLASS_CHANGED", severity: "high" },
      key_cloned: { code: "KEEPER_KEY_CLONED", severity: "critical" },
    });
    expect(Object.isFrozen(ASSERTION_ALARMS)).toBe(true);
    for (const word of Object.keys(ASSERTION_ALARMS)) expect(ASSERTION_REFUSALS).toContain(word);
  });
});

describe("the counter rule per class", () => {
  const LM_MARK = T0 + 600 * S;
  const mark = (last_counter: number, at = LM_MARK): CounterMark => ({ last_counter, last_counter_at: at });

  it("a synced key with a falling or equal counter is a synced copy, never a clone, and its mark does not move", () => {
    for (const link of ["prev", "anchor"] as const) {
      for (const created of [LM_MARK - 60 * S, LM_MARK, LM_MARK + 60 * S]) {
        for (const counter of [10, 9, 1, 0]) {
          const m = mark(10);
          const r = verifyKeeperAssertion(make({ keyClass: "synced", link, created, counter, mark: m }));
          expect(r).toEqual({
            ok: true,
            counter,
            counter_outcome: "synced_copy",
            mark: m,
            key_class: "synced",
            backed_up: false,
          });
        }
      }
    }
  });

  it("a synced key with a rising counter moves the mark, and one that never counts stays no_counter", () => {
    expect(verdict({ keyClass: "synced", counter: 11, mark: mark(10) })).toBe("ok:advanced");
    expect(verdict({ keyClass: "synced", counter: 0, mark: mark(0) })).toBe("ok:no_counter");
  });

  for (const keyClass of ["device_bound", "attested_hardware"] as const) {
    it(`a ${keyClass} key with a falling counter after the mark stays key_cloned`, () => {
      for (const link of ["prev", "anchor"] as const) {
        for (const counter of [10, 9, 0]) {
          expect(verdict({ keyClass, link, created: LM_MARK + S, counter, mark: mark(10) })).toBe("key_cloned");
        }
      }
    });

    it(`a ${keyClass} key keeps the two-tab rule exactly`, () => {
      expect(verdict({ keyClass, link: "prev", created: LM_MARK, counter: 9, mark: mark(10) })).toBe(
        "counter_not_increasing",
      );
      expect(verdict({ keyClass, link: "anchor", created: LM_MARK, counter: 9, mark: mark(10) })).toBe("ok:parallel");
    });
  }

  it("a synced copy needs a real signature too: a forged low counter is a bad signature", () => {
    const b = body("prev", LM_MARK + 60 * S);
    const client = clientData(b);
    const signature = signWith(makeKey(-7), authData(UP | UV | BE, 3), client);
    expect(verdict({ keyClass: "synced", bodyC14n: b, client, counter: 3, signature, mark: mark(10) })).toBe(
      "bad_signature",
    );
  });
});

describe("RS256 keys", () => {
  const rsaSpki = (bits: number, publicExponent = 65537): string =>
    generateKeyPairSync("rsa", { modulusLength: bits, publicExponent })
      .publicKey.export({ type: "spki", format: "der" })
      .toString("base64url");

  it("a 2048-bit key verifies, and so does a larger one", () => {
    expect(verdict({ key: RSA2048 })).toBe("ok:advanced");
    expect(verdict({ key: makeKey(-257, 3072) })).toBe("ok:advanced");
  });

  it("a key below 2048 bits is bad_key, even with a good signature", () => {
    const small = makeKey(-257, 1024);
    expect(verdict({ key: small })).toBe("bad_key");
    const almost = makeKey(-257, 2040);
    expect(verdict({ key: almost })).toBe("bad_key");
  });

  it("a key above the size bound is bad_key", () => {
    expect(MAX_RSA_BITS).toBe(8192);
    // A synthetic SPKI for a 8200-bit modulus: the size check refuses it before the platform reads it.
    const n = Buffer.concat([Buffer.from([0x00, 0x80]), Buffer.alloc(1024, 0x01)]);
    const der = (tag: number, body: Buffer): Buffer => {
      const len =
        body.length < 128 ? Buffer.from([body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 255]);
      return Buffer.concat([Buffer.from([tag]), len, body]);
    };
    const rsaKey = der(0x30, Buffer.concat([der(0x02, n), der(0x02, Buffer.from([1, 0, 1]))]));
    const algId = Buffer.from("300d06092a864886f70d0101010500", "hex");
    const spki = der(0x30, Buffer.concat([algId, der(0x03, Buffer.concat([Buffer.from([0]), rsaKey]))]));
    expect(verdict({ key: RSA2048, credentialSpki: spki.toString("base64url") })).toBe("bad_key");
  });

  it("only exponent 65537, in the one canonical SPKI spelling", () => {
    expect(verdict({ key: RSA2048, credentialSpki: rsaSpki(2048, 3) })).toBe("bad_key");
    const spki = Buffer.from(RSA2048.spki, "base64url");
    // The rsaEncryption identifier without its NULL parameter: another spelling of the same key.
    const algNull = Buffer.from("300d06092a864886f70d0101010500", "hex");
    expect(spki.subarray(4, 4 + algNull.length).equals(algNull)).toBe(true);
    const rest = spki.subarray(4 + algNull.length);
    const algNoNull = Buffer.from("300b06092a864886f70d010101", "hex");
    const inner = Buffer.concat([algNoNull, rest]);
    const respelled = Buffer.concat([Buffer.from([0x30, 0x82, inner.length >> 8, inner.length & 255]), inner]);
    expect(verdict({ key: RSA2048, credentialSpki: respelled.toString("base64url") })).toBe("bad_key");
    // The outer length in three bytes where two suffice: not DER.
    const longLen = Buffer.concat([Buffer.from([0x30, 0x83, 0x00]), spki.subarray(2)]);
    expect(verdict({ key: RSA2048, credentialSpki: longLen.toString("base64url") })).toBe("bad_key");
    expect(verdict({ key: RSA2048, credentialSpki: `${RSA2048.spki}AA` })).toBe("bad_key");
    // An RSA-PSS key is not an RS256 key.
    const pss = generateKeyPairSync("rsa-pss", { modulusLength: 2048 }).publicKey;
    expect(
      verdict({ key: RSA2048, credentialSpki: pss.export({ type: "spki", format: "der" }).toString("base64url") }),
    ).toBe("bad_key");
  });

  it("a signature must be exactly the modulus length and PKCS #1 v1.5 over SHA-256", () => {
    const b = body("prev");
    const auth = authData(UP | UV, 11);
    const client = clientData(b);
    const good = signWith(RSA2048, auth, client);
    expect(good.length).toBe(256);
    expect(verdict({ key: RSA2048, bodyC14n: b, auth, client, signature: good })).toBe("ok:advanced");
    const padded = Buffer.concat([Buffer.from([0]), good]);
    expect(verdict({ key: RSA2048, bodyC14n: b, auth, client, signature: padded })).toBe("bad_signature");
    if (good[0] === 0) {
      expect(verdict({ key: RSA2048, bodyC14n: b, auth, client, signature: good.subarray(1) })).toBe("bad_signature");
    }
    const data = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
    const sha512 = sign("sha512", data, RSA2048.privateKey);
    expect(verdict({ key: RSA2048, bodyC14n: b, auth, client, signature: sha512 })).toBe("bad_signature");
    const other = signWith(makeKey(-257), auth, client);
    expect(verdict({ key: RSA2048, bodyC14n: b, auth, client, signature: other })).toBe("bad_signature");
  });

  it("never throws and never accepts for arbitrary RSA signature bytes", () => {
    const base = make({ key: RSA2048 });
    property({ seed: 257, runs: 200 }, (rand) => {
      const n = rand.pick([0, 1, 255, 256, 257, 512]);
      const bytes = Buffer.alloc(n);
      for (let i = 0; i < n; i += 1) bytes[i] = rand.int(0, 255);
      const r = verifyKeeperAssertion({ ...base, sig: { ...base.sig, signature: bytes.toString("base64url") } });
      expect(r).toEqual({ ok: false, reason: "bad_signature" });
    });
  });
});

describe("recorded assertions, one per class rule (synthetic until cloud run authority 7.15)", () => {
  interface FixtureCase {
    readonly name: string;
    readonly input: AssertionInput;
    readonly expect: { readonly outcome?: string; readonly backed_up?: boolean; readonly refusal?: string };
  }
  const file = fileURLToPath(new URL("./__fixtures__/webauthn/assertions.v1.json", import.meta.url));
  const fixtures = JSON.parse(readFileSync(file, "utf8")) as { readonly cases: readonly FixtureCase[] };

  it("covers every class, RS256 at 2048 bits and the new refusals", () => {
    const classes = new Set(fixtures.cases.map((c) => c.input.credential.key_class));
    expect([...classes].sort()).toEqual([...KEY_CLASSES].sort());
    const results = new Set(fixtures.cases.map((c) => c.expect.refusal ?? c.expect.outcome));
    for (const word of ["key_class_changed", "bad_authenticator_data", "synced_copy", "key_cloned", "bad_key"]) {
      expect(results).toContain(word);
    }
    expect(fixtures.cases.some((c) => c.input.credential.alg === -257 && c.expect.outcome === "advanced")).toBe(true);
  });

  for (const c of fixtures.cases) {
    it(c.name, () => {
      const r = verifyKeeperAssertion(c.input);
      if (c.expect.refusal !== undefined) {
        expect(r).toEqual({ ok: false, reason: c.expect.refusal });
        return;
      }
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(r.counter_outcome).toBe(c.expect.outcome);
      expect(r.backed_up).toBe(c.expect.backed_up);
      expect(r.key_class).toBe(c.input.credential.key_class);
      if (r.counter_outcome !== "advanced") expect(r.mark).toEqual(c.input.mark);
    });
  }
});
