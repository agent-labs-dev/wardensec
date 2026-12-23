import { createHash, sign as cryptoSign, generateKeyPairSync, type KeyObject, randomBytes, verify } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { cborMap, fakeRegistrar, type RegistrarFlags } from "../signer/__fixtures__/browser.js";
import {
  type Assertion,
  assertionSignCount,
  challengeFor,
  type StoredCredential,
  verifyAssertion,
  verifyAttestation,
  type WebAuthnAlg,
} from "./webauthn.js";

// Observe the real verifier so a strict crypto backend cannot mask a missing format check.
vi.mock("node:crypto", async (load) => {
  const crypto = await load<typeof import("node:crypto")>();
  return { ...crypto, verify: vi.fn(crypto.verify) };
});

const RP = "wardensec.example.com";
const HASH = createHash("sha256").update("a decision body").digest("hex");

interface Over {
  flags?: number;
  rp?: string;
  origin?: string;
  type?: string;
  challenge?: string;
  crossOrigin?: unknown;
  topOrigin?: unknown;
  counter?: number;
  extraAuth?: Buffer;
}

function authenticator(kind: "ec" | "rsa" | "ed25519", rsaBits = 2048) {
  const pair =
    kind === "ec"
      ? generateKeyPairSync("ec", { namedCurve: "P-256" })
      : kind === "rsa"
        ? generateKeyPairSync("rsa", { modulusLength: rsaBits })
        : generateKeyPairSync("ed25519");
  const alg: WebAuthnAlg = kind === "ec" ? -7 : kind === "rsa" ? -257 : -8;
  const credential: StoredCredential = {
    id: randomBytes(24).toString("base64url"),
    alg,
    public_key: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  };
  const sign = (hash: string, over: Over = {}, key: KeyObject = pair.privateKey): Assertion => {
    const count = Buffer.alloc(4);
    count.writeUInt32BE(over.counter ?? 0, 0);
    const auth = Buffer.concat([
      createHash("sha256")
        .update(over.rp ?? RP)
        .digest(),
      Buffer.from([over.flags ?? 0x05]),
      count,
      ...(over.extraAuth === undefined ? [] : [over.extraAuth]),
    ]);
    const client = Buffer.from(
      JSON.stringify({
        type: over.type ?? "webauthn.get",
        challenge: over.challenge ?? challengeFor(hash),
        origin: over.origin ?? `https://${RP}`,
        ...(over.crossOrigin === undefined ? {} : { crossOrigin: over.crossOrigin }),
        ...(over.topOrigin === undefined ? {} : { topOrigin: over.topOrigin }),
      }),
    );
    const data = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
    const signature = kind === "ed25519" ? cryptoSign(null, data, key) : cryptoSign("sha256", data, key);
    return {
      credential_id: credential.id,
      authenticator_data: auth.toString("base64url"),
      client_data_json: client.toString("base64url"),
      signature: signature.toString("base64url"),
    };
  };
  return { credential, sign, privateKey: pair.privateKey };
}

const expected = { challenge: challengeFor(HASH), rpId: RP, origin: `https://${RP}` };

describe("verifyAssertion", () => {
  it("verifies ES256, RS256 and Ed25519 assertions over the body hash", () => {
    for (const kind of ["ec", "rsa", "ed25519"] as const) {
      const a = authenticator(kind);
      expect(verifyAssertion(a.sign(HASH), a.credential, expected), kind).toEqual({ ok: true });
    }
  });

  it("reads the signed counter and verifies all bytes of an assertion with extension outputs", () => {
    const ec = authenticator("ec");
    const extraAuth = cborMap([[Buffer.from("\x6bhmac-secret"), Buffer.from([0xf5])]]);
    const signed = ec.sign(HASH, { flags: 0x85, counter: 8, extraAuth });
    expect(assertionSignCount(signed)).toBe(8);
    expect(verifyAssertion(signed, ec.credential, expected)).toEqual({ ok: true });
    expect(verifyAssertion(signed, ec.credential, { ...expected, lastSignCount: 8 })).toEqual({
      ok: false,
      why: "sign_count",
    });
    const altered = Buffer.from(signed.authenticator_data, "base64url");
    altered[altered.length - 1] = 0xf4;
    expect(
      verifyAssertion({ ...signed, authenticator_data: altered.toString("base64url") }, ec.credential, expected),
    ).toEqual({ ok: false, why: "signature" });
    for (const [flags, bytes] of [
      [0x05, [0xa0]],
      [0xc5, [0xa0]],
      [0x85, []],
      [0x85, [0xa0, 0]],
      [0x85, [0x81, 0xf5]],
      [0x85, [0xa1, 0x61, 0x78]],
    ] as const) {
      const bad = ec.sign(HASH, { flags, extraAuth: Buffer.from(bytes) });
      expect(verifyAssertion(bad, ec.credential, expected)).toEqual({ ok: false, why: "bad_authenticator_data" });
      expect(assertionSignCount(bad)).toBeNull();
    }
  });

  it("rejects a redundant leading zero in the ECDSA R integer before crypto verification", () => {
    const ec = authenticator("ec");
    const valid = ec.sign(HASH);
    expect(verifyAssertion(valid, ec.credential, expected)).toEqual({ ok: true });
    expect(verify).toHaveBeenCalledTimes(1);

    // Preserve both integer values and fix the sequence and R lengths after adding the extra zero.
    const der = Buffer.from(valid.signature, "base64url");
    const padded = Buffer.concat([der.subarray(0, 4), Buffer.of(0), der.subarray(4)]);
    padded[1] = padded.length - 2;
    padded[3] = der.readUInt8(3) + 1;
    const assertion = { ...valid, signature: padded.toString("base64url") };
    expect(verifyAssertion(assertion, ec.credential, expected)).toEqual({ ok: false, why: "signature" });
    expect(verify).toHaveBeenCalledTimes(1);
  });

  it("names the first thing that does not hold", () => {
    const a = authenticator("ec");
    const other = authenticator("ec");
    const cases: [Assertion, string][] = [
      [{ ...a.sign(HASH), credential_id: other.credential.id }, "credential"],
      [{ ...a.sign(HASH), client_data_json: Buffer.from("not json").toString("base64url") }, "client_data"],
      [a.sign(HASH, { type: "webauthn.create" }), "type"],
      [a.sign(HASH, { challenge: challengeFor("0".repeat(64)) }), "challenge"],
      [a.sign(HASH, { origin: "https://evil.example.com" }), "origin"],
      [a.sign(HASH, { crossOrigin: true }), "origin"],
      [a.sign(HASH, { rp: "evil.example.com" }), "rp_id"],
      [a.sign(HASH, { flags: 0x04 }), "user_present"],
      [a.sign(HASH, { flags: 0x01 }), "user_verified"],
      [a.sign(HASH, {}, other.privateKey), "signature"],
    ];
    for (const [assertion, why] of cases) {
      expect(verifyAssertion(assertion, a.credential, expected), why).toEqual({ ok: false, why });
    }
    const tampered = a.sign(HASH);
    const bytes = Buffer.from(tampered.signature, "base64url");
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff;
    expect(verifyAssertion({ ...tampered, signature: bytes.toString("base64url") }, a.credential, expected)).toEqual({
      ok: false,
      why: "signature",
    });
  });

  it("refuses a key that does not match its registered algorithm, and RSA under 2048 bits", () => {
    const ec = authenticator("ec");
    expect(verifyAssertion(ec.sign(HASH), { ...ec.credential, alg: -257 }, expected)).toEqual({
      ok: false,
      why: "key",
    });
    const weak = authenticator("rsa", 1024);
    expect(verifyAssertion(weak.sign(HASH), weak.credential, expected)).toEqual({ ok: false, why: "key" });
    expect(verifyAssertion(ec.sign(HASH), { ...ec.credential, public_key: "AAAA".repeat(20) }, expected)).toEqual({
      ok: false,
      why: "key",
    });
  });

  it("rejects non-boolean crossOrigin, topOrigin, malformed authData, non-canonical base64url, non-strict signatures, and signCount rollbacks", () => {
    const ec = authenticator("ec");
    const ed = authenticator("ed25519");
    const rsa = authenticator("rsa");

    // crossOrigin must be strictly absent or boolean false; topOrigin must be absent.
    expect(verifyAssertion(ec.sign(HASH, { crossOrigin: "false" }), ec.credential, expected)).toEqual({
      ok: false,
      why: "origin",
    });
    expect(verifyAssertion(ec.sign(HASH, { topOrigin: "https://evil.example" }), ec.credential, expected)).toEqual({
      ok: false,
      why: "origin",
    });

    // Reject unflagged trailing bytes, AT, ED without a map, and BS without BE.
    expect(verifyAssertion(ec.sign(HASH, { extraAuth: Buffer.from([0x00]) }), ec.credential, expected)).toEqual({
      ok: false,
      why: "bad_authenticator_data",
    });
    for (const flags of [0x45, 0x85, 0x15]) {
      expect(verifyAssertion(ec.sign(HASH, { flags }), ec.credential, expected), String(flags)).toEqual({
        ok: false,
        why: "bad_authenticator_data",
      });
    }
    // Synced/device-bound mismatch when backup_eligible is known.
    expect(
      verifyAssertion(ec.sign(HASH, { flags: 0x0d }), { ...ec.credential, backup_eligible: false }, expected),
    ).toEqual({ ok: false, why: "bad_authenticator_data" });

    // Non-canonical / padded base64url refused.
    const valid = ec.sign(HASH);
    expect(verifyAssertion({ ...valid, signature: `${valid.signature}=` }, ec.credential, expected)).toEqual({
      ok: false,
      why: "signature",
    });

    // Trailing byte on DER ECDSA signature refused even if a loose parser would ignore it.
    const derWithTrail = Buffer.concat([Buffer.from(valid.signature, "base64url"), Buffer.from([0x00])]);
    expect(
      verifyAssertion({ ...valid, signature: derWithTrail.toString("base64url") }, ec.credential, expected),
    ).toEqual({ ok: false, why: "signature" });

    // Non-canonical Ed25519 scalar (S >= L) refused.
    const edSig = ed.sign(HASH);
    const badScalar = Buffer.from(edSig.signature, "base64url");
    badScalar.fill(0xff, 32, 64);
    expect(verifyAssertion({ ...edSig, signature: badScalar.toString("base64url") }, ed.credential, expected)).toEqual({
      ok: false,
      why: "signature",
    });

    // Short/oversize RSA signature refused.
    const rsaSig = rsa.sign(HASH);
    const shortRsa = Buffer.from(rsaSig.signature, "base64url").subarray(1);
    expect(verifyAssertion({ ...rsaSig, signature: shortRsa.toString("base64url") }, rsa.credential, expected)).toEqual(
      {
        ok: false,
        why: "signature",
      },
    );

    // Monotonic signCount enforced for non-synced keys; synced keys exempt.
    const at5 = ec.sign(HASH, { counter: 5 });
    expect(assertionSignCount(at5)).toBe(5);
    expect(verifyAssertion(at5, { ...ec.credential, sign_count: 4 }, expected)).toEqual({ ok: true });
    expect(verifyAssertion(at5, { ...ec.credential, sign_count: 5 }, expected)).toEqual({
      ok: false,
      why: "sign_count",
    });
    expect(verifyAssertion(ec.sign(HASH, { counter: 3 }), { ...ec.credential, sign_count: 5 }, expected)).toEqual({
      ok: false,
      why: "sign_count",
    });
    expect(
      verifyAssertion(
        ec.sign(HASH, { counter: 0, flags: 0x0d }),
        {
          ...ec.credential,
          sign_count: 5,
          key_class: "synced",
          backup_eligible: true,
        },
        expected,
      ),
    ).toEqual({ ok: true });
  });
});

// A registration ceremony, parsed here because passkeys are runtime state: a public key
// a human copies out of a browser is checked by no machine. A key the
// console records instead has to be checked by the machine, and this is that check.
describe("verifyAttestation", () => {
  const SIGN_HOST = "sign.wardensec.example.com";
  const CHALLENGE = randomBytes(32).toString("base64url");
  const expectedCreate = { challenge: CHALLENGE, rpId: SIGN_HOST, origin: `https://${SIGN_HOST}` };

  async function ceremony(alg = -7, rpId = SIGN_HOST, backup: RegistrarFlags = {}) {
    const device = fakeRegistrar(alg, rpId, backup);
    const made = (await device.create({ publicKey: { challenge: Buffer.from(CHALLENGE, "base64url") } })) as {
      rawId: ArrayBuffer;
      response: { clientDataJSON: ArrayBuffer; attestationObject: ArrayBuffer };
    };
    return {
      device,
      attestation: {
        client_data_json: Buffer.from(made.response.clientDataJSON).toString("base64url"),
        attestation_object: Buffer.from(made.response.attestationObject).toString("base64url"),
      },
    };
  }

  it("accepts short credential ids and boolean or null outputs while checking every extension byte", async () => {
    const { device, attestation } = await ceremony(-8);
    const object = Buffer.from(attestation.attestation_object, "base64url");
    const header = object.indexOf(createHash("sha256").update(SIGN_HOST).digest());
    if (header < 0) throw new Error("missing authenticator data");
    const original = object.subarray(header);
    const cose = original.subarray(55 + original.readUInt16BE(53));
    const make = (id: Buffer, value: number, ed = true) => {
      const prefix = Buffer.from(original.subarray(0, 55));
      prefix[32] = ed ? 0xc5 : 0x45;
      prefix.writeUInt16BE(id.length, 53);
      const extension = cborMap([[Buffer.from("\x6bhmac-secret"), Buffer.from([value])]]);
      const auth = Buffer.concat([prefix, id, cose, extension]);
      const bytes = cborMap([
        [Buffer.from("\x63fmt"), Buffer.from("\x64none")],
        [Buffer.from("\x67attStmt"), cborMap([])],
        [Buffer.from("\x68authData"), Buffer.concat([Buffer.from([0x58, auth.length]), auth])],
      ]);
      return verifyAttestation({ ...attestation, attestation_object: bytes.toString("base64url") }, expectedCreate);
    };
    for (const n of [1, 15, 16]) {
      const id = Buffer.alloc(n, 42);
      for (const value of [0xf4, 0xf5, 0xf6]) {
        expect(make(id, value)).toMatchObject({
          ok: true,
          credential: { id: id.toString("base64url"), public_key: device.spki.toString("base64") },
        });
      }
    }
    expect(make(Buffer.alloc(0), 0xf5)).toEqual({ ok: false, why: "key" });
    expect(make(Buffer.alloc(1), 0xf7)).toEqual({ ok: false, why: "key" });
    expect(make(Buffer.alloc(1), 0xf5, false)).toEqual({ ok: false, why: "key" });
  });

  it("returns the credential the authenticator made, for each algorithm Warden verifies", async () => {
    for (const alg of [-7, -8, -257] as const) {
      const { device, attestation } = await ceremony(alg);
      expect(verifyAttestation(attestation, expectedCreate), String(alg)).toEqual({
        ok: true,
        credential: {
          id: device.credential.id,
          alg,
          // The key comes out of the ceremony's own COSE key, re-encoded: it is never taken from the page.
          public_key: device.spki.toString("base64"),
          sign_count: 0,
          // 2.1: the class is read from the ceremony's own flags. The fixture's default key sets neither backup flag,
          // so it is a passkey on one device, as the key reports.
          backup_eligible: false,
          backed_up: false,
          key_class: "device_bound",
        },
      });
    }
  });

  // 2.1: BE decides, BS informs. A passkey a password manager or keychain syncs is accepted and recorded as synced; one
  // that says it is backed up without being eligible for backup is malformed and refused.
  it("reads BE and BS from the ceremony: BE decides the class, BS is recorded, BS without BE is refused", async () => {
    const cases = [
      [{ backupEligible: true }, { backup_eligible: true, backed_up: false, key_class: "synced" }],
      [
        { backupEligible: true, backedUp: true },
        { backup_eligible: true, backed_up: true, key_class: "synced" },
      ],
      [{}, { backup_eligible: false, backed_up: false, key_class: "device_bound" }],
    ] as const;
    for (const [backup, facts] of cases) {
      const { device, attestation } = await ceremony(-7, SIGN_HOST, backup);
      const made = verifyAttestation(attestation, expectedCreate);
      expect(made, JSON.stringify(backup)).toEqual({
        ok: true,
        credential: {
          id: device.credential.id,
          alg: -7,
          public_key: device.spki.toString("base64"),
          sign_count: 0,
          ...facts,
        },
      });
    }
    // The ceremony cannot make a hardware class: version 1 asks for no attestation, so nothing here proves a model.
    const malformed = await ceremony(-7, SIGN_HOST, { backedUp: true });
    expect(verifyAttestation(malformed.attestation, expectedCreate)).toEqual({
      ok: false,
      why: "bad_authenticator_data",
    });
  });

  it("refuses another relying party, another origin, an assertion in place of a ceremony, and a spent challenge", async () => {
    const { attestation } = await ceremony();
    // The relying party is read out of the authenticator data, so naming another one fails there and not on the
    // origin string the page wrote.
    expect(verifyAttestation(attestation, { ...expectedCreate, rpId: "wardensec.example.com" })).toEqual({
      ok: false,
      why: "rp_id",
    });
    expect(verifyAttestation(attestation, { ...expectedCreate, origin: "https://wardensec.example.com" })).toEqual({
      ok: false,
      why: "origin",
    });
    expect(
      verifyAttestation(attestation, { ...expectedCreate, challenge: randomBytes(32).toString("base64url") }),
    ).toEqual({ ok: false, why: "challenge" });

    // The relying party is checked against the authenticator data too, not only against the origin string the page
    // wrote: a ceremony run on another hostname carries another rpIdHash.
    const elsewhere = await ceremony(-7, "sign.attacker.example.com");
    expect(
      verifyAttestation(elsewhere.attestation, {
        ...expectedCreate,
        origin: "https://sign.attacker.example.com",
      }),
    ).toEqual({ ok: false, why: "rp_id" });

    // An assertion cannot be repurposed as a registration: the two ceremonies are different types and this reader
    // takes only webauthn.create, exactly as verifyAssertion takes only webauthn.get.
    const client = Buffer.from(
      JSON.stringify({ type: "webauthn.get", challenge: CHALLENGE, origin: expectedCreate.origin }),
    ).toString("base64url");
    expect(verifyAttestation({ ...attestation, client_data_json: client }, expectedCreate)).toEqual({
      ok: false,
      why: "type",
    });
  });

  it("requires a person: user presence and user verification, never a bare tap", async () => {
    const { attestation } = await ceremony();
    const object = Buffer.from(attestation.attestation_object, "base64url");
    // The flags byte follows the relying party's hash inside the authenticator data; the fixture sets both bits and
    // the attested-credential bit.
    const at = object.indexOf(createHash("sha256").update(SIGN_HOST).digest()) + 32;
    for (const [flags, why] of [
      [0x40, "user_present"],
      [0x41, "user_verified"],
      [0x05, "no_credential"],
    ] as const) {
      const changed = Buffer.from(object);
      changed[at] = flags;
      expect(
        verifyAttestation({ ...attestation, attestation_object: changed.toString("base64url") }, expectedCreate),
        String(flags),
      ).toEqual({ ok: false, why });
    }
  });

  it("refuses an attestation object that is not one, and a COSE key it cannot turn into a public key", async () => {
    for (const junk of ["", "AAAA", Buffer.from("not cbor at all").toString("base64url")]) {
      expect(verifyAttestation({ client_data_json: "", attestation_object: junk }, expectedCreate).ok).toBe(false);
    }
    const { attestation } = await ceremony();
    // A map with no authData at all, built the way the fixture builds a real one.
    const empty = cborMap([]).toString("base64url");
    expect(verifyAttestation({ ...attestation, attestation_object: empty }, expectedCreate)).toEqual({
      ok: false,
      why: "attestation_object",
    });
  });

  it("refuses crossOrigin or topOrigin in attestation clientDataJSON", async () => {
    const { attestation } = await ceremony();
    for (const extra of [{ crossOrigin: true }, { crossOrigin: "false" }, { topOrigin: "https://evil.example" }]) {
      const client = Buffer.from(
        JSON.stringify({ type: "webauthn.create", challenge: CHALLENGE, origin: expectedCreate.origin, ...extra }),
      ).toString("base64url");
      expect(
        verifyAttestation({ ...attestation, client_data_json: client }, expectedCreate),
        JSON.stringify(extra),
      ).toEqual({ ok: false, why: "origin" });
    }
  });
});
