import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { MAX_CREDENTIAL_ID_BYTES } from "./attest.js";
import { AUTHORITY_CTX, AUTHORITY_KINDS } from "./body.js";
import { canon } from "./canon.js";
import {
  CLAIM_ALGS,
  CLAIM_FIELDS,
  type CredentialClaim,
  claimFingerprint,
  ENROL_CTX,
  ENROL_REFUSALS,
  ENROLLING_KINDS,
  enrolChallenge,
  MAX_CLAIMS,
  MAX_LABEL_CHARS,
  pairCeremonies,
  readClaims,
  readCredentialClaim,
} from "./enrol.js";
import type { Json } from "./strictjson.js";
import { bodyChallenge, keeperKeyFromSpki } from "./webauthn.js";

// Fixtures: real keys of each claim algorithm, so a claim's SPKI is a key the platform accepts.
const b64u = (bytes: Uint8Array | Buffer): string => Buffer.from(bytes).toString("base64url");
const spkiOf = (key: KeyObject): Buffer => key.export({ format: "der", type: "spki" });
const P256 = spkiOf(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey);
const ED25519 = spkiOf(generateKeyPairSync("ed25519").publicKey);
const RSA2048 = spkiOf(generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey);
const RSA1024 = spkiOf(generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey);
const RSA_E3 = spkiOf(generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 3 }).publicKey);
const P384 = spkiOf(generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey);

const AAGUID = "00000000-0000-0000-0000-000000000000";

function claim(n: number, over: Record<string, unknown> = {}): Record<string, Json> {
  const spki = [P256, ED25519, RSA2048][n % 3] as Buffer;
  const alg = CLAIM_ALGS[n % 3] as number;
  return {
    credential_id: b64u(Buffer.from([n, 1, 2, 3, 4, 5, 6, 7])),
    alg,
    spki: b64u(spki),
    aaguid: AAGUID,
    ...over,
  } as Record<string, Json>;
}

const HEADER: Record<string, Json> = {
  ctx: AUTHORITY_CTX,
  instance_id: "prod-1",
  hub_account_id: "111122223333",
  generation: 1,
  epoch: 1,
  epoch_root: null,
  link: null,
  created: "2026-10-05T12:00:00Z",
  sign_by: "2026-10-05T12:15:00Z",
  actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3",
  nonce: "AAAAAAAAAAAAAAAAAAAAAA",
  note: "Enrolment.",
};

const KEEPER = { keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3", email_hmac: "a".repeat(64), display: "AB" };

// A body of each enrolling kind, carrying `claims` where that kind carries them, or no claim field when `claims` is
// undefined (the pre-body the signer and the bench render before any key exists).
function bodyOf(kind: string, claims?: Record<string, Json>[]): Record<string, Json> {
  const base: Record<string, Json> = { ...HEADER, kind };
  if (kind === "genesis" || kind === "regenesis") {
    const keeper: Record<string, Json> = { ...KEEPER };
    if (claims !== undefined) keeper.credentials = claims;
    return { ...base, keeper, quorum: { quiet: 1, access: 1, root: 1, defend: 1 } };
  }
  if (kind === "keeper.accept") {
    const b: Record<string, Json> = { ...base, ref: { seq: 4, hash: "b".repeat(64) } };
    if (claims !== undefined) b.credentials = claims;
    return b;
  }
  const b: Record<string, Json> = { ...base, link: { prev: { seq: 9, hash: "c".repeat(64) } } };
  if (claims !== undefined) b.credential = claims[0] as Record<string, Json>;
  return b;
}

const oracle = (text: string): string => createHash("sha256").update(text, "utf8").digest("base64url");

describe("enrolChallenge (3.6, derived enrolment challenge)", () => {
  it("is sha256 of the domain line and the canonical body with every claim removed, as unpadded base64url", () => {
    expect(ENROL_CTX).toBe("wardensec.enrol.v2");
    const pre = bodyOf("genesis");
    expect(enrolChallenge(bodyOf("genesis", [claim(0), claim(1)]))).toBe(oracle(`wardensec.enrol.v2\n${canon(pre)}`));
  });

  it("is the same for the pre-body and the finished body of every enrolling kind, whatever claims it carries", () => {
    expect([...ENROLLING_KINDS].sort()).toEqual(["credential.add", "genesis", "keeper.accept", "regenesis"]);
    for (const kind of ENROLLING_KINDS) {
      const pre = enrolChallenge(bodyOf(kind));
      expect(pre).toMatch(/^[A-Za-z0-9_-]{43}$/);
      const many = kind === "credential.add" ? 1 : MAX_CLAIMS;
      for (let n = 1; n <= many; n += 1) {
        const claims = Array.from({ length: n }, (_, i) => claim(i, i === 0 ? { label: "Spare" } : {}));
        expect(enrolChallenge(bodyOf(kind, claims))).toBe(pre);
      }
    }
  });

  it("changes with every field that is not a claim", () => {
    const base = enrolChallenge(bodyOf("genesis", [claim(0)]));
    const variants: Record<string, Json>[] = [
      { ...bodyOf("genesis", [claim(0)]), nonce: "AAAAAAAAAAAAAAAAAAAAAQ" },
      { ...bodyOf("genesis", [claim(0)]), quorum: { quiet: 1, access: 1, root: 2, defend: 1 } },
      { ...bodyOf("genesis", [claim(0)]), keeper: { ...KEEPER, display: "AC", credentials: [claim(0)] } },
      { ...bodyOf("regenesis", [claim(0)]) },
    ];
    const seen = new Set([base]);
    for (const v of variants) seen.add(enrolChallenge(v));
    expect(seen.size).toBe(variants.length + 1);
  });

  it("can never equal the assertion challenge of the same body, so a creation touch is never a signature", () => {
    for (const kind of ENROLLING_KINDS) {
      const b = bodyOf(kind, [claim(0)]);
      const c = enrolChallenge(b);
      expect(c).not.toBe(bodyChallenge(canon(b)));
      expect(c).not.toBe(bodyChallenge(canon(bodyOf(kind))));
    }
  });

  it("does not change the body it is given", () => {
    const b = bodyOf("genesis", [claim(0), claim(1)]);
    const before = canon(b);
    enrolChallenge(b);
    expect(canon(b)).toBe(before);
    expect(enrolChallenge(Object.freeze(b))).toBe(enrolChallenge(bodyOf("genesis")));
  });

  it("names nothing for a kind that enrols no key, or a body that cannot be one", () => {
    for (const kind of AUTHORITY_KINDS) {
      if ((ENROLLING_KINDS as readonly string[]).includes(kind)) continue;
      expect(enrolChallenge({ ...HEADER, kind })).toBeNull();
    }
    expect(enrolChallenge({ ...HEADER })).toBeNull();
    expect(enrolChallenge({ ...bodyOf("genesis"), keeper: "x" })).toBeNull();
    expect(enrolChallenge({ ...bodyOf("genesis"), keeper: [] })).toBeNull();
    expect(enrolChallenge({ ...bodyOf("genesis"), extra: 1.5 })).toBeNull();
    expect(enrolChallenge({ ...bodyOf("genesis"), ctx: "wardensec.defend.v1" })).toBeNull();
    for (const v of [null, 1, "genesis", [], true] as unknown[]) expect(enrolChallenge(v as Json)).toBeNull();
  });
});

describe("readCredentialClaim (CredentialClaim)", () => {
  it("reads a claim of each algorithm, -257 included, and returns it frozen with exactly its fields", () => {
    expect(CLAIM_ALGS).toEqual([-7, -8, -257]);
    for (let n = 0; n < 3; n += 1) {
      const c = readCredentialClaim(claim(n));
      expect(c).not.toBeNull();
      expect(Object.isFrozen(c)).toBe(true);
      expect(c?.alg).toBe(CLAIM_ALGS[n]);
      expect(Object.keys(c as object).sort()).toEqual(["aaguid", "alg", "credential_id", "spki"]);
    }
    const labelled = readCredentialClaim(claim(0, { label: "Blue key" }));
    expect(labelled?.label).toBe("Blue key");
  });

  it("carries no class: a claim that names one is refused, whatever it names", () => {
    expect(CLAIM_FIELDS).not.toContain("class");
    for (const cls of ["synced", "device_bound", "attested_hardware", null]) {
      expect(readCredentialClaim(claim(0, { class: cls }))).toBeNull();
      expect(readCredentialClaim(claim(0, { key_class: cls }))).toBeNull();
    }
  });

  it("refuses any other field, and any missing one", () => {
    expect(readCredentialClaim(claim(0, { backup_eligible: false }))).toBeNull();
    expect(readCredentialClaim(claim(0, { model: "x" }))).toBeNull();
    for (const f of ["credential_id", "alg", "spki", "aaguid"]) {
      const c = claim(0);
      delete c[f];
      expect(readCredentialClaim(c)).toBeNull();
    }
  });

  it("refuses an algorithm outside the list, or a key that is not exactly that algorithm's key", () => {
    for (const alg of [-35, -36, -37, -258, -259, -65535, 0, 7, "-7", -7.5, null]) {
      expect(readCredentialClaim(claim(0, { alg }))).toBeNull();
    }
    expect(readCredentialClaim(claim(0, { alg: -8 }))).toBeNull();
    expect(readCredentialClaim(claim(1, { alg: -257 }))).toBeNull();
    expect(readCredentialClaim(claim(2, { alg: -7 }))).toBeNull();
    expect(readCredentialClaim(claim(0, { spki: b64u(P384) }))).toBeNull();
    expect(readCredentialClaim(claim(2, { spki: b64u(P256) }))).toBeNull();
  });

  it("admits an RS256 key only when an assertion could read it: exponent 65537, the kernel's one RSA rule", () => {
    expect(readCredentialClaim(claim(2, { spki: b64u(RSA_E3) }))).toBeNull();
    expect(keeperKeyFromSpki(-257, RSA_E3)).toBeNull();
    expect(readCredentialClaim(claim(2, { spki: b64u(RSA2048) }))).not.toBeNull();
    expect(keeperKeyFromSpki(-257, RSA2048)).not.toBeNull();
  });

  it("holds RS256 to at least 2048 bits and to one spelling", () => {
    expect(readCredentialClaim(claim(2, { spki: b64u(RSA2048) }))).not.toBeNull();
    expect(readCredentialClaim(claim(2, { spki: b64u(RSA1024) }))).toBeNull();
    expect(readCredentialClaim(claim(2, { spki: b64u(Buffer.concat([RSA2048, Buffer.from([0])])) }))).toBeNull();
    // The same key with a long-form length the platform would accept and re-spell.
    expect([...RSA2048.subarray(0, 2)]).toEqual([0x30, 0x82]);
    const longForm = Buffer.concat([Buffer.from([0x30, 0x83, 0x00]), RSA2048.subarray(2)]);
    expect(readCredentialClaim(claim(2, { spki: b64u(longForm) }))).toBeNull();
  });

  it("refuses a malformed id, key or AAGUID", () => {
    const bad: Record<string, unknown>[] = [
      { credential_id: "" },
      { credential_id: "AAAA=" },
      { credential_id: "AA+A" },
      { credential_id: b64u(Buffer.alloc(MAX_CREDENTIAL_ID_BYTES + 1)) },
      { credential_id: 5 },
      { spki: "" },
      { spki: `${b64u(P256)}=` },
      { spki: b64u(Buffer.alloc(4096)) },
      { aaguid: AAGUID.toUpperCase().replace(/0/g, "A") },
      { aaguid: "00000000000000000000000000000000" },
      { aaguid: "0000000-00000-0000-0000-000000000000" },
      { aaguid: 1 },
    ];
    for (const over of bad) expect(readCredentialClaim(claim(0, over))).toBeNull();
    expect(
      readCredentialClaim(claim(0, { credential_id: b64u(Buffer.alloc(MAX_CREDENTIAL_ID_BYTES, 1)) })),
    ).not.toBeNull();
  });

  it("holds a label to 1 to 64 visible characters", () => {
    expect(MAX_LABEL_CHARS).toBe(64);
    expect(readCredentialClaim(claim(0, { label: "é".repeat(64) }))).not.toBeNull();
    for (const label of ["", "x".repeat(65), "a‮b", "a\nb", "a​b", 3, null]) {
      expect(readCredentialClaim(claim(0, { label }))).toBeNull();
    }
  });

  it("never throws, whatever it is given", () => {
    const atoms: Json[] = [null, true, 0, -7, -8, -257, "", "AAAA", AAGUID, b64u(P256), b64u(RSA2048), [], {}];
    property({ seed: 7, runs: 2000 }, (r) => {
      const v: Record<string, Json> = {};
      for (const f of [...CLAIM_FIELDS, "class", "x"]) if (r.chance(0.8)) v[f] = r.pick(atoms);
      expect(() => readCredentialClaim(v)).not.toThrow();
      expect(() => readCredentialClaim(r.pick(atoms))).not.toThrow();
    });
  });
});

describe("readClaims (the claims a body introduces)", () => {
  const ok = (kind: string, b: Record<string, Json>): readonly CredentialClaim[] => {
    expect(b.kind).toBe(kind);
    const r = readClaims(b);
    if (!r.ok) throw new Error(r.reason);
    return r.claims;
  };
  const why = (_kind: string, b: Json): string => {
    const r = readClaims(b);
    return r.ok ? "ok" : r.reason;
  };

  it("finds one to three claims where each enrolling kind carries them", () => {
    expect(ok("genesis", bodyOf("genesis", [claim(0), claim(1), claim(2)])).map((c) => c.alg)).toEqual([-7, -8, -257]);
    expect(ok("regenesis", bodyOf("regenesis", [claim(2)]))).toHaveLength(1);
    expect(ok("keeper.accept", bodyOf("keeper.accept", [claim(1), claim(0)]))).toHaveLength(2);
    expect(ok("credential.add", bodyOf("credential.add", [claim(2)]))).toHaveLength(1);
  });

  it("refuses with one word from a closed list, naming no input", () => {
    expect([...ENROL_REFUSALS].sort()).toEqual(
      ["bad_claim", "bad_claims", "claim_count", "duplicate_claim", "not_enrolling_kind"].sort(),
    );
    expect(why("suppress", { ...HEADER, kind: "suppress" })).toBe("not_enrolling_kind");
    expect(why("genesis", bodyOf("genesis"))).toBe("bad_claims");
    expect(why("genesis", { ...bodyOf("genesis"), keeper: null })).toBe("bad_claims");
    expect(why("keeper.accept", { ...bodyOf("keeper.accept"), credentials: claim(0) })).toBe("bad_claims");
    expect(why("credential.add", { ...bodyOf("credential.add"), credential: [claim(0)] })).toBe("bad_claim");
    expect(why("genesis", bodyOf("genesis", []))).toBe("claim_count");
    expect(why("keeper.accept", bodyOf("keeper.accept", [claim(0), claim(1), claim(2), claim(3)]))).toBe("claim_count");
    expect(why("genesis", bodyOf("genesis", [claim(0), claim(1, { class: "synced" })]))).toBe("bad_claim");
    expect(why("genesis", [] as Json)).toBe("bad_claims");
  });

  it("refuses the same credential or the same key claimed twice", () => {
    expect(why("genesis", bodyOf("genesis", [claim(0), claim(0)]))).toBe("duplicate_claim");
    expect(why("genesis", bodyOf("genesis", [claim(0), claim(3)]))).toBe("duplicate_claim");
    const sameKey = claim(3, { credential_id: b64u(Buffer.from([9, 9, 9, 9])) });
    expect(why("keeper.accept", bodyOf("keeper.accept", [claim(0), sameKey]))).toBe("duplicate_claim");
  });

  it("reads the kind from the body itself", () => {
    expect(why("x", { ...bodyOf("genesis", [claim(0)]), kind: "keeper.accept" })).toBe("bad_claims");
    expect(why("x", { ...bodyOf("genesis", [claim(0)]), kind: 7 })).toBe("not_enrolling_kind");
  });
});

describe("pairCeremonies (one ceremony per claim, in order)", () => {
  const claims = [claim(0), claim(1)].map((c) => readCredentialClaim(c) as CredentialClaim);
  const [a, b] = claims.map((c) => c.credential_id) as [string, string];
  const cer = (id: string) => ({ credential_id: id, client_data_json: "AA", attestation_object: "AA" });

  it("pairs each claim with the ceremony for the same credential", () => {
    const pairs = pairCeremonies(claims, [cer(a), cer(b)]);
    expect(pairs).not.toBe("ceremony_mismatch");
    if (pairs === "ceremony_mismatch") return;
    expect(pairs.map((p) => p.claim.credential_id)).toEqual(pairs.map((p) => p.ceremony.credential_id));
  });

  it("refuses a missing, extra, reordered or foreign ceremony", () => {
    expect(pairCeremonies(claims, undefined)).toBe("ceremony_mismatch");
    expect(pairCeremonies(claims, [cer(a)])).toBe("ceremony_mismatch");
    expect(pairCeremonies(claims, [cer(a), cer(b), cer(b)])).toBe("ceremony_mismatch");
    expect(pairCeremonies(claims, [cer(b), cer(a)])).toBe("ceremony_mismatch");
    expect(pairCeremonies(claims, [cer(a), cer("AAAA")])).toBe("ceremony_mismatch");
    expect(pairCeremonies([], [])).toBe("ceremony_mismatch");
  });
});

describe("claimFingerprint", () => {
  it("is the lower-case hex sha256 of the claimed SPKI bytes, as keeper.confirm compares them", () => {
    const c = readCredentialClaim(claim(2)) as CredentialClaim;
    expect(claimFingerprint(c)).toBe(createHash("sha256").update(RSA2048).digest("hex"));
  });
});
