import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { OPERATOR_LIMITS, OperatorsFile, publicKeyFor, StrictOperatorsFile, signerCount } from "./config.js";

const der = (pair = generateKeyPairSync("ec", { namedCurve: "P-256" })) =>
  pair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
const cred = (id: string, public_key: string) => ({ id, alg: -7 as const, public_key, added: "2026-09-12" });

// `n` operators, each with a passkey of their own.
const signers = (n: number) =>
  Array.from({ length: n }, (_, i) => ({
    email: `op${i}@example.com`,
    credentials: [cred(String.fromCharCode(65 + i).repeat(22), der())],
  }));

describe("OperatorsFile", () => {
  it("accepts distinct people with distinct keys", () => {
    const file = {
      viewers: ["viewer@example.com"],
      operators: [
        { email: "alice@example.com", credentials: [cred("A".repeat(22), der())] },
        { email: "bob@example.com", credentials: [cred("B".repeat(22), der())] },
      ],
    };
    expect(StrictOperatorsFile.safeParse(file).success).toBe(true);
    expect(OperatorsFile.safeParse(file).success).toBe(true);
  });

  it("refuses one public key under two people, even under two credential ids, in a pull request and at load", () => {
    const shared = der();
    const file = {
      operators: [
        { email: "alice@example.com", credentials: [cred("A".repeat(22), shared)] },
        { email: "mallory@example.com", credentials: [cred("B".repeat(22), shared)] },
      ],
    };
    for (const r of [StrictOperatorsFile.safeParse(file), OperatorsFile.safeParse(file)]) {
      expect(r.success).toBe(false);
      expect(JSON.stringify(r.error?.issues)).toContain("mallory@example.com");
    }
  });

  it("refuses a person listed twice, a credential id listed twice and an upper-case e-mail in a pull request, and loads the first two as a merge leaves them", () => {
    const twice = { viewers: ["alice@example.com"], operators: [{ email: "alice@example.com", credentials: [] }] };
    const key = der();
    const copied = {
      operators: [{ email: "alice@example.com", credentials: [cred("A".repeat(22), key), cred("A".repeat(22), key)] }],
    };
    expect(StrictOperatorsFile.safeParse(twice).success).toBe(false);
    expect(StrictOperatorsFile.safeParse(copied).success).toBe(false);
    expect(OperatorsFile.parse(twice)).toEqual({
      viewers: [],
      operators: [{ email: "alice@example.com", credentials: [] }],
      admins: [],
      approvals: { critical_suppress: 1, accept_class: 1, overlay: 1 },
    });
    expect(OperatorsFile.parse(copied)).toMatchObject({
      operators: [{ email: "alice@example.com", credentials: [cred("A".repeat(22), key)] }],
    });
    // One credential id under two people stays a refusal at load: no reading keeps one device from counting twice.
    const sameId = {
      operators: [
        { email: "alice@example.com", credentials: [cred("A".repeat(22), der())] },
        { email: "bob@example.com", credentials: [cred("A".repeat(22), der())] },
      ],
    };
    expect(StrictOperatorsFile.safeParse(sameId).success).toBe(false);
    expect(OperatorsFile.safeParse(sameId).success).toBe(false);
    expect(StrictOperatorsFile.safeParse({ viewers: ["Alice@Example.com"] }).success).toBe(false);
    expect(OperatorsFile.safeParse({ viewers: ["Alice@Example.com"] }).success).toBe(false);
  });
});

describe("OperatorsFile approvals", () => {
  it("defaults every kind to one operator", () => {
    expect(OperatorsFile.parse({}).approvals).toEqual({ critical_suppress: 1, accept_class: 1, overlay: 1 });
  });

  it.each([0, 5, 1.5, -1])("refuses a quorum of %s in a pull request and at load", (q) => {
    for (const r of [
      StrictOperatorsFile.safeParse({ operators: signers(4), approvals: { overlay: q } }),
      OperatorsFile.safeParse({ operators: signers(4), approvals: { overlay: q } }),
    ]) {
      expect(r.success).toBe(false);
      expect(r.error?.issues.map((i) => i.path.join("."))).toContain("approvals.overlay");
    }
  });

  // the quorum notice went with the decision ledger; a quorum above the passkeys still loads.
  it("refuses an unknown kind, and loads a quorum above the operators who hold a usable passkey", () => {
    expect(OperatorsFile.safeParse({ approvals: { suppress: 2 } }).success).toBe(false);
    const file = OperatorsFile.parse({
      operators: [...signers(1), { email: "nokey@example.com", credentials: [] }],
      approvals: { critical_suppress: 2, overlay: 2 },
    });
    expect(file.approvals).toEqual({ critical_suppress: 2, accept_class: 1, overlay: 2 });
    expect(signerCount(file)).toBe(1);
  });

  it("counts an operator as a signer only for a key the scanner can verify with, and still loads the file", () => {
    const spki = (pair: { publicKey: KeyObject }) =>
      pair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    // A placeholder, a P-384 and an Ed25519 key registered as ES256, and an RSA-1024 key registered as RS256: each is
    // base64 the schema accepts, and none verifies a signature (src/policy/webauthn.ts answers `key`).
    const unusable: { alg: -7 | -8 | -257; public_key: string }[] = [
      { alg: -7, public_key: "A".repeat(88) },
      { alg: -7, public_key: spki(generateKeyPairSync("ec", { namedCurve: "P-384" })) },
      { alg: -7, public_key: spki(generateKeyPairSync("ed25519")) },
      { alg: -257, public_key: spki(generateKeyPairSync("rsa", { modulusLength: 1024 })) },
    ];
    for (const key of unusable) {
      expect(publicKeyFor(key)).toBeNull();
      const file = OperatorsFile.parse({
        operators: [
          ...signers(1),
          { email: "backup@example.com", credentials: [{ id: "Z".repeat(22), ...key, added: "2026-09-12" }] },
        ],
        approvals: { critical_suppress: 2, overlay: 2 },
      });
      expect(signerCount(file)).toBe(1);
    }
    // The same backup with a P-256 key meets the quorum.
    const usable = OperatorsFile.parse({
      operators: [...signers(1), { email: "backup@example.com", credentials: [cred("Z".repeat(22), der())] }],
      approvals: { critical_suppress: 2, overlay: 2 },
    });
    expect(signerCount(usable)).toBe(2);
  });

  it("refuses an overlay quorum below critical_suppress in a pull request with a sentence naming the fix, reads it as critical_suppress at load, and allows a class quorum below it", () => {
    const below = { operators: signers(3), approvals: { critical_suppress: 3, accept_class: 1, overlay: 2 } };
    expect(StrictOperatorsFile.safeParse(below).error?.issues.map((i) => [i.path.join("."), i.message])).toEqual([
      [
        "approvals.overlay",
        "approvals.overlay is 2 but approvals.critical_suppress is 3, so 2 operators could silence a CRITICAL finding by lowering it one step with an overlay and suppressing it below CRITICAL: raise approvals.overlay to 3, or lower approvals.critical_suppress to 2",
      ],
    ]);
    // More signatures, never fewer: an overlay takes the three operators a CRITICAL does.
    const read = OperatorsFile.parse(below);
    expect(read.approvals).toEqual({ critical_suppress: 3, accept_class: 1, overlay: 3 });

    const paths = (approvals: Record<string, number>) =>
      StrictOperatorsFile.safeParse({ operators: signers(4), approvals }).error?.issues.map((i) => i.path.join("."));
    // The overlay default of one sits below a raised critical_suppress.
    expect(paths({ critical_suppress: 2 })).toEqual(["approvals.overlay"]);
    expect(OperatorsFile.parse({ operators: signers(4), approvals: { critical_suppress: 2 } }).approvals.overlay).toBe(
      2,
    );
    // An overlay quorum out of range carries its own issue and no second one, and loads nowhere.
    expect(paths({ critical_suppress: 2, overlay: 0 })).toEqual(["approvals.overlay"]);
    expect(
      OperatorsFile.safeParse({ operators: signers(4), approvals: { critical_suppress: 2, overlay: 0 } }).success,
    ).toBe(false);
    expect(paths({ critical_suppress: 2, accept_class: 1, overlay: 2 })).toBeUndefined();
    expect(paths({ critical_suppress: 1, accept_class: 3, overlay: 4 })).toBeUndefined();
    // Structure is refused however many passkeys there are; the passkey count is never a refusal.
    expect(
      StrictOperatorsFile.safeParse({ approvals: { critical_suppress: 4, accept_class: 4, overlay: 4 } }).success,
    ).toBe(true);
  });
});

// A reading records nothing of what it took; each test holds what the file reads as.
describe("OperatorsFile readings: what a clean merge of two passing files can leave", () => {
  it("reads a file the strict schema accepts exactly as the strict schema parses it", () => {
    const files = [
      {},
      { viewers: ["viewer@example.com"], operators: signers(2), approvals: { critical_suppress: 2, overlay: 2 } },
      { operators: [{ email: "alice@example.com", credentials: [] }], approvals: { accept_class: 3 } },
    ];
    for (const file of files) {
      expect(OperatorsFile.parse(file)).toEqual(StrictOperatorsFile.parse(file));
    }
  });

  it("reads a person listed more than once as one entry: an operator where any entry is one, with every entry's passkeys", () => {
    const [first, second] = [der(), der()];
    const file = {
      viewers: ["bob@example.com", "carol@example.com", "carol@example.com"],
      operators: [
        { email: "bob@example.com", credentials: [cred("B".repeat(22), first)] },
        { email: "alice@example.com", credentials: [] },
        { email: "bob@example.com", credentials: [cred("C".repeat(22), second)] },
      ],
    };
    expect(StrictOperatorsFile.safeParse(file).success).toBe(false);
    const read = OperatorsFile.parse(file);
    expect(read.viewers).toEqual(["carol@example.com"]);
    expect(read.operators).toEqual([
      { email: "bob@example.com", credentials: [cred("B".repeat(22), first), cred("C".repeat(22), second)] },
      { email: "alice@example.com", credentials: [] },
    ]);
    // Bob counts once as a signer, however many entries listed him.
    expect(signerCount(read)).toBe(1);
  });

  it("reads a passkey listed again under one operator once and one key under two of their ids as both, and refuses a passkey under two people or an id with two keys", () => {
    const key = der();
    const again = {
      operators: [
        {
          email: "alice@example.com",
          credentials: [
            cred("A".repeat(22), key),
            { ...cred("A".repeat(22), key), label: "copy" },
            cred("B".repeat(22), key),
          ],
        },
      ],
    };
    expect(StrictOperatorsFile.safeParse(again).success).toBe(false);
    const read = OperatorsFile.parse(again);
    expect(read.operators[0]?.credentials.map((k) => [k.id, k.label])).toEqual([
      ["A".repeat(22), undefined],
      ["B".repeat(22), undefined],
    ]);

    const refusals = (file: unknown) => OperatorsFile.safeParse(file).error?.issues.map((i) => i.message);
    expect(
      refusals({
        operators: [
          { email: "alice@example.com", credentials: [cred("A".repeat(22), der()), cred("A".repeat(22), der())] },
        ],
      }),
    ).toEqual([`credential ${"A".repeat(12)}… is listed twice under alice@example.com with different keys`]);
    const shared = der();
    expect(
      refusals({
        operators: [
          { email: "alice@example.com", credentials: [cred("A".repeat(22), shared)] },
          { email: "mallory@example.com", credentials: [cred("B".repeat(22), shared)] },
        ],
      }),
    ).toEqual(["one public key is listed under alice@example.com and mallory@example.com"]);
    expect(
      refusals({
        operators: [
          { email: "alice@example.com", credentials: [cred("A".repeat(22), der())] },
          { email: "mallory@example.com", credentials: [cred("A".repeat(22), der())] },
        ],
      }),
    ).toEqual([`credential ${"A".repeat(12)}… is listed under alice@example.com and mallory@example.com`]);
  });

  it("reads every entry of a list longer than wardensec-policy-check allows", () => {
    const people = (n: number, prefix: string) => Array.from({ length: n }, (_, i) => `${prefix}${i}@example.com`);
    const crowded = {
      email: "keys@example.com",
      credentials: Array.from({ length: OPERATOR_LIMITS.passkeys + 1 }, (_, i) =>
        cred(`K${String(i).padStart(21, "0")}`, der()),
      ),
    };
    const file = {
      viewers: people(OPERATOR_LIMITS.viewers + 1, "viewer"),
      operators: [...people(OPERATOR_LIMITS.operators + 1, "op").map((email) => ({ email, credentials: [] })), crowded],
    };
    expect(StrictOperatorsFile.safeParse(file).success).toBe(false);
    const read = OperatorsFile.parse(file);
    expect([read.viewers.length, read.operators.length, read.operators.at(-1)?.credentials.length]).toEqual([
      201, 52, 9,
    ]);
  });
});
