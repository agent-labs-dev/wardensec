import { createHash, createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  FIXTURE_ACCOUNT,
  FIXTURE_ESTATE_SALT,
  fixtureChains,
  fixtureEnvelope,
  fixtureSubject,
} from "./__fixtures__/vectors.js";
import {
  canonicalJson,
  chainLeaf,
  inclusionPath,
  merkleRoot,
  publicView,
  rootFromPath,
  signingMessage,
  startCommitment,
  statementSha256,
  subjectHmac,
  viewLevel,
} from "./statement.js";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const sha = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

describe("canonical JSON (RFC 8785 over the integer-only subset)", () => {
  it("sorts keys by UTF-16 code units at every depth and drops whitespace", () => {
    expect(canonicalJson({ b: 1, a: [true, null, { z: "x", é: 2, A: 3 }] })).toBe(
      '{"a":[true,null,{"A":3,"z":"x","é":2}],"b":1}',
    );
  });

  it("escapes strings the way RFC 8785 does", () => {
    expect(canonicalJson({ s: '\u0001"\\\n ' })).toBe('{"s":"\\u0001\\"\\\\\\n "}');
  });

  it("refuses a number that is not a safe integer, and any value JSON cannot carry", () => {
    expect(() => canonicalJson({ n: 1.5 })).toThrow();
    expect(() => canonicalJson({ n: 2 ** 53 })).toThrow();
    expect(() => canonicalJson({ n: Number.NaN })).toThrow();
    expect(() => canonicalJson({ n: undefined })).toThrow();
    expect(() => canonicalJson({ s: "\ud800" })).toThrow();
  });
});

describe("the statement hash and the signed message", () => {
  it("is the SHA-256 of the canonical statement, and the message is WDP1-tagged and fixed length", () => {
    const env = fixtureEnvelope();
    expect(statementSha256(env.statement)).toBe(sha(canonicalJson(env.statement)));
    expect(Buffer.from(signingMessage(env.statement)).toString("utf8")).toBe(
      `WDP1.statement.${statementSha256(env.statement)}`,
    );
  });
});

describe("salted subject HMACs", () => {
  it("is HMAC-SHA256 under the estate salt with the WDP1 tag per kind", () => {
    const want = createHmac("sha256", FIXTURE_ESTATE_SALT).update(`WDP1|acct|${FIXTURE_ACCOUNT}`).digest("hex");
    expect(subjectHmac("acct", FIXTURE_ESTATE_SALT, FIXTURE_ACCOUNT)).toBe(want);
    expect(subjectHmac("org", FIXTURE_ESTATE_SALT, FIXTURE_ACCOUNT)).not.toBe(want);
    expect(subjectHmac("lic", FIXTURE_ESTATE_SALT, FIXTURE_ACCOUNT)).not.toBe(want);
  });

  it("refuses a salt that is not 32 bytes", () => {
    expect(() => subjectHmac("acct", new Uint8Array(16), FIXTURE_ACCOUNT)).toThrow();
  });
});

describe("the public view cannot reveal the account", () => {
  const env = fixtureEnvelope({ level: "sealed", discloseSubject: true, discloseChains: [0, 1], discloseStarts: [0] });
  const view = publicView(env);
  const text = canonicalJson(view);
  const digests = new Set(text.match(/[0-9a-f]{64}/g) ?? []);

  it("drops every opening and every chain", () => {
    expect(Object.keys(view).sort()).toEqual(["estate_key", "estate_sig", "format", "statement"]);
    expect(viewLevel(view)).toBe("public");
  });

  it("carries no account id, organization id or licence id, nor the salt", () => {
    const s = fixtureSubject();
    for (const raw of [s.hub_account, s.org_id, s.licence_id, hex(FIXTURE_ESTATE_SALT)]) {
      expect(text.includes(raw)).toBe(false);
    }
    expect(/\d{12}/.test(text.replace(/[0-9a-f]{64}/g, ""))).toBe(false);
  });

  it("re-salting changes account_hmac, so the value is the salt's, not the account's", () => {
    const other = createHash("sha256").update("another estate").digest();
    const a = subjectHmac("acct", FIXTURE_ESTATE_SALT, FIXTURE_ACCOUNT);
    const b = subjectHmac("acct", other, FIXTURE_ACCOUNT);
    expect(a).not.toBe(b);
    expect(env.statement.subject.account_hmac).toBe(a);
  });

  it("a search over the fixture account's neighbourhood without the salt finds nothing", () => {
    const base = Number(FIXTURE_ACCOUNT);
    const zero = Buffer.alloc(32);
    let tried = 0;
    for (let d = -5000; d <= 5000; d++) {
      const acct = String(base + d).padStart(12, "0");
      const guesses = [
        sha(acct),
        sha(`WDP1|acct|${acct}`),
        createHmac("sha256", zero).update(`WDP1|acct|${acct}`).digest("hex"),
        createHmac("sha256", Buffer.alloc(0)).update(`WDP1|acct|${acct}`).digest("hex"),
        createHmac("sha256", acct).update("WDP1|acct|").digest("hex"),
      ];
      for (const g of guesses) {
        tried++;
        expect(digests.has(g)).toBe(false);
      }
    }
    expect(tried).toBe(10001 * 5);
  });
});

describe("start commitments", () => {
  const salt = createHash("sha256").update("s").digest();
  const value = { estate_key_sha256: "a".repeat(64), run_id: "run-0001", start: "2026-10-01T00:00:00Z" };

  it("binds the salt and the canonical value under the WDP1 start tag", () => {
    const want = sha(Buffer.concat([Buffer.from("WDP1|start|"), salt, Buffer.from(canonicalJson(value))]));
    expect(startCommitment(salt, value)).toBe(want);
  });

  it("changes with any byte of the value or the salt", () => {
    const c = startCommitment(salt, value);
    expect(startCommitment(salt, { ...value, start: "2026-10-01T00:00:01Z" })).not.toBe(c);
    expect(startCommitment(createHash("sha256").update("t").digest(), value)).not.toBe(c);
  });
});

describe("the chain Merkle tree (RFC 9162 shape, salted leaves)", () => {
  const chains = fixtureChains();
  const leaves = chains.map((c) => chainLeaf(c.salt, c.chain));

  it("hashes a leaf as 0x00 || tag || salt || canonical chain", () => {
    const c = chains[0];
    if (c === undefined) throw new Error("fixture has no chains");
    const want = sha(
      Buffer.concat([Buffer.from([0]), Buffer.from("WDP1|chain|"), c.salt, Buffer.from(canonicalJson(c.chain))]),
    );
    expect(hex(chainLeaf(c.salt, c.chain))).toBe(want);
  });

  it("matches the RFC 9162 tree for sizes 0 to 9", () => {
    const node = (l: Uint8Array, r: Uint8Array): Uint8Array =>
      createHash("sha256")
        .update(Buffer.concat([Buffer.from([1]), l, r]))
        .digest();
    const mth = (xs: Uint8Array[]): Uint8Array => {
      if (xs.length === 0) return createHash("sha256").digest();
      if (xs.length === 1) return xs[0] as Uint8Array;
      let k = 1;
      while (k * 2 < xs.length) k *= 2;
      return node(mth(xs.slice(0, k)), mth(xs.slice(k)));
    };
    for (let n = 0; n <= 9; n++) expect(hex(merkleRoot(leaves.slice(0, n)))).toBe(hex(mth(leaves.slice(0, n))));
  });

  it("proves every leaf of every size up to 24, and a wrong index or leaf does not prove", () => {
    for (let n = 1; n <= leaves.length; n++) {
      const sub = leaves.slice(0, n);
      const root = hex(merkleRoot(sub));
      for (let i = 0; i < n; i++) {
        const path = inclusionPath(sub, i);
        expect(hex(rootFromPath(i, n, sub[i] as Uint8Array, path) ?? new Uint8Array())).toBe(root);
        if (n > 1) {
          const j = (i + 1) % n;
          expect(hex(rootFromPath(j, n, sub[i] as Uint8Array, path) ?? new Uint8Array())).not.toBe(root);
        }
      }
    }
  });

  it("refuses a path of the wrong length or an index outside the tree", () => {
    const path = inclusionPath(leaves, 3);
    expect(rootFromPath(3, leaves.length, leaves[3] as Uint8Array, [...path, path[0] as Uint8Array])).toBeNull();
    expect(rootFromPath(3, leaves.length, leaves[3] as Uint8Array, path.slice(1))).toBeNull();
    expect(rootFromPath(leaves.length, leaves.length, leaves[3] as Uint8Array, path)).toBeNull();
  });
});

describe("view level", () => {
  it("is public with no openings, shared with chains, sealed with the subject or a start opening", () => {
    expect(viewLevel(fixtureEnvelope())).toBe("public");
    expect(viewLevel(fixtureEnvelope({ level: "shared", discloseChains: [2] }))).toBe("shared");
    expect(viewLevel(fixtureEnvelope({ level: "sealed", discloseStarts: [0] }))).toBe("sealed");
    expect(viewLevel(fixtureEnvelope({ level: "sealed", discloseSubject: true }))).toBe("sealed");
  });
});
