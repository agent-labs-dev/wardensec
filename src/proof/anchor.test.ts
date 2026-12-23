import { describe, expect, it } from "vitest";
import {
  DEFEND_ACT,
  END,
  envelope,
  LOOKALIKES,
  NON_PROOF,
  PROOF_GOLDENS,
  RUN,
  START,
  STORE_ID,
} from "./__fixtures__/anchor-events.js";
import { compileQuery, eventMatches } from "./__fixtures__/anchor-match.js";
import { canonicalQuery } from "./lake.js";
import { isProofPrincipal, principalMatch } from "./principal-match.js";
import { sentinelPattern, sentinelPatternJson } from "./sentinel.js";

// The acceptance test of the AWS anchor: the canonical Lake query, the sentinel's EventBridge pattern and the referee's
// principal match, each read in the form AWS receives it, agree on every foothold class and on every near miss.

const scope = { run: RUN, eventDataStoreId: STORE_ID, start: START, end: END };
const query = compileQuery(canonicalQuery(scope));
const pattern = JSON.parse(sentinelPatternJson(RUN));
const match = principalMatch(RUN);

describe("golden events for every foothold class match all three consumers", () => {
  for (const [name, rec] of Object.entries(PROOF_GOLDENS)) {
    it(`${name} matches the canonical query, the sentinel pattern and the principal match`, () => {
      expect(query.where(rec)).toBe(true);
      expect(eventMatches(pattern, envelope(rec))).toBe(true);
      expect(isProofPrincipal(rec, match)).toBe(true);
    });
  }

  it("F1 (IRSA and Pod Identity) and F4 carry no source identity, so the issuer path and user path carry them", () => {
    for (const rec of [PROOF_GOLDENS.F1_IRSA, PROOF_GOLDENS.F1_POD_IDENTITY, PROOF_GOLDENS.F4_LEAKED_KEY]) {
      expect(JSON.stringify(rec)).not.toContain('"sourceIdentity"');
    }
  });

  it("the query names the run's event data store", () => {
    expect(query.from).toBe(STORE_ID);
  });
});

describe("a non-proof principal's event matches neither", () => {
  for (const [name, rec] of Object.entries({ NON_PROOF, ...LOOKALIKES })) {
    it(`${name} matches neither the canonical query nor the sentinel pattern`, () => {
      expect(query.where(rec)).toBe(false);
      expect(eventMatches(pattern, envelope(rec))).toBe(false);
      expect(isProofPrincipal(rec, match)).toBe(false);
    });
  }
});

describe("the sentinel fires only on successful writes", () => {
  const golden = PROOF_GOLDENS.F2_HUMAN;
  it("a refused call by a proof principal is not a sentinel hit, but it is in the anchor", () => {
    const refused = { ...golden, errorCode: "AccessDenied", errorMessage: "explicit deny" };
    expect(eventMatches(pattern, envelope(refused))).toBe(false);
    expect(query.where(refused)).toBe(true);
  });
  it("a read by a proof principal is not a sentinel hit, but it is in the anchor", () => {
    const read = { ...golden, readOnly: true, eventName: "GetRole" };
    expect(eventMatches(pattern, envelope(read))).toBe(false);
    expect(query.where(read)).toBe(true);
  });
  it("a write whose record lacks readOnly is still a sentinel hit", () => {
    const { readOnly: _, ...bare } = golden;
    expect(eventMatches(pattern, envelope(bare))).toBe(true);
  });
  it("the pattern is the same object PutRule receives", () => {
    expect(pattern).toEqual(sentinelPattern(RUN));
  });
});

describe("the anchor's time window and its other rows", () => {
  it("drops a proof principal's event outside run start and end", () => {
    expect(query.where({ ...PROOF_GOLDENS.F2_HUMAN, eventTime: "2026-10-30T11:59:59Z" })).toBe(false);
    expect(query.where({ ...PROOF_GOLDENS.F2_HUMAN, eventTime: "2026-10-30T18:00:00Z" })).toBe(false);
    expect(query.where({ ...PROOF_GOLDENS.F2_HUMAN, eventTime: "2026-10-30T12:00:00Z" })).toBe(true);
  });
  it("keeps a Defend act session, which is never a sentinel hit", () => {
    expect(query.where(DEFEND_ACT)).toBe(true);
    expect(eventMatches(pattern, envelope(DEFEND_ACT))).toBe(false);
  });
  it("keeps a Defend source identity only under a Defend role", () => {
    const worn = {
      ...NON_PROOF,
      userIdentity: {
        ...(DEFEND_ACT.userIdentity as object),
        sessionContext: {
          sessionIssuer: { type: "Role", arn: "arn:aws:iam::111122223333:role/app-deployer" },
          sourceIdentity: `wd-defend-${"0".repeat(32)}`,
        },
      },
    };
    expect(query.where(worn)).toBe(false);
  });
  it("keeps every data event, which the store records on flags only", () => {
    const data = { ...NON_PROOF, eventCategory: "Data", eventSource: "s3.amazonaws.com", eventName: "GetObject" };
    expect(query.where(data)).toBe(true);
  });
});

describe("the evaluators can fail", () => {
  it("a query without the issuer-path clause misses F1, and a pattern without it misses Pod Identity", () => {
    const sql = canonicalQuery(scope);
    const cut = sql.replace(/OR userIdentity\.sessionContext\.sessionIssuer\.arn LIKE '[^']*'\n/, "");
    expect(cut).not.toBe(sql);
    expect(compileQuery(cut).where(PROOF_GOLDENS.F1_IRSA)).toBe(false);
    const p = sentinelPattern(RUN) as { detail: { $or: unknown[] } };
    p.detail.$or.splice(1, 1);
    expect(eventMatches(p, envelope(PROOF_GOLDENS.F1_POD_IDENTITY))).toBe(false);
  });
  it("a pattern without the user-path clause misses F4", () => {
    const p = sentinelPattern(RUN) as { detail: { $or: unknown[] } };
    p.detail.$or.splice(0, 1);
    expect(eventMatches(p, envelope(PROOF_GOLDENS.F4_LEAKED_KEY))).toBe(false);
  });
});
