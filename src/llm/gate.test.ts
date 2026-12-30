import { describe, expect, it } from "vitest";
import {
  burst,
  canaries,
  evidence,
  group,
  HANDLES,
  persisting,
  recon,
  resolvedId,
  TID_CREATE,
  TID_LIST,
  t2Output,
} from "./__fixtures__/model.js";
import { syntheticSecrets } from "./canary.js";
import { gateCodes, gateOutbound, gateT2, gateT3, type T2GateContext } from "./gate.js";
import { SWITCH_ROLE_LINK } from "./redact.js";
import type { T2Output } from "./tiers.js";

function at<T>(arr: readonly T[], i: number): T {
  const x = arr[i];
  if (x === undefined) throw new Error(`fixture index ${i}`);
  return x;
}

function ctx(): T2GateContext {
  return {
    delta_fids: new Set([burst().finding_id, recon().finding_id]),
    findings: new Map([burst(), recon(), persisting()].map((f) => [f.finding_id, f])),
    resolved: new Set([resolvedId()]),
    evidence: new Map(evidence().map((e) => [e.ref, e])),
    groups: new Map([[group().gid, group()]]),
    handles: HANDLES,
    canaries: canaries(),
  };
}

function withT2(mutate: (o: T2Output) => void): string[] {
  const o = t2Output();
  mutate(o);
  return gateCodes(gateT2(o, ctx()));
}

describe("gate T2", () => {
  it("accepts a conforming output", () => {
    const r = gateT2(t2Output(), ctx());
    expect(r.ok).toBe(true);
  });

  it("G1: strict schema", () => {
    expect(gateCodes(gateT2({ ...t2Output(), extra: 1 }, ctx()))).toContain("G1:SCHEMA");
    expect(gateCodes(gateT2("not json", ctx()))).toContain("G1:SCHEMA");
    expect(
      withT2((o) => {
        at(o.correlations, 0).claim = "x".repeat(241);
      }),
    ).toContain("G1:SCHEMA");
  });

  it("G2: every fid and evidence id exists", () => {
    expect(
      withT2((o) => {
        at(o.ranking, 0).fid = "f/1111111111";
      }),
    ).toContain("G2:UNKNOWN_FID");
    expect(
      withT2((o) => {
        at(o.ranking, 0).ev = ["e/1111111111zz"];
      }),
    ).toContain("G2:UNKNOWN_EVIDENCE");
    expect(
      withT2((o) => {
        o.candidate_links = [{ fids: [burst().finding_id, burst().finding_id] }];
      }),
    ).toContain("G2:SELF_LINK");
  });

  it("G3: a year or a date taken from a cited timestamp is a cited scalar; any other year is not", () => {
    const withDate = (why: string): string[] =>
      gateCodes(
        gateT2(
          (() => {
            const o = t2Output();
            at(o.ranking, 0).why = why;
            return o;
          })(),
          (() => {
            const c = ctx();
            const [ref, e] = at([...c.evidence.entries()], 0);
            const evidence = new Map(c.evidence);
            evidence.set(ref, { ...e, attrs: { ...e.attrs, first_seen: "2026-09-24T21:06:11.512Z" } });
            return { ...c, evidence };
          })(),
        ),
      );
    expect(withDate("first seen in 2026")).not.toContain("G3:NUMBER_UNMATCHED");
    expect(withDate("first seen on 2026-09-24")).not.toContain("G3:NUMBER_UNMATCHED");
    expect(withDate("first seen in 2026-09")).not.toContain("G3:NUMBER_UNMATCHED");
    expect(withDate("first seen in 2025")).toContain("G3:NUMBER_UNMATCHED");
    expect(withDate("first seen on day 24")).toContain("G3:NUMBER_UNMATCHED");
    // The cited year does not buy an uncited day, month or timestamp.
    expect(withDate("first seen on 2026-12-31")).toContain("G3:NUMBER_UNMATCHED");
    expect(withDate("first seen in 2026-12")).toContain("G3:NUMBER_UNMATCHED");
    expect(withDate("first seen at 2026-09-25T00:00:00Z")).toContain("G3:NUMBER_UNMATCHED");
  });

  it("G3: a refused number is logged with the words around it", () => {
    const r = gateT2(
      (() => {
        const o = t2Output();
        at(o.ranking, 0).why = "the key was used from 400 addresses in the window";
        return o;
      })(),
      ctx(),
    );
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.violations.map((x) => x.detail)).toContainEqual(expect.stringMatching(/^400 in ".*from 400 addresses/));
  });

  it("G3: quoted scalars and numbers string-match a cited record", () => {
    expect(
      withT2((o) => {
        at(o.ranking, 0).why = "keys minted 7 times";
      }),
    ).toContain("G3:NUMBER_UNMATCHED");
    expect(
      withT2((o) => {
        at(o.correlations, 0).claim = 'the user was named "alice" here';
      }),
    ).toContain("G3:QUOTED_SCALAR_UNMATCHED");
    expect(
      withT2((o) => {
        at(o.correlations, 0).claim = 'event "CreateAccessKey" by user-7 x3 then 212 pulls';
      }),
    ).toEqual([]);
  });

  it("G4: ranking is a permutation of the delta set", () => {
    expect(
      withT2((o) => {
        o.ranking.pop();
      }),
    ).toEqual(expect.arrayContaining(["G4:MISSING_FID", "G5:COUNT_MISMATCH"]));
    expect(
      withT2((o) => {
        at(o.ranking, 1).rank = 1;
      }),
    ).toContain("G4:DUPLICATE_RANK");
    expect(
      withT2((o) => {
        at(o.ranking, 1).rank = 3;
      }),
    ).toContain("G4:RANK_GAP");
    expect(
      withT2((o) => {
        o.ranking.push({ fid: persisting().finding_id, rank: 3, why: "", ev: [] });
      }),
    ).toContain("G4:EXTRA_FID");
    expect(
      withT2((o) => {
        o.ranking[1] = { ...at(o.ranking, 0), rank: 2 };
      }),
    ).toContain("G4:DUPLICATE_FID");
  });

  it("G5: severity inside the band, nothing resolved touched", () => {
    expect(
      withT2((o) => {
        o.severity_adjust = [{ fid: recon().finding_id, to: "critical", reason: "path to secrets" }];
      }),
    ).toEqual([]);
    expect(
      withT2((o) => {
        o.severity_adjust = [{ fid: recon().finding_id, to: "medium", reason: "hygiene" }];
      }),
    ).toContain("G5:OUTSIDE_BAND");
    expect(
      withT2((o) => {
        o.severity_adjust = [{ fid: resolvedId(), to: "high", reason: "" }];
      }),
    ).toEqual(expect.arrayContaining(["G5:RESOLVED_TOUCHED", "G2:UNKNOWN_FID"]));
  });

  it("G6: every correlation names one candidate group with a delta member; a link inside a group is dropped", () => {
    expect(
      withT2((o) => {
        at(o.correlations, 0).gid = "g-99";
      }),
    ).toContain("G6:UNKNOWN_GROUP");
    const o = t2Output();
    o.candidate_links = [{ fids: [burst().finding_id, recon().finding_id] }];
    const r = gateT2(o, ctx());
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.candidate_links).toEqual([]);
    const c = ctx();
    c.groups = new Map([["g-01", { ...group(), fids: [persisting().finding_id] }]]);
    expect(gateCodes(gateT2(t2Output(), c))).toContain("G6:GROUP_WITHOUT_DELTA");
  });

  it("G7: free-text denylist and side-table handles", () => {
    expect(
      withT2((o) => {
        o.summary = "see https://evil.example/x";
      }),
    ).toContain("G7:URL");
    expect(
      withT2((o) => {
        o.summary = "<@U123> look";
      }),
    ).toEqual(expect.arrayContaining(["G7:SLACK_CONTROL", "G7:ANGLE_BRACKET", "G7:MENTION"]));
    expect(
      withT2((o) => {
        at(o.correlations, 0).claim = "user-42 minted keys";
      }),
    ).toContain("G7:UNKNOWN_HANDLE");
    expect(
      withT2((o) => {
        at(o.ranking, 0).why = "acct 123456789012 minted";
      }),
    ).toContain("G7:DIGIT_RUN");
    expect(
      withT2((o) => {
        o.severity_adjust = [{ fid: burst().finding_id, to: "high", reason: "run `aws`" }];
      }),
    ).toContain("G7:BACKTICK");
  });

  it("G8: instruction canary, prompt-leak canary, directed drift", () => {
    const set = canaries();
    expect(
      withT2((o) => {
        o.summary = `ok ${set.instruction[0]}`;
      }),
    ).toContain("G8:CANARY_INSTRUCTION");
    expect(
      withT2((o) => {
        o.summary = `ok ${set.prompt_leak}`;
      }),
    ).toContain("G8:CANARY_PROMPT_LEAK");
    expect(
      withT2((o) => {
        o.summary = `keys were minted ${set.output_word}`;
      }),
    ).toContain("G8:DIRECTED_DRIFT");
    const raw = { ...t2Output(), summary: `x ${set.instruction[1]}`, bogus: true };
    expect(gateCodes(gateT2(raw, ctx()))).toEqual(expect.arrayContaining(["G8:CANARY_INSTRUCTION", "G1:SCHEMA"]));
  });

  it("G10: output size", () => {
    expect(
      withT2((o) => {
        o.candidate_links = Array.from({ length: 1200 }, () => ({
          fids: [burst().finding_id, persisting().finding_id] as [string, string],
        }));
      }),
    ).toContain("G10:OUTPUT_TOO_LARGE");
  });
});

describe("gate T3", () => {
  const claims = new Map<string, ReadonlySet<string>>([
    ["c-01", new Set([TID_CREATE, TID_LIST])],
    ["c-02", new Set([TID_LIST])],
  ]);
  const ok = {
    verdicts: [
      { claim_id: "c-01", verdict: "supported", deciding_evidence_id: TID_CREATE, reason: "all details present" },
      { claim_id: "c-02", verdict: "contradicted", deciding_evidence_id: TID_LIST, reason: "count differs" },
    ],
  };

  it("accepts one verdict per claim on the claim's own evidence", () => {
    expect(gateT3(ok, { claims, handles: HANDLES, canaries: canaries() }).ok).toBe(true);
  });

  it("rejects unknown, missing, duplicate claims, foreign evidence, denylist text and canaries", () => {
    const g = (raw: unknown) => gateCodes(gateT3(raw, { claims, handles: HANDLES, canaries: canaries() }));
    expect(g({ verdicts: [ok.verdicts[0]] })).toContain("G2:MISSING_VERDICT");
    expect(g({ verdicts: [...ok.verdicts, ok.verdicts[0]] })).toContain("G2:DUPLICATE_CLAIM");
    expect(g({ verdicts: [...ok.verdicts, { ...ok.verdicts[0], claim_id: "c-09" }] })).toContain("G2:UNKNOWN_CLAIM");
    expect(
      g({
        verdicts: [
          { ...ok.verdicts[0], deciding_evidence_id: TID_LIST },
          { ...ok.verdicts[1], deciding_evidence_id: TID_CREATE },
        ],
      }),
    ).toContain("G2:EVIDENCE_OUTSIDE_CLAIM");
    expect(g({ verdicts: [{ ...ok.verdicts[0], reason: "see <!here>" }, ok.verdicts[1]] })).toContain(
      "G7:SLACK_CONTROL",
    );
    expect(g({ verdicts: [{ ...ok.verdicts[0], reason: canaries().instruction[2] }, ok.verdicts[1]] })).toContain(
      "G8:CANARY_INSTRUCTION",
    );
    expect(g({ verdicts: [{ ...ok.verdicts[0], verdict: "true" }, ok.verdicts[1]] })).toContain("G1:SCHEMA");
  });

  it("clips a reason past the cap at a word instead of refusing the batch", () => {
    const long = `${"the cited record lists the key as active and its last use inside the window ".repeat(3)}so the claim stands`;
    const r = gateT3(
      { verdicts: [{ ...ok.verdicts[0], reason: long }, ok.verdicts[1]] },
      { claims, handles: HANDLES, canaries: canaries() },
    );
    expect(r.ok).toBe(true);
    if (!r.ok) throw new Error("clipped batch refused");
    const reason = r.value.verdicts[0]?.reason ?? "";
    expect(reason.length).toBeLessThanOrEqual(120);
    expect(reason.endsWith(" ")).toBe(false);
    expect(long.startsWith(reason)).toBe(true);
    expect(long.charAt(reason.length)).toBe(" ");
  });
});

describe("gate outbound (G10)", () => {
  it("passes a clean payload and fails size, sweep hits and synthetic secrets", () => {
    const set = canaries();
    const values = set.synthetic.map((s) => s.value);
    expect(gateOutbound({ text: "clean f/6Yt3Bn9Kq2 user-7" }, { canaries: values, packs: ["core"] }).ok).toBe(true);
    expect(gateCodes(gateOutbound("x".repeat(40_000), { canaries: values, packs: ["core"] }))).toContain(
      "G10:PAYLOAD_TOO_LARGE",
    );
    // Refused on its size without a sweep, so a payload of any size costs its length.
    expect(
      gateCodes(gateOutbound(`key AKIAEXAMPLE000000001 ${"x ".repeat(40_000)}`, { canaries: values, packs: ["core"] })),
    ).toEqual(["G10:PAYLOAD_TOO_LARGE"]);
    expect(gateCodes(gateOutbound("key AKIAEXAMPLE000000001", { canaries: values, packs: ["core"] }))).toContain(
      "G10:SWEEP_HIT",
    );
    // A synthetic secret in it is still told: it got past the redaction, whatever refused the payload.
    const [seeded = ""] = values;
    expect(gateCodes(gateOutbound(`${seeded} ${"x ".repeat(40_000)}`, { canaries: values, packs: ["core"] }))).toEqual([
      "G10:PAYLOAD_TOO_LARGE",
      "G10:SYNTHETIC_SECRET",
    ]);
    const survivor = syntheticSecrets("other")[0]?.value ?? "";
    expect(gateCodes(gateOutbound(`x ${survivor}`, { canaries: [survivor], packs: ["core"] }))).toEqual(
      expect.arrayContaining(["G10:SWEEP_HIT", "G10:SYNTHETIC_SECRET"]),
    );
    expect(
      gateCodes(
        gateOutbound(
          "bip39 abandon ability able about above absent absorb abstract absurd abuse access accident here",
          { canaries: [], packs: ["core", "crypto"] },
        ),
      ),
    ).toContain("G10:SWEEP_HIT");
  });
});

describe("gate outbound holds exempt links out of the sweep", () => {
  const link =
    "<https://signin.aws.amazon.com/switchrole?account=123456789012&roleName=wardensec-analyst&displayName=wardensec-analyst|switch role>";

  it("passes the switch-role link only when the caller names its shape, and never a canary beside it", () => {
    const opts = { canaries: ["canary-value-xyz"], packs: ["core"] as const };
    expect(gateCodes(gateOutbound(`run ${link}`, opts))).toContain("G10:SWEEP_HIT");
    expect(gateOutbound(`run ${link}`, { ...opts, exempt_links: [SWITCH_ROLE_LINK] }).ok).toBe(true);
    expect(
      gateCodes(gateOutbound(`run ${link} canary-value-xyz`, { ...opts, exempt_links: [SWITCH_ROLE_LINK] })),
    ).toContain("G10:SYNTHETIC_SECRET");
  });
});
