import { describe, expect, it } from "vitest";
import { evidence as sampleRecord } from "../model/__fixtures__/samples.js";
import { DetectorPack } from "../model/config.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import {
  ACCT,
  ACCT_HANDLE,
  burst,
  evidence,
  persisting,
  recon,
  TID_CREATE,
  TID_LIST,
  TID_PULL,
  t2Output,
  t3For,
} from "./__fixtures__/model.js";
import { projectFinding, projectT3, T3Payload } from "./project.js";
import { sweep } from "./redact.js";
import { estimateTokens, predictT3Output } from "./tiers.js";
import {
  applyFindingVerdicts,
  applyVerdicts,
  buildClaims,
  buildFindingClaims,
  FINDING_CLAIM_EVIDENCE,
  type FindingCandidate,
  findingClaim,
  findingClaimText,
  halveFindingClaims,
  type VerifyContext,
  verifyOrder,
  withAbsentLeaves,
} from "./verify.js";

function at<T>(arr: readonly T[], i: number): T {
  const x = arr[i];
  if (x === undefined) throw new Error(`fixture index ${i}`);
  return x;
}

function seq(): () => number {
  let i = 0;
  return () => {
    i = (i + 0.37) % 1;
    return i;
  };
}

function vctx(): VerifyContext {
  const ev = evidence();
  return {
    evidence: new Map(ev.map((e) => [e.ref, e])),
    by_handle: new Map([
      ["user-7", [TID_CREATE, TID_LIST, TID_PULL]],
      ["user-8", []],
    ]),
    rng: seq(),
    regions: ["us-east-1", "us-west-2"],
  };
}

describe("refute-only verifier", () => {
  it("builds claims from correlations and the summary, selects evidence by code, seeds 1-2 false claims", () => {
    const built = buildClaims(t2Output(), vctx());
    const real = built.claims.filter((c) => c.source.kind !== "seeded");
    expect(real).toHaveLength(2);
    expect(built.seeded_false).toBeGreaterThanOrEqual(1);
    expect(built.seeded_false).toBeLessThanOrEqual(2);
    expect(built.claims.map((c) => c.claim_id)).toEqual(
      built.claims.map((_, i) => `c-${String(i + 1).padStart(2, "0")}`),
    );
    const correlation = real.find((c) => c.source.kind === "correlation");
    expect(correlation?.evidence.map((e) => e.ref)).toEqual([TID_CREATE, TID_LIST, TID_PULL]);
    const seeded = built.claims.find((c) => c.source.kind === "seeded");
    expect(seeded?.text).not.toBe(correlation?.text);
    expect(T3Payload.safeParse(built.payload).success).toBe(true);
    // The verifier payload carries no hint of which claim is seeded.
    expect(JSON.stringify(built.payload)).not.toContain("seeded");
  });

  it("caps selected evidence at 30 records plus the aggregate row", () => {
    const ctx = vctx();
    const many = Array.from({ length: 40 }, (_, i) => ({
      ...at(evidence(), 0),
      ref: `t/${String(i).padStart(8, "0")}-1234-4abc-8def-0123456789ab`,
    }));
    ctx.evidence = new Map(many.map((e) => [e.ref, e]));
    ctx.by_handle = new Map([["user-7", many.map((e) => e.ref)]]);
    ctx.aggregate_row = { ref: "e/AggRow111111", kind: "iam.user", attrs: { n: 1 }, time_bucket: "2026-09-08T03" };
    const built = buildClaims(t2Output(), ctx);
    const c = built.claims.find((x) => x.source.kind === "correlation");
    expect(c?.evidence.length).toBeLessThanOrEqual(31);
    expect(c?.evidence.at(-1)?.ref).toBe("e/AggRow111111");
  });

  it("renders only supported real claims and reports the verdict distribution", () => {
    const built = buildClaims(t2Output(), vctx());
    const cited = new Map(built.claims.map((c) => [c.claim_id, [TID_CREATE]]));
    const r = applyVerdicts(built.claims, t3For(built.claims), cited);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.supported.map((s) => s.source.kind).sort()).toEqual(["correlation", "summary"]);
    expect(r.refuted).toBe(built.seeded_false);
    expect(r.distribution.contradicted).toBe(built.seeded_false);
    const unsupported = t3For(built.claims);
    const real = built.claims.find((c) => c.source.kind === "correlation");
    for (const v of unsupported.verdicts) if (v.claim_id === real?.claim_id) v.verdict = "unsupported";
    const r2 = applyVerdicts(built.claims, unsupported, cited);
    expect(r2.ok && r2.supported.map((s) => s.source.kind)).toEqual(["summary"]);
  });

  it("fails the verifier when a seeded false claim is marked supported", () => {
    const built = buildClaims(t2Output(), vctx());
    const verdicts = t3For(built.claims);
    for (const v of verdicts.verdicts) v.verdict = "supported";
    const r = applyVerdicts(built.claims, verdicts, new Map());
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.reason).toBe("LLM_VERIFIER_FAIL");
    expect(r.accepted_false.length).toBe(built.seeded_false);
  });

  it("treats a missing verdict as unsupported", () => {
    const built = buildClaims(t2Output(), vctx());
    const r = applyVerdicts(built.claims, { verdicts: [] }, new Map());
    expect(r.ok && r.supported).toEqual([]);
    expect(r.ok && r.distribution.unsupported).toBe(built.claims.length);
  });
});

describe("finding claims: one sentence per finding, judged against what it cites", () => {
  const accounts = { [ACCT]: ACCT_HANDLE };
  const index = () => new Map(evidence().map((e) => [e.ref, e]));
  const candidate = (f: ReturnType<typeof burst>): FindingCandidate => ({
    finding: f,
    projection: projectFinding(f, accounts),
  });

  it("writes the claim as the static title then every fact in key order, identifiers and long digit runs left out", () => {
    const f = persisting();
    f.facts = {
      instances: 5,
      principal_h: "0123456789abcdef0123456789abcdef",
      zero_baseline: true,
      big: 123456789012345,
    };
    expect(findingClaimText(projectFinding(f, accounts))).toBe(
      "Weak-IMDS instance set: instances=5, zero_baseline=true",
    );
  });

  it("orders worst first, delta before what persists, packs batches inside max_in, and seeds a flipped fact", () => {
    const b = burst();
    const r = recon();
    const p = persisting();
    r.facts = { ...r.facts, regions_new: true };
    const { batches, skipped, over_cap } = buildFindingClaims(
      [candidate(p), candidate(r), candidate(b)],
      index(),
      40_000,
      ["us-east-1"],
    );
    expect(batches).toHaveLength(1);
    expect(skipped).toBe(0);
    expect(over_cap).toBe(0);
    const batch = batches[0];
    if (batch === undefined) throw new Error("batch");
    const real = batch.claims.filter((c) => c.source.kind === "finding");
    // Critical burst (NEW) before high recon (NEW) before high imds (PERSISTING): the order that decides who
    // makes the cap. The batch itself is shuffled with its seeds, so the payload order says nothing.
    expect([p, r, b].sort(verifyOrder).map((f) => f.finding_id)).toEqual([b.finding_id, r.finding_id, p.finding_id]);
    expect(real.map((c) => (c.source.kind === "finding" ? c.source.fid : "")).sort()).toEqual(
      [b.finding_id, r.finding_id, p.finding_id].sort(),
    );
    expect(batch.seeded_false).toBeGreaterThanOrEqual(1);
    const seeded = batch.claims.filter((c) => c.source.kind === "seeded");
    expect(seeded.some((c) => c.source.kind === "seeded" && c.source.variant === "flipped_fact")).toBe(true);
    // Every claim carries only what its finding cites, capped.
    for (const c of real) expect(c.evidence.length).toBeLessThanOrEqual(FINDING_CLAIM_EVIDENCE);
    expect(T3Payload.safeParse(batch.payload).success).toBe(true);
    // Deterministic: the same board builds the same payload, so the cache answers the second run.
    const again = buildFindingClaims([candidate(b), candidate(p), candidate(r)], index(), 40_000, ["us-east-1"]);
    expect(JSON.stringify(again.batches[0]?.payload)).toBe(JSON.stringify(batch.payload));
  });

  // What settles a verdict: the claim names its rule and how much of what it cites is shown, a cited material field the
  // record lacks reads "absent" rather than nothing, and the batch carries the legend for the fact keys its claims use
  // — from which the seeded flip prefers a pair the verifier can find in a record.
  it("carries the rule, the scope, absent cited leaves and the legend; the seeded flip prefers a non-derived pair", () => {
    const f = persisting();
    f.rule_id = "V-022";
    f.facts = { by_root: true, console_users: 3, mfa_active: false };
    f.evidence = [
      {
        ref: "e/5tQ1Ab9cDe2f",
        fields: ["material.HttpTokens", "material.Missing.Leaf", "volatile.Unread"],
        ahash_at_eval: "a".repeat(64),
      },
      { ref: "e/zzzzzzzzzzzz", fields: ["material.x"], ahash_at_eval: "a".repeat(64) },
    ];
    const { batches } = buildFindingClaims([candidate(f)], index(), 40_000, ["us-east-1"]);
    const batch = batches[0];
    if (batch === undefined) throw new Error("batch");
    const real = batch.claims.find((c) => c.source.kind === "finding");
    if (real === undefined) throw new Error("claim");
    expect(real.rule).toBe("V-022");
    expect(real.facts).toEqual(["by_root", "console_users", "mfa_active"]);
    // Two cited, one in the index.
    expect(real.scope).toEqual({ cited: 2, shown: 1 });
    const attrs = real.evidence[0]?.attrs ?? {};
    expect(attrs.HttpTokens).toBeDefined();
    expect(attrs.HttpTokens).not.toBe("absent");
    expect(attrs["Missing.Leaf"]).toBe("absent");
    expect(attrs.Unread).toBeUndefined();
    // The payload carries both, the legend once per batch for the keys used, and parses.
    const sent = batch.payload.claims.find((c) => c.rule === "V-022");
    expect(sent?.scope).toEqual({ cited: 2, shown: 1 });
    expect(Object.keys(batch.payload.legend?.["V-022"] ?? {}).sort()).toEqual([
      "by_root",
      "console_users",
      "mfa_active",
    ]);
    expect(batch.payload.legend?.["V-022"]?.console_users?.derived).toBe(true);
    expect(T3Payload.safeParse(batch.payload).success).toBe(true);
    expect(projectT3(batch.payload.claims, undefined, batch.payload.legend).legend?.["V-022"]).toBeDefined();
    // by_root=true comes first in key order but is derived; the flip lands on mfa_active.
    const seeded = batch.claims.find((c) => c.source.kind === "seeded" && c.source.variant === "flipped_fact");
    expect(seeded?.text).toContain("mfa_active=true");
    expect(seeded?.text).toContain("by_root=true");
    expect(seeded?.rule).toBe("V-022");
    expect(seeded?.scope).toEqual(real.scope);
  });

  // MODEL-14: the seed is planted only where the T3 prompt tells the verifier to look — a pair after the title that
  // the legend does not mark derived. A derived pair or the title's own number seeds a "false" claim the verifier is
  // right to support; batches that fail this check are discarded for exactly that.
  describe("the seeded false claim lands only on a pair the verifier can refute", () => {
    const ROOT_24H = "Root credentials used in the last 24 h";
    const seedsOf = (rule: Finding["rule_id"], title: string, facts: Finding["facts"]) => {
      const f: Finding = { ...persisting(), rule_id: rule, title, facts };
      const batch = at(buildFindingClaims([candidate(f)], index(), 40_000, ["us-east-1"]).batches, 0);
      expect(T3Payload.safeParse(batch.payload).success).toBe(true);
      const seeded = batch.claims.filter((c) => c.source.kind === "seeded");
      expect(batch.seeded_false).toBe(seeded.length);
      return seeded;
    };

    it("never flips a claim whose only flags are derived", () => {
      const seeded = seedsOf("V-022", ROOT_24H, { by_root: true });
      expect(seeded).toEqual([]);
    });

    it("never bumps a derived count", () => {
      const seeded = seedsOf("V-017a", "Repeated connections to an admin or database port from one source", {
        accepted: 40,
      });
      expect(seeded).toEqual([]);
    });

    it("never bumps a number in the static title", () => {
      expect(seedsOf("V-022", ROOT_24H, { console_users: 3 })).toEqual([]);
      expect(seedsOf("V-041", "IAM role with no recorded use in 90 days; consumer status unknown", {})).toEqual([]);
    });

    it("lowers a non-derived count after the title, and nothing else", () => {
      const seeded = seedsOf("V-022", ROOT_24H, { console_users: 3, keys_active: 1 });
      expect(seeded).toHaveLength(1);
      const s = at(seeded, 0);
      expect(s.source).toEqual({ kind: "seeded", variant: "inverted_count" });
      expect(s.text).toBe(`${ROOT_24H}: console_users=3, keys_active=0`);
    });

    // The prompt excuses a count larger than the sample shows, and a list's record shows at most twelve entries:
    // 51 archived ids against twelve shown is a claim the verifier is right to support. The seed goes below
    // what is shown, never above it, and a zero (nothing below it) is not seeded.
    it("seeds a list-length count below the entries a record can show, never above the real one", () => {
      const ARCHIVED = "GuardDuty findings archived";
      const many = seedsOf("V-002", ARCHIVED, { finding_ids: 50 });
      expect(many).toHaveLength(1);
      expect(at(many, 0).text).toBe(`${ARCHIVED}: finding_ids=11`);
      const few = seedsOf("V-002", ARCHIVED, { finding_ids: 4 });
      expect(at(few, 0).text).toBe(`${ARCHIVED}: finding_ids=3`);
      expect(seedsOf("V-002", ARCHIVED, { finding_ids: 0 })).toEqual([]);
    });
  });

  it("marks an absent leaf only for a cited material path the projection carries neither as a leaf nor as a tree", () => {
    const p = {
      ref: "e/aaaaaaaaaaaa",
      kind: "iam.role",
      attrs: { "Tags.0.Key": "res-1", Status: "Active" },
      time_bucket: "2026-09-08T06",
    } as const;
    const out = withAbsentLeaves(p, ["material.Tags", "material.Status", "material.Gone", "volatile.RoleLastUsed"]);
    expect(out.attrs).toEqual({ "Tags.0.Key": "res-1", Status: "Active", Gone: "absent" });
  });

  it("reads a cited list of objects (`material.ports[].port`) as present when any element is, and never writes `[]`", () => {
    const p = {
      ref: "e/aaaaaaaaaaaa",
      kind: "k8s.service",
      attrs: { "ports.0.port": 5432, "ports.0.protocol": "TCP", type: "LoadBalancer" },
      time_bucket: "2026-09-08T06",
    } as const;
    const out = withAbsentLeaves(p, [
      "material.ports[].port",
      "material.ports[0].protocol",
      // An empty list, a list of dropped leaves or no list at all look the same in a projection: never "absent".
      "material.lb_source_ranges[]",
      "material.IpPermissions[].IpRanges[].CidrIp",
      "material.ports[1].port",
    ]);
    expect(out.attrs).toEqual({ ...p.attrs, "ports.1.port": "absent" });
    expect(T3Payload.shape.claims.element.shape.evidence.element.safeParse(out).success).toBe(true);
  });

  it("judges absence against the record when it has it: a dropped identifier or account id is not absent", () => {
    const record: EvidenceRecord = {
      ...sampleRecord(),
      eid: "e/aaaaaaaaaaaa",
      material: { Arn_h: "a".repeat(32), Owner: "123456789012", Rules: [{ Days: 3 }] },
      untrusted: { "material.Name": "STR#1" },
      fingerprints: { "material.Secret": { detector: "aws_access_key_id" as const, hmac: "b".repeat(32) } },
    };
    const p = { ref: "e/aaaaaaaaaaaa", kind: "s3.bucket", attrs: {}, time_bucket: "2026-09-08T06" } as const;
    const fields = ["material.Arn_h", "material.Owner", "material.Name", "material.Secret", "material.Gone"];
    expect(withAbsentLeaves(p, fields, record).attrs).toEqual({ Gone: "absent" });
    // A record for another ref never decides: the projection's own reading stands.
    expect(withAbsentLeaves(p, ["material.Gone"], { ...record, eid: "e/bbbbbbbbbbbb" }).attrs).toEqual({
      Gone: "absent",
    });
  });

  it("leaves a fact the sweep reads as a secret out of the claim, and out of its legend keys", () => {
    const f = burst();
    f.facts = { ...f.facts, first_bucket: "2026-09-08T06", last_bucket: "2026-09-08T07" };
    const claim = findingClaim(projectFinding(f, { [ACCT]: ACCT_HANDLE }));
    expect(claim.text).not.toContain("first_bucket");
    expect(claim.keys).not.toContain("first_bucket");
    expect(claim.keys).not.toContain("last_bucket");
    expect(claim.keys.length).toBeGreaterThan(0);
    expect(sweep(claim.text, { packs: DetectorPack.options }).hits).toBe(0);
  });

  it("skips a finding whose cited records are not in the index and splits batches at max_in", () => {
    const orphan = persisting();
    orphan.evidence = [{ ref: "e/zzzzzzzzzzzz", fields: ["material.x"], ahash_at_eval: "a".repeat(64) }];
    const cap = 900;
    const { batches, skipped } = buildFindingClaims(
      [candidate(burst()), candidate(orphan), candidate(recon())],
      index(),
      cap,
      ["us-east-1"],
    );
    expect(skipped).toBe(1);
    expect(batches.length).toBeGreaterThanOrEqual(2);
    // What the stage sends is the batch with its seeded claims: they are added after packing, and the stage hands the
    // payload to the ladder with no size check of its own.
    for (const b of batches) expect(estimateTokens(b.payload)).toBeLessThanOrEqual(cap);
    // A claim no batch can hold once its seed is counted is skipped, never sent oversize.
    const tiny = buildFindingClaims([candidate(burst()), candidate(recon())], index(), 120, ["us-east-1"]);
    expect(tiny.batches).toEqual([]);
    expect(tiny.skipped).toBe(2);
  });

  it("packs a batch the verifier's output ceiling can answer, not only one its input can carry", () => {
    const cands = [candidate(burst()), candidate(recon()), candidate(persisting())];
    // Input alone: one batch. The answer is one verdict per claim, and the ceiling is what bounds it.
    expect(buildFindingClaims(cands, index(), 40_000, ["us-east-1"]).batches).toHaveLength(1);
    const tight = predictT3Output(1 + 2);
    const { batches, over_cap } = buildFindingClaims(cands, index(), 40_000, ["us-east-1"], tight);
    expect(batches.length).toBeGreaterThan(1);
    for (const b of batches) expect(predictT3Output(b.claims.length)).toBeLessThanOrEqual(tight);
    expect(over_cap).toBeGreaterThanOrEqual(0);
  });

  it("halves a batch for one smaller attempt, re-seeding each half, and refuses to halve one claim", () => {
    // Two claims that each carry a pair the verifier can refute (burst()'s facts are all derived, so it carries none).
    const imds = { ...persisting(), facts: { instances: 5, imdsv1: true } };
    const { batches } = buildFindingClaims([candidate(imds), candidate(recon())], index(), 40_000, ["us-east-1"]);
    const batch = at(batches, 0);
    const halves = halveFindingClaims(batch, index(), ["us-east-1"]);
    expect(halves).not.toBeNull();
    if (halves === null) throw new Error("halves");
    const real = (b: (typeof halves)[0]) => b.claims.filter((c) => c.source.kind === "finding").length;
    expect(real(halves[0]) + real(halves[1])).toBe(2);
    // A half the verifier cannot be held to is no use: every half carries its own false claim.
    for (const h of halves) {
      expect(h.seeded_false).toBeGreaterThanOrEqual(1);
      expect(h.payload.claims.map((c) => c.claim_id)).toEqual(h.claims.map((c) => c.claim_id));
    }
    expect(halveFindingClaims(halves[0], index(), ["us-east-1"])).toBeNull();
  });

  it("reads one verdict per finding and discards the batch when a seeded false claim is marked supported", () => {
    const { batches } = buildFindingClaims([candidate(burst()), candidate(recon())], index(), 40_000, ["us-east-1"]);
    const batch = batches[0];
    if (batch === undefined) throw new Error("batch");
    const ok = applyFindingVerdicts(batch.claims, t3For(batch.claims));
    expect(ok.ok).toBe(true);
    if (!ok.ok) return;
    expect(ok.verdicts.get(burst().finding_id)?.verdict).toBe("supported");
    expect(ok.refuted).toBe(ok.seeded_false);
    const lazy = t3For(batch.claims);
    lazy.verdicts = lazy.verdicts.map((v) => ({ ...v, verdict: "supported" as const }));
    const bad = applyFindingVerdicts(batch.claims, lazy);
    expect(bad.ok).toBe(false);
    if (bad.ok) return;
    expect(bad.reason).toBe("LLM_VERIFIER_FAIL");
    expect(bad.accepted_false.length).toBe(bad.seeded_false);
  });
});
