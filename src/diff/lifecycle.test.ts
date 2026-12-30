import { describe, expect, it } from "vitest";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { ACCOUNT } from "../model/__fixtures__/samples.js";
import { Finding, findingIdFor, sha256Hex } from "../model/index.js";
import { MAX_CITED_CHANGES } from "../model/severity-rise.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { canonicalHash } from "../normalise/canonical.js";
import { withRekey } from "../normalise/handles.js";
import { dailyInput } from "../render/__fixtures__/digest.js";
import { renderDigest, renderedText } from "../render/index.js";
import { protectedInputs } from "../rules/__fixtures__/finding-admission.js";
import { fnd, rcpt, rec } from "./__fixtures__/records.js";
import { diffEvidence } from "./evidence.js";
import { computeLifecycle, type LifecycleInput, promoteReminders, tellSeverityRises } from "./lifecycle.js";

const NOW = "2026-09-08T06:00:00Z";
const YESTERDAY = "2026-09-07T06:00:00Z";
const iamOk = rcpt({ collector: "iam", region: "global", status: "OK" });
const ec2Ok = rcpt({ collector: "ec2", region: "us-west-2", status: "OK" });
const eventsOk = rcpt({ collector: "cloudtrail-events", region: "us-west-2", status: "OK" });

const instance = (httpTokens: string, hop = 1) =>
  rec(
    "ec2.instance",
    "i-0123",
    { MetadataOptions: { HttpTokens: httpTokens, HttpPutResponseHopLimit: hop } },
    { region: "us-west-2" },
  );
const weakImds = (f: ReturnType<typeof rec>) =>
  fnd("V-013a", [{ ref: f.eid, fields: ["material.MetadataOptions.HttpTokens"] }], { region: "us-west-2" });

function run(
  over: Partial<LifecycleInput> & { current: readonly Finding[]; baseline: readonly Finding[] | null },
  records: { current: ReturnType<typeof rec>[]; baseline: ReturnType<typeof rec>[] },
  receipts = [iamOk, ec2Ok],
) {
  const diff = diffEvidence({ current: records.current, baseline: records.baseline, receipts });
  const out = computeLifecycle({ now: NOW, diff, receipts, ...over });
  for (const f of out.findings) expect(Finding.safeParse(f).success, JSON.stringify(f.state)).toBe(true);
  return out;
}

it.each(["DISABLED", "ENABLED", undefined])(
  "closes GuardDuty absence only when the detector is enabled (%s)",
  (status) => {
    const anchor = instance("required");
    const finding = {
      ...fnd("V-002", [{ ref: anchor.eid, fields: ["material.MetadataOptions.HttpTokens"] }]),
      facts: { check: "gd_detector_absent" },
    };
    const detector = rec("guardduty.detector", "detector", status === undefined ? {} : { Status: status }, {
      region: "us-west-2",
    });
    const receipts = [ec2Ok, rcpt({ collector: "guardduty", region: "us-west-2", status: "OK" })];
    const out = run(
      {
        current: [],
        baseline: [finding],
        needsOf: () => ["guardduty.detector"],
      },
      { current: [anchor, detector], baseline: [anchor] },
      receipts,
    );
    expect(out.findings[0]?.state).toBe(status === "ENABLED" ? "RESOLVED" : "UNOBSERVED");
  },
);

it("carries an unread legacy regional GuardDuty finding at the current severity", () => {
  const anchor = instance("required");
  const legacy: Finding = {
    ...fnd("V-002", [{ ref: anchor.eid, fields: ["material.MetadataOptions.HttpTokens"] }], { region: "us-west-2" }),
    facts: { check: "gd_detector_absent" },
    severity: { floor: "critical", ceiling: "critical", assigned: "critical", reasons: [] },
  };
  const out = run({ current: [], baseline: [legacy] }, { current: [anchor], baseline: [anchor] });
  expect(out.findings[0]).toMatchObject({ state: "UNOBSERVED", severity: { assigned: "high" } });

  const aggregate: Finding = {
    ...fnd("V-002", []),
    resources: [],
    evidence: legacy.evidence,
    facts: { check: "gd_detector_absent", absent_region_1: "us-west-2" },
  };
  const replaced = run({ current: [aggregate], baseline: [legacy] }, { current: [anchor], baseline: [anchor] });
  expect(replaced.findings.map((f) => f.finding_id)).toEqual([aggregate.finding_id]);
  expect(replaced.counts.RESOLVED).toBe(0);
});

describe("computeLifecycle — this run's findings", () => {
  it("BASELINE on bootstrap, NEW when the fingerprint is not on the baseline board", () => {
    const i = instance("optional");
    const f = weakImds(i);
    const boot = run({ current: [f], baseline: null }, { current: [i], baseline: [] });
    expect(boot.counts).toMatchObject({ BASELINE: 1, NEW: 0, bootstrap: true });
    expect(boot.findings[0]).toMatchObject({ state: "BASELINE", first_seen: NOW, last_seen: NOW, age_days: 0 });
    const day2 = run({ current: [f], baseline: [] }, { current: [i], baseline: [i] });
    expect(day2.counts).toMatchObject({ NEW: 1, BASELINE: 0, bootstrap: false });
    // Yesterday's BASELINE finding is standing today: PERSISTING, never NEW again.
    const day3 = run(
      { current: [f], baseline: [{ ...(boot.findings[0] as Finding) }] },
      { current: [i], baseline: [i] },
    );
    expect(day3.counts).toMatchObject({ PERSISTING: 1, NEW: 0 });
  });

  // BASELINE row, per rule: a rule that has never run here finds the whole backlog at once, and every one of those
  // would otherwise be a NEW alert about an accumulation nobody created today.
  it("BASELINE for a rule running here for the first time, NEW for every rule that has run before", () => {
    const i = instance("optional");
    const mine = weakImds(i);
    const other = fnd("V-010", [{ ref: i.eid, fields: ["material.MetadataOptions.HttpTokens"] }], {
      region: "us-west-2",
    });
    const out = run(
      { current: [mine, other], baseline: [], bootstrapRules: new Set(["V-013a"]) },
      { current: [i], baseline: [i] },
    );
    expect(out.counts).toMatchObject({ BASELINE: 1, NEW: 1, bootstrap: false });
    expect(out.findings.find((f) => f.rule_id === "V-013a")?.state).toBe("BASELINE");
    expect(out.findings.find((f) => f.rule_id === "V-010")?.state).toBe("NEW");
  });

  // The silence-reads-as-health failure in its purest form: a coverage claim must never be quieter on the day a
  // rule arrives, and neither must a claim that something happened.
  it("a first run never absorbs a coverage finding or a claim that something happened", () => {
    const i = instance("optional");
    const base = weakImds(i);
    const at = (fp: string, over: Partial<Finding>): Finding => ({
      ...base,
      fingerprint: fp,
      finding_id: findingIdFor(fp),
      ...over,
    });
    const meta = at("a".repeat(64), { rule_id: "V-025", mode: "meta", evidence: [] });
    const used = at("b".repeat(64), { facts: { freshness_sensitive: true } });
    const out = run(
      { current: [meta, used], baseline: [], bootstrapRules: new Set(["V-025", "V-013a"]) },
      { current: [i], baseline: [i] },
    );
    expect(out.counts).toMatchObject({ BASELINE: 0, NEW: 2 });
  });

  it("a finding already on the board is never re-baselined, whatever the first-run set says", () => {
    const i = instance("optional");
    const f = weakImds(i);
    const standing: Finding = { ...f, state: "PERSISTING", first_seen: YESTERDAY };
    const out = run(
      { current: [f], baseline: [standing], bootstrapRules: new Set(["V-013a"]) },
      { current: [i], baseline: [i] },
    );
    expect(out.counts).toMatchObject({ PERSISTING: 1, BASELINE: 0, NEW: 0 });
    expect(out.findings[0]?.first_seen).toBe(YESTERDAY);
  });

  it("a baseline SUPPRESSED finding comes back NEW once its suppression expired or left the policy", () => {
    const i = instance("optional");
    const f = weakImds(i);
    const suppressed = (expires: string): Finding => ({
      ...f,
      state: "SUPPRESSED",
      first_seen: YESTERDAY,
      last_seen: YESTERDAY,
      suppression: { id: "S-0001", expires },
    });
    const expired = run(
      { current: [f], baseline: [suppressed("2026-09-07T00:00:00Z")] },
      { current: [i], baseline: [i] },
    );
    expect(expired.counts).toMatchObject({ NEW: 1, PERSISTING: 0 });
    expect(expired.findings[0]).toMatchObject({ state: "NEW", first_seen: YESTERDAY, age_days: 1 });
    const live = run({ current: [f], baseline: [suppressed("2026-12-01T00:00:00Z")] }, { current: [i], baseline: [i] });
    expect(live.counts).toMatchObject({ NEW: 0, PERSISTING: 1 });
    const removed = run(
      {
        current: [f],
        baseline: [suppressed("2026-12-01T00:00:00Z")],
        activeSuppressionIds: new Set(["S-0002"]),
      },
      { current: [i], baseline: [i] },
    );
    expect(removed.counts).toMatchObject({ NEW: 1 });
  });

  it("a suppression that expires while the finding is held UNOBSERVED lapses the day the read resumes", () => {
    const i = instance("optional");
    const f = weakImds(i);
    const held = { ...f, state: "UNOBSERVED" as const };
    const day1 = "2026-09-06T06:00:00Z";
    const suppressed = (expires: string): Finding => ({
      ...f,
      state: "SUPPRESSED",
      first_seen: day1,
      last_seen: day1,
      suppression: { id: "S-0001", expires },
    });
    const diff = diffEvidence({ current: [i], baseline: [i], receipts: [iamOk, ec2Ok] });
    const lifecycle = (now: string, over: Partial<LifecycleInput> & Pick<LifecycleInput, "current" | "baseline">) => {
      const out = computeLifecycle({ now, diff, receipts: [iamOk, ec2Ok], ...over });
      for (const o of out.findings) expect(Finding.safeParse(o).success, JSON.stringify(o.state)).toBe(true);
      return out;
    };
    // Day 2, before the expiry: the engine holds the finding; the hold carries the suppression ref, so nothing
    // about the entry is forgotten while the read is down.
    const expiring = lifecycle(YESTERDAY, { current: [held], baseline: [suppressed("2026-09-07T12:00:00Z")] });
    expect(expiring.counts).toMatchObject({ UNOBSERVED: 1, NEW: 0 });
    expect(expiring.findings[0]).toMatchObject({
      state: "UNOBSERVED",
      first_seen: day1,
      suppression: { id: "S-0001", expires: "2026-09-07T12:00:00Z" },
    });
    expect(expiring.findings[0]?.facts.declared_unobserved).toBeUndefined();
    // Day 3, the read resumed after the expiry: NEW with its age, never a silent PERSISTING.
    const resumed = lifecycle(NOW, { current: [f], baseline: expiring.findings });
    expect(resumed.counts).toMatchObject({ NEW: 1, PERSISTING: 0 });
    expect(resumed.findings[0]).toMatchObject({ state: "NEW", first_seen: day1, age_days: 2 });
    // An entry that outlives the hold is still standing: PERSISTING here, re-bound SUPPRESSED by applySuppressions
    // after the lifecycle, as on any other day.
    const live = lifecycle(YESTERDAY, { current: [held], baseline: [suppressed("2026-12-01T00:00:00Z")] });
    expect(live.findings[0]?.suppression).toEqual({ id: "S-0001", expires: "2026-12-01T00:00:00Z" });
    const unchanged = lifecycle(NOW, { current: [f], baseline: live.findings });
    expect(unchanged.counts).toMatchObject({ NEW: 0, PERSISTING: 1 });
    // An entry removed from the policy during the hold lapses the same way.
    const removed = lifecycle(NOW, {
      current: [f],
      baseline: live.findings,
      activeSuppressionIds: new Set(["S-0002"]),
    });
    expect(removed.counts).toMatchObject({ NEW: 1, PERSISTING: 0 });
    // The demotion path holds the ref too: a SUPPRESSED finding that did not recur over a read that did not
    // finish keeps its entry, and the expiry lapses it when the read resumes.
    const ec2Failed = rcpt({ collector: "ec2", region: "us-west-2", status: "FAILED", next_token_exhausted: false });
    const demoted = computeLifecycle({
      now: YESTERDAY,
      current: [],
      baseline: [suppressed("2026-09-07T12:00:00Z")],
      diff: diffEvidence({ current: [], baseline: [i], receipts: [iamOk, ec2Failed] }),
      receipts: [iamOk, ec2Failed],
    });
    expect(demoted.findings[0]).toMatchObject({ state: "UNOBSERVED", suppression: { id: "S-0001" } });
    expect(lifecycle(NOW, { current: [f], baseline: demoted.findings }).counts).toMatchObject({ NEW: 1 });
  });

  it("PERSISTING keeps first_seen and ages; a last-used flap or an uncited change is not CHANGED", () => {
    const before = instance("optional");
    const flapped = { ...instance("optional"), volatile: { LastSeen: NOW }, vhash: "1".repeat(64) };
    const f = weakImds(before);
    const prev = { ...f, state: "NEW" as const, first_seen: YESTERDAY, last_seen: YESTERDAY };
    const out = run({ current: [f], baseline: [prev] }, { current: [flapped], baseline: [before] });
    expect(out.counts).toMatchObject({ PERSISTING: 1, CHANGED: 0 });
    expect(out.findings[0]).toMatchObject({ state: "PERSISTING", first_seen: YESTERDAY, last_seen: NOW, age_days: 1 });
    expect(out.findings[0]?.change).toBeUndefined();
    // The hop limit moved but the finding cites only HttpTokens.
    const uncited = run({ current: [f], baseline: [prev] }, { current: [instance("optional", 2)], baseline: [before] });
    expect(uncited.counts).toMatchObject({ PERSISTING: 1, CHANGED: 0 });
  });

  // A policy document re-versioned wholesale can move thousands of leaves under one citation.
  it("CHANGED lists at most MAX_CITED_CHANGES cited changes, in path order, and counts the rest", () => {
    const tags = (v: string) =>
      Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`k${String(i).padStart(2, "0")}`, v]));
    const before = rec("ec2.instance", "i-many", { Tags: tags("a") }, { region: "us-west-2" });
    const after = rec("ec2.instance", "i-many", { Tags: tags("b") }, { region: "us-west-2" });
    const f = fnd("V-013a", [{ ref: before.eid, fields: ["material.Tags"] }], { region: "us-west-2" });
    const prev = { ...f, state: "PERSISTING" as const, first_seen: YESTERDAY, last_seen: YESTERDAY };
    const out = run({ current: [f], baseline: [prev] }, { current: [after], baseline: [before] });
    const changed = out.findings[0];
    expect(changed?.state).toBe("CHANGED");
    expect(changed?.change).toHaveLength(MAX_CITED_CHANGES);
    expect(changed?.change?.[0]?.path).toBe("material.Tags.k00");
    expect(changed?.change_elided).toBe(80 - MAX_CITED_CHANGES);
    // The next run's row is in another state: neither the list nor its count goes along (`run` checks the schema).
    const board = out.findings;
    const seen = { current: [after], baseline: [after] };
    const next = (over: Partial<LifecycleInput>, receipts = [iamOk, ec2Ok]) =>
      run({ current: [], baseline: board, ...over }, seen, receipts).findings[0]?.state;
    expect(next({})).toBe("RESOLVED");
    expect(next({}, [iamOk, rcpt({ collector: "ec2", region: "us-west-2", status: "FAILED" })])).toBe("UNOBSERVED");
    expect(next({ failedRules: new Set([f.rule_id]) })).toBe("UNOBSERVED");
    expect(next({ carry: true })).toBe("PERSISTING");
    expect(next({ current: [f] })).toBe("PERSISTING");
  });

  it("admits both sides of a cited material change before it is stored", () => {
    const [secret, bait] = protectedInputs;
    const before = rec("ec2.instance", "i-change", { Value: secret }, { region: "us-west-2" });
    const after = rec("ec2.instance", "i-change", { Value: bait }, { region: "us-west-2" });
    const f = fnd("V-013a", [{ ref: before.eid, fields: ["material.Value"] }], { region: "us-west-2" });
    const prev = { ...f, first_seen: YESTERDAY, last_seen: YESTERDAY };
    const result = withFindingHasher(keyedHasher(), () =>
      run({ current: [f], baseline: [prev] }, { current: [after], baseline: [before] }),
    );
    expect(result.findings[0]?.change?.[0]).toMatchObject({
      from: expect.stringMatching(/^wd-withheld-secret-/),
      to: expect.stringMatching(/^wd-withheld-instruction-/),
    });
    const changes = result.findings[0]?.change;
    const change = changes?.[0];
    if (!change || !changes || typeof change.from !== "string" || typeof change.to !== "string")
      throw new Error("Missing admitted change");
    expect(change.from_hash).toBe(canonicalHash(change.from));
    expect(change.to_hash).toBe(canonicalHash(change.to));
    const digest = dailyInput();
    const item = digest.items.find((item) => item.finding.state === "CHANGED");
    if (!item) throw new Error("Missing changed digest row");
    item.finding.change = changes;
    const rendered = renderDigest(digest);
    expect(rendered.ok).toBe(true);
    expect(renderedText(rendered)).toContain("Value withheld by the instruction-bait check.");
    for (const raw of protectedInputs) {
      expect(JSON.stringify(result.findings)).not.toContain(raw);
      expect(JSON.stringify(rendered)).not.toContain(raw);
    }
  });

  it("CHANGED only when a cited material field moved, carrying from/to scalars", () => {
    const before = instance("optional");
    const after = instance("required");
    const f = weakImds(before);
    const prev = { ...f, state: "PERSISTING" as const, first_seen: YESTERDAY, last_seen: YESTERDAY };
    const out = run({ current: [f], baseline: [prev] }, { current: [after], baseline: [before] });
    expect(out.counts).toMatchObject({ CHANGED: 1 });
    expect(out.findings[0]?.state).toBe("CHANGED");
    expect(out.findings[0]?.change).toEqual([
      expect.objectContaining({ path: "material.MetadataOptions.HttpTokens", from: "optional", to: "required" }),
    ]);
  });

  it("a fingerprint-key rotation never produces CHANGED", () => {
    const oldKey = keyedHasher("old");
    const { keyed, rekey } = withRekey(keyedHasher("new"), oldKey);
    const arn = `arn:aws:iam::${ACCOUNT}:role/x`;
    const before = rec("iam.role", "AROA1", { Boundary_h: oldKey(arn) });
    const after = rec("iam.role", "AROA1", { Boundary_h: keyed(arn) });
    const f = fnd("V-010", [{ ref: before.eid, fields: ["material.Boundary_h"] }]);
    const diff = diffEvidence({ current: [after], baseline: [before], receipts: [iamOk], rekey });
    const out = computeLifecycle({
      now: NOW,
      current: [f],
      baseline: [{ ...f, first_seen: YESTERDAY }],
      diff,
      receipts: [iamOk],
    });
    expect(out.counts).toMatchObject({ PERSISTING: 1, CHANGED: 0 });
  });

  it("REOPENED when the fingerprint resolved within 30 days, NEW beyond it", () => {
    const i = instance("optional");
    const f = weakImds(i);
    const recent = run(
      {
        current: [f],
        baseline: [],
        resolvedHistory: [{ fingerprint: f.fingerprint, resolved_at: "2026-08-20T06:00:00Z" }],
      },
      { current: [i], baseline: [] },
    );
    expect(recent.counts).toMatchObject({ REOPENED: 1, NEW: 0 });
    expect(recent.findings[0]).toMatchObject({ state: "REOPENED", facts: { resolved_days_ago: 19 } });
    const stale = run(
      {
        current: [f],
        baseline: [],
        resolvedHistory: [{ fingerprint: f.fingerprint, resolved_at: "2026-07-01T06:00:00Z" }],
      },
      { current: [i], baseline: [] },
    );
    expect(stale.counts).toMatchObject({ NEW: 1, REOPENED: 0 });
    // A RESOLVED entry on yesterday's board counts as history too.
    const board = run(
      { current: [f], baseline: [{ ...f, state: "RESOLVED", resolved_at: YESTERDAY }] },
      { current: [i], baseline: [] },
    );
    expect(board.counts).toMatchObject({ REOPENED: 1 });
  });

  it("engine-declared LEARNING and UNOBSERVED pass through", () => {
    const i = instance("optional");
    const learning = { ...weakImds(i), state: "LEARNING" as const, mode: "behavioral" as const };
    const unobserved = { ...fnd("V-010", [{ ref: i.eid, fields: ["material.X"] }]), state: "UNOBSERVED" as const };
    const out = run({ current: [learning, unobserved], baseline: [] }, { current: [i], baseline: [] });
    expect(out.counts).toMatchObject({ learning: 1, UNOBSERVED: 1, NEW: 0 });
    expect(out.findings.map((f) => f.state)).toEqual(["LEARNING", "UNOBSERVED"]);
    // A declared UNOBSERVED is marked as such on the board.
    expect(out.findings[1]?.facts.declared_unobserved).toBe(true);
    expect(out.findings[0]?.facts.declared_unobserved).toBeUndefined();
  });

  it("a rule-declared UNOBSERVED is not an observation: the first positive observation under its fingerprint is NEW", () => {
    const i = instance("optional");
    const observed = weakImds(i);
    // Day 1: the rule could not decide the clause and said so under the observed form's fingerprint.
    const declared = { ...observed, state: "UNOBSERVED" as const, title: "Weak IMDS undecidable" };
    const day1 = run({ current: [declared], baseline: [] }, { current: [i], baseline: [i] });
    const board = day1.findings[0] as Finding;
    expect(board).toMatchObject({ state: "UNOBSERVED", first_seen: NOW, facts: { declared_unobserved: true } });
    // Day 2: the clause decides. NEW, first seen today, never PERSISTING off a note that announced nothing.
    const day2 = run({ current: [observed], baseline: [board] }, { current: [i], baseline: [i] });
    expect(day2.counts).toMatchObject({ NEW: 1, PERSISTING: 0, UNOBSERVED: 0 });
    expect(day2.findings[0]).toMatchObject({ state: "NEW", first_seen: NOW, facts: { count: 1 } });
    expect(day2.findings[0]?.facts.declared_unobserved).toBeUndefined();
    // The reverse: an announced finding whose clause goes undecidable keeps its first_seen under the note.
    const announced = { ...(day2.findings[0] as Finding), first_seen: YESTERDAY };
    const day3 = run({ current: [declared], baseline: [announced] }, { current: [i], baseline: [i] });
    expect(day3.findings[0]).toMatchObject({ state: "UNOBSERVED", first_seen: YESTERDAY });
    // A declared note that recurs keeps the day the gap first appeared.
    const day4 = run({ current: [declared], baseline: [board] }, { current: [i], baseline: [i] });
    expect(day4.findings[0]).toMatchObject({ state: "UNOBSERVED", first_seen: NOW });
  });
});

describe("computeLifecycle — baseline findings that did not recur (I1)", () => {
  it("RESOLVED only when the scope is positively observed OK; a missing receipt yields UNOBSERVED", () => {
    const before = instance("optional");
    const fixed = instance("required");
    const prev = { ...weakImds(before), state: "PERSISTING" as const, first_seen: YESTERDAY, last_seen: YESTERDAY };
    const resolved = run({ current: [], baseline: [prev] }, { current: [fixed], baseline: [before] });
    expect(resolved.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
    expect(resolved.findings[0]).toMatchObject({
      state: "RESOLVED",
      resolved_at: NOW,
      first_seen: YESTERDAY,
      last_seen: YESTERDAY,
      age_days: 1,
    });
    // Same run, but the ec2 receipt is missing: the scope was not observed.
    const missing = run({ current: [], baseline: [prev] }, { current: [fixed], baseline: [before] }, [iamOk]);
    expect(missing.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    expect(missing.findings[0]).toMatchObject({ state: "UNOBSERVED" });
    expect(missing.findings[0]?.resolved_at).toBeUndefined();
    // A PARTIAL receipt is not OK either.
    const partial = run({ current: [], baseline: [prev] }, { current: [fixed], baseline: [before] }, [
      iamOk,
      rcpt({ ...ec2Ok, status: "PARTIAL", reason: "Throttled", next_token_exhausted: false }),
    ]);
    expect(partial.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
  });

  // The scope drained, so the receipt is OK and its findings resolve; only a finding that cites the refused key
  // is withheld, and the resolved ones state the kms scope as their grounds for the never-post gate to re-check.
  it("a refused key's finding stays UNOBSERVED while its neighbours in the region RESOLVE on the OK receipt", () => {
    const region = "us-west-2";
    const key = (id: string, rotation: boolean) => rec("kms.key", id, { RotationEnabled: rotation }, { region });
    const refused = key("K-refused", false);
    const fixed = key("K-fixed", false);
    const deleted = key("K-deleted", false);
    const standing = (r: ReturnType<typeof rec>) => ({
      ...fnd("V-010", [{ ref: r.eid, fields: ["material.RotationEnabled"] }], { region }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
      last_seen: YESTERDAY,
    });
    const kmsOk = rcpt({
      collector: "kms",
      region,
      status: "OK",
      declared: [
        {
          code: "KeyPolicyRefusedRead",
          subject: "keys",
          counted: 1,
          total: 3,
          members_hash: "d".repeat(64),
          members: [refused.resource.stable_id_h],
        },
      ],
    });
    const out = run(
      { current: [], baseline: [standing(refused), standing(fixed), standing(deleted)], needsOf: () => ["kms.key"] },
      { current: [key("K-fixed", true)], baseline: [refused, fixed, deleted] },
      [iamOk, kmsOk],
    );
    expect(out.counts).toMatchObject({ RESOLVED: 2, UNOBSERVED: 1 });
    const state = (r: ReturnType<typeof rec>) => out.findings.find((f) => f.evidence[0]?.ref === r.eid)?.state;
    expect([state(refused), state(fixed), state(deleted)]).toEqual(["UNOBSERVED", "RESOLVED", "RESOLVED"]);
    const scope = `kms|${ACCOUNT}|${region}`;
    for (const f of out.findings.filter((f) => f.state === "RESOLVED")) {
      expect(out.resolved_scopes[f.finding_id]).toEqual([scope]);
    }
    // The same run under yesterday's PARTIAL(ResourcePolicy) receipt froze all three.
    const frozen = run(
      { current: [], baseline: [standing(refused), standing(fixed), standing(deleted)], needsOf: () => ["kms.key"] },
      { current: [key("K-fixed", true)], baseline: [refused, fixed, deleted] },
      [iamOk, rcpt({ ...kmsOk, status: "PARTIAL", reason: "ResourcePolicy", declared: undefined })],
    );
    expect(frozen.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 3 });
  });

  it("evidence that vanished is RESOLVED when GONE and UNOBSERVED when C4 holds it", () => {
    const fleet = Array.from({ length: 10 }, (_, i) =>
      rec("ec2.instance", `i-${i}`, { MetadataOptions: { HttpTokens: "optional" } }, { region: "us-west-2" }),
    );
    const prev = fleet.map((r) => ({
      ...weakImds(r),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
      last_seen: YESTERDAY,
    }));
    const oneGone = run({ current: prev.slice(1), baseline: prev }, { current: fleet.slice(1), baseline: fleet });
    expect(oneGone.counts).toMatchObject({ RESOLVED: 1, PERSISTING: 9 });
    const massGone = run({ current: [], baseline: prev }, { current: [], baseline: fleet });
    expect(massGone.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 10 });
  });

  it("holds a native parity miss as unread until a complete read can retire the window", () => {
    const region = "us-west-2";
    const native = rec("guardduty.finding", "native", { Severity: 8 }, { region });
    const prior = {
      ...fnd("V-019a", [{ ref: native.eid, fields: ["material.Severity"] }], { region }),
      facts: { code: "PARITY_MISS" },
    };
    const unread = run({ current: [], baseline: [prior] }, { current: [], baseline: [native] }, []);
    expect(unread.findings.map((f) => f.state)).toEqual(["UNOBSERVED"]);
    expect(unread.closed_by_window).toEqual([]);
    const complete = run({ current: [], baseline: unread.findings }, { current: [native], baseline: [native] }, [
      rcpt({ collector: "guardduty", region, status: "OK" }),
    ]);
    expect(complete.closed_by_window.map((f) => f.fingerprint)).toEqual([prior.fingerprint]);
    expect(complete.findings).toEqual([]);
    expect(complete.counts.RESOLVED).toBe(0);
  });

  it("log and behavioral findings never resolve: they close by window", () => {
    const i = instance("optional");
    const log = { ...fnd("V-004", [{ ref: i.eid, fields: ["event_name"] }], { mode: "log" }), state: "NEW" as const };
    const beh = {
      ...fnd("V-005", [{ ref: i.eid, fields: ["event_name"] }], { mode: "behavioral" }),
      state: "PERSISTING" as const,
    };
    const out = run({ current: [], baseline: [log, beh] }, { current: [i], baseline: [i] });
    expect(out.findings).toEqual([]);
    expect(out.closed_by_window.map((f) => f.rule_id)).toEqual(["V-004", "V-005"]);
    expect(out.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 0 });
  });

  it("meta findings resolve when absent; findings with no derivable scope stay UNOBSERVED", () => {
    const meta = { ...fnd("V-025", [], { mode: "meta" }), evidence: [] };
    const orphan = fnd("V-010", [{ ref: "e/1111111111AB", fields: ["material.X"] }]);
    const out = run({ current: [], baseline: [meta, orphan] }, { current: [], baseline: [] });
    expect(out.findings.map((f) => [f.rule_id, f.state])).toEqual([
      ["V-025", "RESOLVED"],
      ["V-010", "UNOBSERVED"],
    ]);
  });

  it("rule needs tighten the scope: every needed kind and event family must be OK at the finding's scope", () => {
    const before = instance("optional");
    const prev = {
      ...fnd("V-013a", [{ ref: before.eid, fields: ["material.MetadataOptions.HttpTokens"] }], { region: "us-west-2" }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
    };
    const needsOf = () => ["ec2.instance", "iam.user", "ev:key"] as const;
    const withoutEvents = run(
      { current: [], baseline: [prev], needsOf },
      { current: [instance("required")], baseline: [before] },
    );
    expect(withoutEvents.counts).toMatchObject({ UNOBSERVED: 1 });
    const withEvents = run(
      { current: [], baseline: [prev], needsOf },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok, eventsOk],
    );
    expect(withEvents.counts).toMatchObject({ RESOLVED: 1 });
    // A k8s need with no k8s receipt at all cannot be proven observed.
    const k8sNeed = run(
      { current: [], baseline: [prev], needsOf: () => ["k8s.pod"] as const },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok],
    );
    expect(k8sNeed.counts).toMatchObject({ UNOBSERVED: 1 });
  });

  it("an account-granular need is held on the account's one receipt, wherever the planner filed it", () => {
    const before = instance("optional");
    const prev = {
      ...fnd("V-002", [{ ref: before.eid, fields: ["material.MetadataOptions.HttpTokens"] }], { region: "us-west-2" }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
    };
    const needsOf = () => ["ec2.instance", "s3.bucket"] as const;
    const records = { current: [instance("required")], baseline: [before] };
    // s3 files one receipt per account at the planner's region, never at the finding's.
    const s3 = rcpt({ collector: "s3", region: "us-west-1", status: "OK" });
    const resolved = run({ current: [], baseline: [prev], needsOf }, records, [iamOk, ec2Ok, s3]);
    expect(resolved.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
    expect(resolved.resolved_scopes[resolved.findings[0]?.finding_id ?? ""]).toContain(`s3|${ACCOUNT}|us-west-1`);
    const partial = rcpt({ ...s3, status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(run({ current: [], baseline: [prev], needsOf }, records, [iamOk, ec2Ok, partial]).counts).toMatchObject({
      RESOLVED: 0,
      UNOBSERVED: 1,
    });
    expect(run({ current: [], baseline: [prev], needsOf }, records, [iamOk, ec2Ok]).counts).toMatchObject({
      RESOLVED: 0,
      UNOBSERVED: 1,
    });
    // With a plan, the planned s3 cell decides, and a planned cell with no receipt cannot be proven.
    const planned = [{ collector: "s3" as const, account: ACCOUNT, region: "us-west-1" }];
    expect(run({ current: [], baseline: [prev], needsOf, planned }, records, [iamOk, ec2Ok, s3]).counts).toMatchObject({
      RESOLVED: 1,
    });
    expect(run({ current: [], baseline: [prev], needsOf, planned }, records, [iamOk, ec2Ok]).counts).toMatchObject({
      RESOLVED: 0,
      UNOBSERVED: 1,
    });
  });

  // An account-wide V-001 claim reads every cluster in
  // the account is in the denominator, so one that nobody read from inside (SKIPPED(NoInClusterReader), not an
  // expected skip) holds the claim. Only a cluster whose exclusion is written down — SKIPPED(ByPolicy), a declared
  // gap whose membership is diffed — vouches for nothing and holds nothing.
  it("a cluster-less finding of a rule with k8s needs is held while any cluster of the account went unread from inside", () => {
    const before = instance("optional");
    const prev = {
      ...fnd("V-001", [{ ref: before.eid, fields: ["material.MetadataOptions.HttpTokens"] }], { region: undefined }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
    };
    const needsOf = () => ["k8s.workload", "k8s.pod", "ec2.instance"] as const;
    const unread = ["cluster-b", "cluster-c"].map((cluster) =>
      rcpt({ collector: "k8s", cluster, status: "SKIPPED", reason: "NoInClusterReader", next_token_exhausted: false }),
    );
    const excluded = ["cluster-b", "cluster-c"].map((cluster) =>
      rcpt({ collector: "k8s", cluster, status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false }),
    );
    const resident = rcpt({ collector: "k8s", cluster: "ref", status: "OK" });
    // The home cluster read OK and two neighbours were read by nobody: a clean day cannot be said for the account.
    const held = run(
      { current: [], baseline: [prev], needsOf },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok, resident, ...unread],
    );
    expect(held.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    // The same day with those two clusters declared excluded: the gap is written down and diffed, and the
    // clusters this install does read decide.
    const resolved = run(
      { current: [], baseline: [prev], needsOf },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok, resident, ...excluded],
    );
    expect(resolved.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
    const grounds = resolved.resolved_scopes[resolved.findings[0]?.finding_id ?? ""] ?? [];
    expect(grounds.filter((s) => s.startsWith("k8s|"))).toEqual([`k8s|${ACCOUNT}|ref`]);
    // The resident cluster failed to read: nothing vouches, and the excluded neighbours cannot stand in.
    const failed = run(
      { current: [], baseline: [prev], needsOf },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok, rcpt({ ...resident, status: "FAILED", reason: "AccessDenied" }), ...excluded],
    );
    expect(failed.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    // Only excluded clusters: none read, cannot be proven.
    const none = run(
      { current: [], baseline: [prev], needsOf },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok, ...excluded],
    );
    expect(none.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
  });

  // The regional shape of the same rule: a region the config excluded (SKIPPED(ByPolicy)) is written down and
  // vouches for nothing either way, so the regions this install reads decide a global-scoped finding.
  it("a global finding with a regional need resolves on the read regions' OK receipts and never on a ByPolicy one", () => {
    const key = rec("kms.key", "K1", { KeyState: "Enabled" }, { region: "us-west-2" });
    const prev = {
      ...fnd("V-008", [{ ref: key.eid, fields: ["material.KeyState"] }], { region: "global" }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
    };
    const needsOf = () => ["kms.key"] as const;
    const read = rcpt({ collector: "kms", region: "us-west-2", status: "OK" });
    const excluded = rcpt({
      collector: "kms",
      region: "eu-west-1",
      status: "SKIPPED",
      reason: "ByPolicy",
      next_token_exhausted: false,
    });
    const resolved = run({ current: [], baseline: [prev], needsOf }, { current: [key], baseline: [key] }, [
      iamOk,
      read,
      excluded,
    ]);
    expect(resolved.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
    const grounds = resolved.resolved_scopes[resolved.findings[0]?.finding_id ?? ""] ?? [];
    expect(grounds.filter((s) => s.startsWith("kms|"))).toEqual([`kms|${ACCOUNT}|us-west-2`]);
    // A region that failed to read is dark, not excluded: the finding stays.
    const dark = run({ current: [], baseline: [prev], needsOf }, { current: [key], baseline: [key] }, [
      iamOk,
      read,
      rcpt({ ...excluded, status: "FAILED", reason: "AccessDenied" }),
    ]);
    expect(dark.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    // Only excluded regions: none read, cannot be proven.
    const none = run({ current: [], baseline: [prev], needsOf }, { current: [key], baseline: [key] }, [
      iamOk,
      excluded,
    ]);
    expect(none.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
  });

  // A cell the collect step abandoned at its deadline writes no receipt. The required set is the plan's, so the
  // finding waits on the unread region instead of resolving on the ones that reported.
  it("a global finding's required scopes are the planned cells: a planned region with no receipt cannot be proven", () => {
    const key = rec("kms.key", "K1", { KeyState: "Enabled" }, { region: "us-west-2" });
    const prev = {
      ...fnd("V-008", [{ ref: key.eid, fields: ["material.KeyState"] }], { region: "global" }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
    };
    const needsOf = () => ["kms.key"] as const;
    const west = rcpt({ collector: "kms", region: "us-west-2", status: "OK" });
    const east = rcpt({ collector: "kms", region: "us-east-1", status: "OK" });
    const planned = [
      { collector: "kms" as const, account: ACCOUNT, region: "us-west-2" },
      { collector: "kms" as const, account: ACCOUNT, region: "us-east-1" },
    ];
    const abandoned = run({ current: [], baseline: [prev], needsOf, planned }, { current: [key], baseline: [key] }, [
      iamOk,
      west,
    ]);
    expect(abandoned.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    const whole = run({ current: [], baseline: [prev], needsOf, planned }, { current: [key], baseline: [key] }, [
      iamOk,
      west,
      east,
    ]);
    expect(whole.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
    const grounds = whole.resolved_scopes[whole.findings[0]?.finding_id ?? ""] ?? [];
    expect(grounds.filter((s) => s.startsWith("kms|")).sort()).toEqual([
      `kms|${ACCOUNT}|us-east-1`,
      `kms|${ACCOUNT}|us-west-2`,
    ]);
    // A planned region the config excluded is written down as a skip and vouches for nothing either way.
    const excluded = rcpt({ ...east, status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false });
    const skipped = run({ current: [], baseline: [prev], needsOf, planned }, { current: [key], baseline: [key] }, [
      iamOk,
      west,
      excluded,
    ]);
    expect(skipped.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
    // The cluster shape: the resident cluster planned, its receipt never written.
    const before = instance("optional");
    const clusterPrev = {
      ...fnd("V-001", [{ ref: before.eid, fields: ["material.MetadataOptions.HttpTokens"] }], { region: undefined }),
      state: "PERSISTING" as const,
      first_seen: YESTERDAY,
    };
    const clusterNeeds = () => ["k8s.pod", "ec2.instance"] as const;
    const clusterPlan = [
      { collector: "k8s" as const, account: ACCOUNT, cluster: "ref" },
      { collector: "ec2" as const, account: ACCOUNT, region: "us-west-2" },
    ];
    const noReceipt = run(
      { current: [], baseline: [clusterPrev], needsOf: clusterNeeds, planned: clusterPlan },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok],
    );
    expect(noReceipt.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    const read = run(
      { current: [], baseline: [clusterPrev], needsOf: clusterNeeds, planned: clusterPlan },
      { current: [instance("required")], baseline: [before] },
      [iamOk, ec2Ok, rcpt({ collector: "k8s", cluster: "ref", status: "OK" })],
    );
    expect(read.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 0 });
  });
});

describe("promoteReminders (open findings and reminders)", () => {
  const settings = { critical_reminder_days: 7, high_reminder_days: 30 };
  const persisting = (assigned: "critical" | "high" | "medium", age: number, over: Partial<Finding> = {}): Finding => ({
    ...fnd("V-010", [{ ref: "e/1111111111AB", fields: ["material.X"] }]),
    state: "PERSISTING",
    severity: { floor: "medium", ceiling: "critical", assigned, reasons: [] },
    first_seen: "2026-08-01T06:00:00Z",
    age_days: age,
    ...over,
  });

  it("opens a PERSISTING CRIT every critical_reminder_days and a HIGH every high_reminder_days", () => {
    const out = promoteReminders(
      [persisting("critical", 14), persisting("critical", 13), persisting("high", 30), persisting("high", 7)],
      settings,
      NOW,
    );
    expect(out.map((f) => f.state)).toEqual(["OPEN", "PERSISTING", "OPEN", "PERSISTING"]);
    expect(out[0]?.facts.reminder_days).toBe(14);
    expect(out[2]?.facts.reminder_days).toBe(30);
    for (const f of out) expect(Finding.safeParse(f).success).toBe(true);
  });

  it("never opens a MEDIUM, a day-0 finding, a non-PERSISTING state or a finding under an active suppression", () => {
    const out = promoteReminders(
      [
        persisting("medium", 14),
        persisting("critical", 0),
        persisting("critical", 7, {
          state: "SUPPRESSED",
          suppression: { id: "S-0001", expires: "2026-12-01T00:00:00Z" },
        }),
        persisting("critical", 7, { suppression: { id: "S-0001", expires: "2026-12-01T00:00:00Z" } }),
        persisting("critical", 7, { suppression: { id: "S-0001", expires: "2026-09-01T00:00:00Z" } }),
      ],
      settings,
      NOW,
    );
    expect(out.map((f) => f.state)).toEqual(["PERSISTING", "PERSISTING", "SUPPRESSED", "PERSISTING", "OPEN"]);
  });
});

describe("reminders open once per age-day across run profiles", () => {
  it("a finding the previous board held at the same age is not opened again; a younger or absent one is", () => {
    const f: Finding = {
      ...weakImds(instance("optional")),
      state: "PERSISTING",
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: [] },
      age_days: 14,
    };
    const settings = { critical_reminder_days: 7, high_reminder_days: 30 };
    expect(promoteReminders([f], settings, NOW)[0]?.state).toBe("OPEN");
    expect(promoteReminders([f], settings, NOW, new Map([[f.fingerprint, 13]]))[0]?.state).toBe("OPEN");
    expect(promoteReminders([f], settings, NOW, new Map([[f.fingerprint, 14]]))[0]?.state).toBe("PERSISTING");
    expect(promoteReminders([f], settings, NOW, new Map())[0]?.state).toBe("OPEN");
    // A missed day: age 13 to 15 crosses 14 and reminds; 14 to 15 crossed nothing.
    const f15 = { ...f, age_days: 15 };
    expect(promoteReminders([f15], settings, NOW, new Map([[f.fingerprint, 13]]))[0]?.state).toBe("OPEN");
    expect(promoteReminders([f15], settings, NOW, new Map([[f.fingerprint, 14]]))[0]?.state).toBe("PERSISTING");
    expect(promoteReminders([f15], settings, NOW, new Map())[0]?.state).toBe("PERSISTING");
  });
});

// Unit A (lane-fast): a change check a tick started only adds. It files what it found through the same lifecycle, and
// what it did not see (a log finding older than its window, a finding the hourly check's other collectors hold, a
// coverage note) stays on the board as it was; the hourly check and the full scan close what is gone.
describe("computeLifecycle — a carrying run (a change check a tick started)", () => {
  const i = instance("optional");
  const older = {
    ...fnd("V-004", [{ ref: i.eid, fields: ["event_name"] }], { mode: "log" }),
    state: "NEW" as const,
    first_seen: YESTERDAY,
    last_seen: YESTERDAY,
  };
  const beh = {
    ...fnd("V-005", [{ ref: i.eid, fields: ["event_name"] }], { mode: "behavioral" }),
    state: "PERSISTING" as const,
  };
  const meta = { ...fnd("V-025", [], { mode: "meta" }), evidence: [], state: "PERSISTING" as const };
  const fresh = fnd("V-002", [{ ref: i.eid, fields: ["event_name"] }], { mode: "log" });

  it("closes nothing by window, resolves nothing, and never files a carried NEW as new again", () => {
    const out = run({ current: [fresh], baseline: [older, beh, meta], carry: true }, { current: [i], baseline: [i] }, [
      iamOk,
      ec2Ok,
      eventsOk,
    ]);
    expect(out.closed_by_window).toEqual([]);
    expect(out.counts).toMatchObject({ NEW: 1, RESOLVED: 0, PERSISTING: 3 });
    expect(out.findings.find((f) => f.rule_id === "V-002")?.state).toBe("NEW");
    expect(out.findings.find((f) => f.rule_id === "V-004")?.state).toBe("PERSISTING");
    // The same run without carry is the hourly check: the old log finding closes by its window.
    const hourly = run({ current: [fresh], baseline: [older, beh, meta] }, { current: [i], baseline: [i] }, [
      iamOk,
      ec2Ok,
      eventsOk,
    ]);
    expect(hourly.closed_by_window.map((f) => f.rule_id)).toEqual(["V-004", "V-005"]);
  });

  it("files no coverage note and no behavioral read of its own: those rest on reads it did not make", () => {
    const note = { ...fnd("V-025", [], { mode: "meta" }), evidence: [] };
    const out = run(
      { current: [fresh, note, { ...beh, state: undefined } as unknown as Finding], baseline: [], carry: true },
      { current: [i], baseline: [i] },
      [eventsOk],
    );
    expect(out.findings.map((f) => f.rule_id)).toEqual(["V-002"]);
  });

  it("one finding id across the triggered check, the hourly check after it and the full scan's board", () => {
    const triggered = run({ current: [fresh], baseline: [], carry: true }, { current: [i], baseline: [i] }, [eventsOk]);
    const filed = triggered.findings[0] as Finding;
    expect(filed.state).toBe("NEW");
    const hourly = run({ current: [fresh], baseline: triggered.findings }, { current: [i], baseline: [i] }, [eventsOk]);
    expect(hourly.findings).toHaveLength(1);
    expect(hourly.findings[0]).toMatchObject({ finding_id: filed.finding_id, state: "PERSISTING" });
    expect(hourly.counts.NEW).toBe(0);
  });

  it("the full scan's board takes a finding the change checks already announced as open, never NEW again", () => {
    const triggered = run({ current: [fresh], baseline: [], carry: true }, { current: [i], baseline: [i] }, [eventsOk]);
    const filed = triggered.findings[0] as Finding;
    const announced = new Map([[filed.fingerprint, { first_seen: YESTERDAY }]]);
    const full = run({ current: [fresh], baseline: [], announced }, { current: [i], baseline: [i] }, [eventsOk]);
    expect(full.findings).toHaveLength(1);
    expect(full.findings[0]).toMatchObject({
      finding_id: filed.finding_id,
      state: "PERSISTING",
      first_seen: YESTERDAY,
    });
    expect(full.counts).toMatchObject({ NEW: 0, PERSISTING: 1 });
    // A finding no change check announced is NEW on the full board.
    const other = fnd("V-002", [{ ref: "t/5b0c1d2e-3f40-4a51-8b62-000000000001", fields: ["event_name"] }], {
      mode: "log",
    });
    const both = run({ current: [fresh, other], baseline: [], announced }, { current: [i], baseline: [i] }, [eventsOk]);
    expect(both.findings.find((f) => f.fingerprint === other.fingerprint)?.state).toBe("NEW");
    // A coverage note under the same fingerprint on the full board does not make it new either.
    const noted = { ...filed, state: "UNOBSERVED" as const, facts: { ...filed.facts, declared_unobserved: true } };
    const overNote = run({ current: [fresh], baseline: [noted], announced }, { current: [i], baseline: [i] }, [
      eventsOk,
    ]);
    expect(overNote.findings[0]).toMatchObject({ state: "PERSISTING", first_seen: YESTERDAY });
    // The full scan's own read is the only ground: an announced finding it did not produce is not put on its board.
    const absent = run({ current: [], baseline: [], announced }, { current: [i], baseline: [i] }, [eventsOk]);
    expect(absent.findings).toEqual([]);
    // Only a log finding is taken as announced: a state finding with the same fingerprint is judged on this board.
    const state = fnd("V-002", [{ ref: i.eid, fields: ["event_name"] }], { mode: "state" });
    expect(state.fingerprint).toBe(fresh.fingerprint);
    const judged = run({ current: [state], baseline: [], announced }, { current: [i], baseline: [i] }, [eventsOk]);
    expect(judged.findings[0]?.state).toBe("NEW");
  });

  it("the hourly check holds a finding a change check filed after the hourly's window ended: no close, no second NEW", () => {
    // Filed at 05:55 from a lane event at 05:52; the hourly at 06:00 reads LookupEvents up to 05:45 and cannot see it.
    const late = {
      ...fresh,
      state: "NEW" as const,
      first_seen: "2026-09-08T05:55:00Z",
      last_seen: "2026-09-08T05:55:00Z",
    };
    const hourly = run(
      { current: [], baseline: [late, older], window_to: "2026-09-08T05:45:00Z" },
      { current: [i], baseline: [i] },
      [eventsOk],
    );
    expect(hourly.closed_by_window.map((f) => f.rule_id)).toEqual(["V-004"]);
    expect(hourly.findings.find((f) => f.rule_id === "V-002")).toMatchObject({
      finding_id: late.finding_id,
      state: "PERSISTING",
    });
    // The next hourly reads the event and keeps the same id.
    const next = run({ current: [fresh], baseline: hourly.findings }, { current: [i], baseline: [i] }, [eventsOk]);
    expect(next.counts.NEW).toBe(0);
    expect(next.findings[0]?.finding_id).toBe(late.finding_id);
  });
});

describe("a severity rise on an open finding", () => {
  const at = (f: Finding, assigned: Finding["severity"]["assigned"], over: Partial<Finding> = {}): Finding => ({
    ...f,
    severity: { floor: "low", ceiling: "critical", assigned, reasons: [] },
    ...over,
  });
  const starved = {
    ...fnd("V-025", []),
    mode: "meta" as const,
    evidence: [],
    resources: [],
    facts: { code: "EVENT_READ_STARVED" },
  } as Finding;
  const none = { current: [], baseline: [] };
  const RISE = {
    path: "severity.assigned",
    from: "medium",
    to: "critical",
    from_hash: sha256Hex("medium"),
    to_hash: sha256Hex("critical"),
  };

  it("tells a coverage finding that got worse as CHANGED, once", () => {
    const first = at(starved, "medium", { state: "NEW", first_seen: YESTERDAY, last_seen: YESTERDAY });
    const risen = run({ current: [at(starved, "critical")], baseline: [first] }, none);
    expect(risen.counts).toMatchObject({ CHANGED: 1, PERSISTING: 0 });
    expect(risen.findings[0]).toMatchObject({ state: "CHANGED", first_seen: YESTERDAY, change: [RISE] });
    const next = run({ current: [at(starved, "critical")], baseline: risen.findings }, none);
    expect(next.counts).toMatchObject({ CHANGED: 0, PERSISTING: 1 });
  });

  it("keeps a fall, or the same severity, quiet", () => {
    for (const now of ["medium", "low"] as const) {
      const out = run({ current: [at(starved, now)], baseline: [at(starved, "medium", { state: "NEW" })] }, none);
      expect(out.findings[0]?.state).toBe("PERSISTING");
    }
  });

  describe("after calibration", () => {
    const i = instance("optional");
    const was = at(weakImds(i), "medium", { state: "PERSISTING", first_seen: YESTERDAY, last_seen: YESTERDAY });
    const now = at(weakImds(i), "critical", { state: "PERSISTING", first_seen: YESTERDAY, last_seen: NOW });
    const tell = (f: Finding, before: Finding = was) => {
      const [out] = tellSeverityRises([f], [before], NOW);
      expect(Finding.safeParse(out).success).toBe(true);
      return out;
    };

    it("tells a finding of any rule", () => {
      expect(tell(now)).toMatchObject({ state: "CHANGED", change: [RISE] });
    });

    it("puts the rise first among the cited changes, within the cap", () => {
      const cited = Array.from({ length: MAX_CITED_CHANGES }, (_, n) => ({
        path: `material.f${n}`,
        from_hash: "a".repeat(64),
        to_hash: "b".repeat(64),
      }));
      const out = tell({ ...now, state: "CHANGED", change: cited });
      expect(out?.change).toHaveLength(MAX_CITED_CHANGES);
      expect(out?.change?.[0]).toEqual(RISE);
      expect(out?.change_elided).toBe(1);
      expect(tell(out as Finding)).toEqual(out);
      // Fixed the day after, the rise and the overflow it pushed out are both left behind.
      const fixed = run({ current: [], baseline: [out as Finding] }, { current: [i], baseline: [i] });
      expect(fixed.findings.map((f) => f.state)).toEqual(["RESOLVED"]);
    });

    it("leaves a silenced row, a new row and a row this run only carried as they are", () => {
      const suppressed = {
        ...now,
        state: "SUPPRESSED" as const,
        suppression: { id: "S-0001", expires: "2026-10-01T00:00:00Z" },
      };
      expect(tell(suppressed)).toEqual(suppressed);
      expect(tell({ ...now, state: "NEW" })?.state).toBe("NEW");
      expect(tell({ ...now, last_seen: YESTERDAY })?.state).toBe("PERSISTING");
    });
  });
});
