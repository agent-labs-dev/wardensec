import { describe, expect, it } from "vitest";
import { finding as sampleFinding } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { IsoDateTime } from "../model/primitives.js";
import {
  admin,
  at,
  cfn,
  deployInput,
  direct,
  OWN_ALARM_H,
  stackBuild,
  teardown,
  windowClose,
  windowOpen,
} from "../rules/__fixtures__/deployment.js";
import { ACCOUNT, RUN_ID } from "../rules/__fixtures__/estate.js";
import { citeEvent } from "../rules/build.js";
import { V002 } from "../rules/core/V-002.js";
import { V024 } from "../rules/core/V-024.js";
import { V043 } from "../rules/core/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { deployIdentityOf, deploymentCalls } from "../rules/shared/deployment.js";
import { buildCaseSeeds } from "./cases.js";
import { checkFollowedByTamper } from "./check/followed_by_tamper.js";
import { caseStatus, signalsOf } from "./status.js";
import { buildEvidenceStore, type EvidenceStore } from "./store.js";

// A fresh install's first day, in the shapes a live install's trail held: an administrator tore an earlier install
// down hours before this one existed; CloudFormation built the stacks as the deploy role while the gate held the deploy
// window; after genesis the gate repaired a setting through a window of its own. None of it opens a case or is an
// attack signal. The same calls without their proof, or the same teardown after the install first watched, open the
// case as before.

// The install watches from its first signature.
const GENESIS = at(-260);
const END = at(-15);

interface Day {
  readonly store: EvidenceStore;
  readonly cases: ReturnType<typeof buildCaseSeeds>["cases"];
}

function day(
  events: EventRecord[],
  o: { watching?: string } = {},
  more: (fs: Finding[]) => Finding[] = (fs) => fs,
): Day {
  const o2 = { watching: GENESIS, ...o };
  const input = RuleCtxInput.parse(deployInput(events, o2));
  const findings = more(runEngine([V002, V024, V043], buildRuleCtx(input), "detect").findings);
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: at(0),
    horizon: END,
    evidence: input.evidence,
    events: input.events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    watching_since: o2.watching as IsoDateTime,
    deployment: [...deploymentCalls(input.events, deployIdentityOf(input.run), END)],
  });
  return { store, cases: buildCaseSeeds(store, []).cases };
}

// The case's status from its findings' signals alone: an attack signal makes it active.
function status(d: Day): string[] {
  return d.cases.map((c) => {
    const findings = c.seed_findings.map((id) => d.store.findings.get(id)).filter((f) => f !== undefined);
    return caseStatus({
      now: d.store.aws_now,
      tick_ms: 900_000,
      seeds: [c.last_seed_at],
      signals: signalsOf(findings, d.store),
      facts: [],
      actors: [],
      holds: [],
      workloads: [],
      decisions: [],
      coverage: [],
    }).status;
  });
}

// V-002's row for a lifecycle call it resolved against the trail's bucket.
function trailBucketRow(e: EventRecord): Finding {
  const fingerprint = fingerprintFor("V-002", 1, [`trail-bucket-${e.tid}`]);
  return {
    ...sampleFinding(),
    rule_id: "V-002",
    fingerprint,
    finding_id: findingIdFor(fingerprint),
    facts: { check: "ev_bucket", keyed_by: "event", target: "trail_bucket" },
    evidence: [citeEvent(e, ["event_name"])],
  };
}

const firstInstall = () => [...windowOpen(-292), ...stackBuild(-290), ...windowClose(-282)];
const repair = () => [
  ...windowOpen(-100),
  cfn({ name: "PutMetricAlarm", source: "monitoring.amazonaws.com", min: -99, request: { alarmName_h: OWN_ALARM_H } }),
  ...windowClose(-98),
];

describe("a fresh install's first day", () => {
  it("opens no case for its own deployment, the gate's repair or an earlier install's teardown", () => {
    const d = day([...teardown(-600), ...firstInstall(), ...repair()]);
    expect(d.cases).toEqual([]);
    expect(signalsOf([...d.store.findings.values()], d.store)).toEqual([]);
  });

  it("opens no case for an upgrade through a window after genesis", () => {
    expect(day([...windowOpen(-60), ...stackBuild(-58), ...windowClose(-50)]).cases).toEqual([]);
  });

  it("opens the case as before for the same calls by the deploy role's session used directly a day later", () => {
    const stolen = [
      ...stackBuild(-120, direct),
      direct({
        name: "DeleteAlarms",
        source: "monitoring.amazonaws.com",
        min: -110,
        request: { "alarmNames_h.count": 1, "alarmNames_h.0": OWN_ALARM_H },
      }),
    ];
    const d = day(stolen);
    expect(d.cases.map((c) => c.trigger)).toEqual(["tamper"]);
    expect(status(d)).toEqual(["active_attack"]);
  });

  it("opens the case as before for the gate's window when the deploy role was used directly inside it", () => {
    const d = day([...windowOpen(-100), direct({ name: "CreateUser", min: -99 }), ...windowClose(-98)]);
    expect(d.cases.map((c) => c.trigger)).toEqual(["anomaly", "anomaly"]);
  });

  it("opens the attack case for the same teardown made after the install first watched", () => {
    const d = day(teardown(-200));
    expect(d.cases.map((c) => c.trigger)).toEqual(["tamper"]);
    expect(status(d)).toEqual(["active_attack"]);
  });

  it("never lets history join a case through a candidate group, nor count as its signal", () => {
    // A later finding of the group that seeds nothing by itself joins the case through it; the history does not.
    const low = (fs: Finding[]): Finding[] => {
      const after = fs.find((f) => f.facts.before_install !== true) as Finding;
      const fingerprint = fingerprintFor("V-024", 1, ["a-low-member"]);
      const sev = { floor: "low", ceiling: "low", assigned: "low", reasons: [] } as Finding["severity"];
      return [...fs, { ...after, fingerprint, finding_id: findingIdFor(fingerprint), severity: sev, facts: {} }];
    };
    const d = day([...teardown(-600), ...teardown(-200)], {}, low);
    const history = [...d.store.findings.values()].filter((f) => f.facts.before_install === true);
    expect(history).toHaveLength(1);
    const group = {
      gid: "g-01",
      key: { kind: "principal" as const, h: "0".repeat(32) },
      window: [at(-600), at(-190)] as [string, string],
      fids: [...d.store.findings.keys()],
      tids: [],
      chain: [],
    };
    const [c, ...rest] = buildCaseSeeds(d.store, [group]).cases;
    expect(rest).toEqual([]);
    expect(c?.seed_findings).toHaveLength(2);
    expect(c?.seed_findings.some((id) => history.some((f) => f.finding_id === id))).toBe(false);
    expect(signalsOf(history, d.store)).toEqual([]);
  });

  it("opens the attack case for a cut after the install first watched, however much history the same principal holds", () => {
    const cut = (min: number) =>
      admin({
        name: "DeleteAlarms",
        source: "monitoring.amazonaws.com",
        min,
        request: { "alarmNames_h.count": 1, "alarmNames_h.0": OWN_ALARM_H },
      });
    for (const n of [34, 35, 40]) {
      const d = day([...Array.from({ length: n }, (_, i) => cut(-600 + i)), cut(-100)]);
      expect(d.cases.map((c) => c.trigger)).toEqual(["tamper"]);
      expect(status(d)).toEqual(["active_attack"]);
      expect(signalsOf([...d.store.findings.values()], d.store)).toHaveLength(1);
    }
  });

  it("opens the case for a principal's behaviour after the install first watched, whatever it cites from before", () => {
    const calls = [
      ...Array.from({ length: 30 }, (_, i) => direct({ name: "CreateUser", min: -600 + i })),
      direct({ name: "CreateUser", min: -100 }),
    ];
    const d = day(calls);
    const row = [...d.store.findings.values()].find((f) => f.facts.check === "FIRST_PRIVILEGED_USE");
    expect(row?.evidence.length).toBeLessThan(calls.length);
    expect(d.cases.map((c) => c.trigger)).toEqual(["anomaly"]);
    // The same calls wholly before it are history.
    expect(day(calls.slice(0, 30)).cases).toEqual([]);
  });

  it("holds another rule's finding as history by the time its rule states, never by what it cites", () => {
    const pre = teardown(-600);
    const other =
      (facts: Finding["facts"]) =>
      (fs: Finding[]): Finding[] => {
        const base = fs[0] as Finding;
        const fingerprint = fingerprintFor("V-009", 1, ["other"]);
        const sev = { floor: "medium", ceiling: "high", assigned: "medium", reasons: [] } as Finding["severity"];
        const evidence = pre.map((e) => ({ ...(base.evidence[0] as Finding["evidence"][number]), ref: e.tid }));
        return [
          {
            ...base,
            rule_id: "V-009",
            fingerprint,
            finding_id: findingIdFor(fingerprint),
            severity: sev,
            evidence,
            facts,
          },
        ];
      };
    expect(day(pre, {}, other({ last_call_at: at(-590), before_install: true })).cases).toEqual([]);
    // It cites only calls from before the watch start, but grouped a later one its citations leave out: judged.
    expect(day(pre, {}, other({ last_call_at: at(-100) })).cases.map((c) => c.trigger)).toEqual(["new_finding"]);
    expect(day(pre, {}, other({})).cases.map((c) => c.trigger)).toEqual(["new_finding"]);
  });

  it("never lets a trail stop from before the install first watched seed a case, join one or be its signal", () => {
    const stop = (min: number) => admin({ name: "StopLogging", source: "cloudtrail.amazonaws.com", min });
    const pre = day([stop(-600)]);
    const v002 = [...pre.store.findings.values()].filter((f) => f.rule_id === "V-002");
    expect(v002.map((f) => [f.facts.before_install, f.severity.floor])).toEqual([[true, "info"]]);
    expect(pre.cases).toEqual([]);
    expect(signalsOf(v002, pre.store)).toEqual([]);
    // A later finding by the same principal seeds a case and draws its group in; the stop stays out of it.
    const later = (fs: Finding[]): Finding[] => {
      const base = fs[0] as Finding;
      const fingerprint = fingerprintFor("V-009", 1, ["after-the-watch"]);
      const sev = { floor: "medium", ceiling: "high", assigned: "medium", reasons: [] } as Finding["severity"];
      const facts = { last_call_at: at(-100) };
      const v009 = { ...base, rule_id: "V-009" as const, fingerprint, finding_id: findingIdFor(fingerprint), facts };
      return [...fs, { ...v009, severity: sev }];
    };
    const d = day([stop(-600)], {}, later);
    const group = {
      gid: "g-01",
      key: { kind: "principal" as const, h: "0".repeat(32) },
      window: [at(-600), at(-100)] as [string, string],
      fids: [...d.store.findings.keys()],
      tids: [],
      chain: [],
    };
    const cases = buildCaseSeeds(d.store, [group]).cases;
    expect(cases.map((c) => c.trigger)).toEqual(["new_finding"]);
    expect(cases[0]?.seed_findings.some((id) => d.store.findings.get(id)?.rule_id === "V-002")).toBe(false);
    expect(status({ store: d.store, cases })).not.toEqual(["active_attack"]);
    // The same stop after the watch began is judged: its own tamper case. This store holds no trail record, so the
    // stop's target is unresolved and signals nothing until a run resolves it.
    const after = day([stop(-200)]);
    expect(after.cases.map((c) => c.trigger)).toEqual(["tamper"]);
    expect(status(after)).toEqual(["suspected"]);
  });

  it("still opens the case for a silencing call made by the install's own deployment", () => {
    const d = day([cfn({ name: "StopConfigurationRecorder", source: "config.amazonaws.com", min: -100 })]);
    expect(d.cases.map((c) => c.trigger)).toEqual(["tamper"]);
  });

  it("does not count the deploy role's own lifecycle write after a deployment call as a cut", () => {
    // An expiry rule on what V-002 resolved as the trail's bucket: a cut wherever a session not proven the deployment
    // makes it.
    const expiring = (e: EventRecord): EventRecord => ({
      ...e,
      event_name: "PutBucketLifecycle",
      request: { ...e.request, "lifecycle.rules": 1, "lifecycle.expirations": 1 },
    });
    const onTrailBucket = (e: EventRecord) => (fs: Finding[]) => [...fs, trailBucketRow(e)];
    const [made, , , lifecycle] = stackBuild(-200) as [EventRecord, EventRecord, EventRecord, EventRecord];
    const tamper = expiring(lifecycle);
    const claim = { t: "followed_by_tamper" as const, anchor: made.tid, within_minutes: 60 };
    expect(checkFollowedByTamper(claim, day([made, tamper], {}, onTrailBucket(tamper)).store).status).toBe("confirmed");
    const window = [...windowOpen(-202), made, tamper, ...windowClose(-195)];
    expect(checkFollowedByTamper(claim, day(window, {}, onTrailBucket(tamper)).store).status).not.toBe("confirmed");
    const borrowed = stackBuild(-200, direct) as [EventRecord, EventRecord, EventRecord, EventRecord];
    const claim2 = { ...claim, anchor: borrowed[0].tid };
    const cut = expiring(borrowed[3]);
    expect(checkFollowedByTamper(claim2, day([borrowed[0], cut], {}, onTrailBucket(cut)).store).status).toBe(
      "confirmed",
    );
  });

  it("names no role of this install as the actor of a case, nor files V-043 above INFO, on its first day", () => {
    const reconciles = [-200, -185, -170].flatMap((m) => [
      ...windowOpen(m),
      cfn({ name: "GetRole", min: m + 0.8 }),
      ...windowClose(m + 1),
    ]);
    const d = day([...teardown(-600), ...firstInstall(), ...reconciles, ...repair()]);
    expect(d.cases).toEqual([]);
    const v043 = [...d.store.findings.values()].filter((f) => f.rule_id === "V-043");
    expect(v043.filter((f) => f.severity.assigned !== "info")).toEqual([]);
  });
});
