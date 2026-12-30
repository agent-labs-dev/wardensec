import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, evaluateConditions, normalise, parseTemplate } from "../../tools/cfn.js";
import type { LaneReceipt } from "../lane/receipt.js";
import type { AccountId, RegionOrGlobal } from "../model/index.js";
import { MANAGEMENT_ONLY } from "../model/lane-forward.js";
import {
  beforeWatchSentence,
  canonical,
  driftOf,
  expectedForwarders,
  type ForwarderRead,
  forwarderTampered,
  LANE_FLOOD_EVENTS,
  type LiveRule,
  laneFlooded,
  laneGaps,
  laneStalled,
} from "./lane.js";

// (5.): the lane cannot be silenced quietly, including selectively. A forwarder that drops one name, a queue that stops
// draining, a rule changed in any part, and a flood each raise their code.

const A = "111122223333";
const B = "444455556666";
const HUB = "210987654321" as AccountId;
const HOME = "eu-west-1" as RegionOrGlobal;
const T = Date.parse("2026-10-20T08:00:00Z");
const MIN = 60_000;

const ref = (account: string, region: string, n: number, at = T - 90 * MIN) => ({
  account,
  region,
  eventId: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
  at,
});

describe("LANE_GAP", () => {
  const scopes = [
    { account: A, region: "us-east-1", sampleRead: true, integrityComplete: true },
    { account: B, region: "eu-west-1", sampleRead: true, integrityComplete: true },
  ];

  it("names the account and region whose sampled or integrity events the lane never persisted", () => {
    const sample = [ref(A, "us-east-1", 1), ref(A, "us-east-1", 2), ref(B, "eu-west-1", 3)];
    const integrity = [ref(B, "eu-west-1", 4)];
    const laneIds = new Set([`${A}:us-east-1:${sample[0]?.eventId}`, `${A}:us-east-1:${sample[1]?.eventId}`]);
    const r = laneGaps({ horizon: T - 60 * MIN, scopes, sample, integrity, laneIds, laneComplete: true });
    expect(r.signals).toEqual([
      {
        code: "LANE_GAP",
        account: B,
        region: "eu-west-1",
        subject: "integrity_events_missing",
        facts: { sample_missing: 1, integrity_missing: 1 },
      },
    ]);
    expect(r.receipts).toEqual([{ code: "LANE_GAP", status: "complete", sentence: null }]);
  });

  it("sees a selective blind: one name dropped while every other event arrives", () => {
    const sample = Array.from({ length: 50 }, (_, n) => ref(A, "us-east-1", n));
    const laneIds = new Set(sample.slice(1).map((s) => `${A}:${s.region}:${s.eventId}`));
    const r = laneGaps({ horizon: T, scopes, sample, integrity: [], laneIds, laneComplete: true });
    expect(r.signals.map((s) => [s.account, s.subject, s.facts?.sample_missing])).toEqual([
      [A, "write_events_missing", 1],
    ]);
  });

  it("owes nothing past the delivery horizon, nothing from a lane read that was not whole, and says so", () => {
    const late = [ref(A, "us-east-1", 7, T - 5 * MIN)];
    expect(
      laneGaps({ horizon: T - 60 * MIN, scopes, sample: late, integrity: [], laneIds: new Set(), laneComplete: true })
        .signals,
    ).toEqual([]);
    const r = laneGaps({ horizon: T, scopes, sample: late, integrity: [], laneIds: new Set(), laneComplete: false });
    expect(r.signals).toEqual([]);
    expect(r.receipts[0]?.status).toBe("partial");
    const unsampled = laneGaps({
      horizon: T,
      scopes: [{ ...scopes[0], integrityComplete: false } as (typeof scopes)[number]],
      sample: [],
      integrity: [],
      laneIds: new Set(),
      laneComplete: true,
    });
    expect(unsampled.receipts[0]?.status).toBe("partial");
  });

  it("never takes an account or region off its AWS shape into a signal", () => {
    const bad = [
      { ...ref(A, "us-east-1", 9), account: "{{x}}" },
      { ...ref(A, "us-east-1", 10), region: "%s" },
    ];
    expect(
      laneGaps({ horizon: T, scopes, sample: bad, integrity: [], laneIds: new Set(), laneComplete: true }).signals,
    ).toEqual([]);
  });

  it("owes nothing from before live watching began, names that span, and still owes what came after it", () => {
    const before = [ref(A, "us-east-1", 11, T - 50 * MIN), ref(A, "eu-west-1", 11, T - 45 * MIN)];
    const after = ref(A, "us-east-1", 13, T - 20 * MIN);
    const watchedFrom = T - 40 * MIN;
    const quiet = laneGaps({
      horizon: T - 10 * MIN,
      scopes,
      sample: before,
      integrity: [],
      laneIds: new Set(),
      laneComplete: true,
      watchedFrom,
    });
    expect(quiet.signals).toEqual([]);
    expect(quiet.receipts).toEqual([
      {
        code: "LANE_GAP",
        status: "partial",
        sentence:
          "Live watching began at 07:20 UTC on 2026-10-20: of the events Warden checked in Event history, the 2 from before then are not counted as missing, because the live-event reader was not yet running.",
      },
    ]);
    const gap = laneGaps({
      horizon: T - 10 * MIN,
      scopes,
      sample: [...before, after],
      integrity: [],
      laneIds: new Set(),
      laneComplete: true,
      watchedFrom,
    });
    expect(gap.signals.map((s) => [s.account, s.region, s.facts?.sample_missing])).toEqual([[A, "us-east-1", 1]]);
    expect(beforeWatchSentence(watchedFrom, 0)).toBe(
      "Live watching began at 07:20 UTC on 2026-10-20: anything recorded in Event history before then is not counted as missing, because the live-event reader was not yet running.",
    );
    expect(beforeWatchSentence(watchedFrom, 1)).toContain("in Event history, the 1 from before then is not counted");
  });
});

describe("LANE_STALLED", () => {
  const base = { hub_account: HUB, home_region: HOME, now: T };

  it("raises on a queue backlog older than 15 minutes, and on a lane with no recent receipt", () => {
    expect(
      laneStalled({ ...base, oldestAgeS: { lane: 901, priority: 0 }, lastReceiptEnded: T - MIN }).signals[0]?.subject,
    ).toBe("queue_backlog");
    expect(
      laneStalled({ ...base, oldestAgeS: { lane: 0, priority: 1200 }, lastReceiptEnded: T - MIN }).signals,
    ).toHaveLength(1);
    expect(
      laneStalled({ ...base, oldestAgeS: { lane: 10, priority: 10 }, lastReceiptEnded: T - 16 * MIN }).signals[0]
        ?.subject,
    ).toBe("no_recent_receipt");
    expect(
      laneStalled({ ...base, oldestAgeS: { lane: 10, priority: 10 }, lastReceiptEnded: null }).signals[0]?.subject,
    ).toBe("no_recent_receipt");
  });

  it("is quiet on a draining lane, and partial when the queue age could not be read", () => {
    const ok = laneStalled({ ...base, oldestAgeS: { lane: 30, priority: 2 }, lastReceiptEnded: T - 4 * MIN });
    expect(ok.signals).toEqual([]);
    expect(ok.receipts[0]?.status).toBe("complete");
    expect(
      laneStalled({ ...base, oldestAgeS: { lane: null, priority: 2 }, lastReceiptEnded: T }).receipts[0]?.status,
    ).toBe("partial");
  });
});

describe("LANE_FLOODED", () => {
  const receipt = (received: number, hits: Record<string, number> = {}): LaneReceipt => ({
    cycle_id: "20261020T080000Z-0a0b0c0d",
    started: "2026-10-20T08:00:00Z",
    ended: "2026-10-20T08:04:30Z",
    received,
    persisted: received,
    deleted: received,
    rejected: 0,
    oldest_age_s: 3,
    newest_event_time: null,
    per_scope: [],
    hits_by_rule: hits,
    cases_seeded: 0,
    plans_requested: 0,
    budget_stops: 0,
  });

  it("raises over 20,000 events in a cycle, as a tamper flood when LR-01 or LR-02 fired in it", () => {
    const r = laneFlooded({
      hub_account: HUB,
      home_region: HOME,
      receipts: [receipt(LANE_FLOOD_EVENTS), receipt(LANE_FLOOD_EVENTS + 1), receipt(50_000, { "LR-01": 2 })],
    });
    expect(r.signals.map((s) => [s.subject, s.facts?.received])).toEqual([
      ["flood", LANE_FLOOD_EVENTS + 1],
      ["flood_with_tamper", 50_000],
    ]);
  });
});

describe("FORWARDER_TAMPERED", () => {
  const params = { partition: "aws", hubRegion: HOME, hubAccount: HUB, recon: false };
  const healthy = (account: string): ForwarderRead => {
    const rules = new Map<string, LiveRule | null>();
    for (const w of expectedForwarders({ ...params, account })) {
      // AWS answers the pattern as stored: key order and spacing are not the template's.
      const parsed = JSON.parse(w.eventPattern) as Record<string, unknown>;
      const reordered = Object.fromEntries(Object.entries(parsed).reverse());
      rules.set(w.name, { eventPattern: JSON.stringify(reordered, null, 2), state: w.state, targets: w.targets });
    }
    return { account, region: "us-east-1", rules, listed: [...rules.keys()] };
  };

  it("holds the rendered rules equal to the member template's, for this account and region", () => {
    const t = parseTemplate(
      readFileSync(join(import.meta.dirname, "..", "..", "infra", "cloudformation", "wardensec-member.yaml"), "utf8"),
    );
    for (const [account, recon] of [
      [A, false],
      [A, true],
      [HUB, false],
      [HUB, true],
    ] as const) {
      const map = {
        pseudo: { "AWS::Partition": "aws", "AWS::AccountId": account, "AWS::Region": "us-east-1" },
        refs: {
          HubRegion: HOME,
          HubAccountId: HUB,
          HubClusterName: "prod-1",
          RegionalAuditOnly: "no",
          ReconEnabled: recon ? "yes" : "no",
          GlobalRegion: "us-east-1",
          SbomExportAccount: "",
        },
        getAtts: {},
        conditions: {},
      };
      const conds = evaluateConditions(t, { ...map, conditions: undefined } as never);
      const rendered = Object.values(t.Resources as Record<string, CfnObject>)
        .filter(
          (r) => r.Type === "AWS::Events::Rule" && (r.Condition === undefined || conds[String(r.Condition)] === true),
        )
        .map((r) => {
          const p = normalise(r.Properties as CfnObject, { ...map, conditions: conds }) as CfnObject;
          const targets = (p.Targets as CfnObject[]).map((x) => ({ id: x.Id, arn: x.Arn, roleArn: x.RoleArn ?? null }));
          return { name: p.Name, eventPattern: canonical(p.EventPattern), state: p.State, targets };
        });
      expect(rendered).toEqual(expectedForwarders({ ...params, account, recon: recon && account !== HUB }));
    }
  });

  it("expects the StackSets administration role's forwarder in the hub account alone", () => {
    const names = (account: string) => expectedForwarders({ ...params, account }).map((w) => w.name);
    expect(names(HUB)).toContain("wardensec-trail-stackset-admin");
    expect(names(A)).not.toContain("wardensec-trail-stackset-admin");
    expect(forwarderTampered({ ...params, reads: [healthy(HUB)] }).signals).toEqual([]);
    const planted = healthy(A);
    const r = forwarderTampered({
      ...params,
      reads: [{ ...planted, listed: [...(planted.listed ?? []), "wardensec-trail-stackset-admin"] }],
    });
    expect(r.signals.map((x) => x.subject)).toEqual(["unexpected"]);
  });

  it("checks every default-bus trail rule the hub deploys, including the direct decoy target", () => {
    const t = parseTemplate(readFileSync(join(process.cwd(), "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
    const map = {
      pseudo: { "AWS::Partition": "aws", "AWS::AccountId": HUB, "AWS::Region": HOME },
      refs: {},
      getAtts: { "LaneQueue.Arn": `arn:aws:sqs:${HOME}:${HUB}:wardensec-lane` },
      conditions: {},
    };
    const rules = new Map<string, LiveRule>();
    for (const r of Object.values(t.Resources as Record<string, CfnObject>)) {
      const raw = r.Properties as CfnObject;
      if (r.Type !== "AWS::Events::Rule" || raw.EventBusName || !String(raw.Name).startsWith("wardensec-trail"))
        continue;
      const p = normalise(raw, map) as CfnObject;
      rules.set(String(p.Name), {
        eventPattern: JSON.stringify(p.EventPattern),
        state: String(p.State),
        targets: (p.Targets as CfnObject[]).map((x) => ({
          id: String(x.Id),
          arn: String(x.Arn),
          roleArn: x.RoleArn === undefined ? null : String(x.RoleArn),
        })),
      });
    }
    const check = () =>
      forwarderTampered({
        ...params,
        hubRecon: true,
        reads: [{ account: HUB, region: HOME, rules, listed: [...rules.keys()] }],
      });
    expect(check().signals).toEqual([]);
    expect(check().receipts[0]?.status).toBe("complete");
    const name = "wardensec-trail-decoys-in";
    const decoy = rules.get(name);
    if (!decoy) throw new Error("missing hub decoy rule");
    rules.set(name, { ...decoy, targets: [] });
    expect(check().signals[0]?.subject).toBe("target");
    rules.set(name, { ...decoy, eventPattern: "{}" });
    expect(check().signals[0]?.subject).toBe("pattern");
    expect(forwarderTampered({ ...params, reads: [{ ...healthy(A), listed: [name] }] }).signals[0]?.subject).toBe(
      "unexpected",
    );
  });

  it("passes rules that are the template's whole, whatever key order or spacing AWS answers with", () => {
    const r = forwarderTampered({ ...params, reads: [healthy(A), healthy(B)] });
    expect(r.signals).toEqual([]);
    expect(r.receipts[0]?.status).toBe("complete");
  });

  it("raises on any change to pattern, state, target or role, on a missing rule and on an extra one", () => {
    const want = expectedForwarders({ ...params, account: A })[0];
    if (want === undefined) throw new Error("no forwarder");
    const live = (over: Partial<LiveRule>): LiveRule => ({
      eventPattern: want.eventPattern,
      state: want.state,
      targets: want.targets,
      ...over,
    });
    // One name added to the anything-but list is a selective blind: the pattern differs.
    const narrowed = want.eventPattern.replace('"CreateLogStream"', '"CreateLogStream","StopLogging"');
    expect(driftOf(want, live({ eventPattern: narrowed }))).toEqual(["pattern"]);
    expect(driftOf(want, live({ eventPattern: "{not json" }))).toEqual(["pattern"]);
    expect(driftOf(want, live({ state: "DISABLED" }))).toEqual(["state"]);
    expect(
      driftOf(
        want,
        live({ targets: [{ ...want.targets[0], arn: `arn:aws:events:${HOME}:${B}:event-bus/x` } as never] }),
      ),
    ).toEqual(["target"]);
    expect(
      driftOf(want, live({ targets: [{ ...want.targets[0], roleArn: `arn:aws:iam::${A}:role/Other` } as never] })),
    ).toEqual(["role"]);
    expect(driftOf(want, live({ targets: [] }))).toEqual(["target"]);
    expect(driftOf(want, null)).toEqual(["missing"]);

    // The next release's forwarder leaves data events out at the source. Account by account, an install may hold
    // either one while it updates; any other category filter is still a change someone made.
    const parsed = JSON.parse(want.eventPattern) as { detail: Record<string, unknown> };
    const withCategory = (eventCategory: unknown) =>
      JSON.stringify({ ...parsed, detail: { ...parsed.detail, eventCategory } });
    expect(driftOf(want, live({ eventPattern: withCategory(MANAGEMENT_ONLY) }))).toEqual([]);
    for (const other of [["Data"], ["Management"], [{ "anything-but": ["Management"] }], [MANAGEMENT_ONLY[0]]])
      expect(driftOf(want, live({ eventPattern: withCategory(other) })), JSON.stringify(other)).toEqual(["pattern"]);
    const integrity = expectedForwarders({ ...params, account: A }).find((w) => w.name === "wardensec-trail-integrity");
    if (integrity === undefined) throw new Error("no integrity rule");
    expect(driftOf(integrity, { ...integrity, eventPattern: withCategory(MANAGEMENT_ONLY) })).toEqual(["pattern"]);

    const read = healthy(A);
    (read.rules as Map<string, LiveRule | null>).set("wardensec-trail-integrity", null);
    const extra = {
      ...healthy(B),
      listed: ["wardensec-trail", "wardensec-trail-integrity", "wardensec-trail-shadow"],
    };
    const r = forwarderTampered({ ...params, reads: [read, extra] });
    expect(r.signals.map((s) => [s.account, s.subject, s.facts?.drift_missing, s.facts?.drift_unexpected])).toEqual([
      [A, "missing", true, false],
      [B, "unexpected", false, true],
    ]);
  });

  it("is partial for a rule it could not read, and claims nothing about it", () => {
    const read = healthy(A);
    (read.rules as Map<string, LiveRule | null>).delete("wardensec-trail");
    const r = forwarderTampered({ ...params, reads: [{ ...read, listed: null }] });
    expect(r.signals).toEqual([]);
    expect(r.receipts[0]?.status).toBe("partial");
  });
});
