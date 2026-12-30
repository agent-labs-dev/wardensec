import { describe, expect, it } from "vitest";
import { OWN_HEALTH_RULE } from "../../model/own-finding.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ADVISORIES_STALE_CAUSES } from "../../rules/selfcodes/index.js";
import { OWN_ALARMS } from "../../run/self.js";
import { sentenceText } from "./cases.js";
import {
  STATE_ALARMS,
  type VerdictFacts,
  type VerdictGap,
  verdictOf,
  WARDEN_STATES,
  type WardenState,
} from "./verdict.js";
import { uncheckedOf } from "./verdict-read.js";

const NOW_MS = Date.parse("2026-12-07T12:00:00Z");

function healthyFacts(over: Partial<VerdictFacts> = {}): VerdictFacts {
  return {
    nowMs: NOW_MS,
    asOf: "2026-12-07T11:58:00Z",
    firstScanDone: true,
    firstScanEnded: "2026-12-07T11:24:00Z",
    installWindow: { kind: "closed", readAt: "2026-12-07T11:58:00Z" },
    storeReadFailed: false,
    lane: { state: "ok", lastCycleAt: "2026-12-07T11:58:00Z", oldestAgeS: 12 },
    lastEventAt: "2026-12-07T11:59:20Z",
    forwarding: { receiving: 16, total: 16, unread: 0 },
    lastFullScan: "2026-12-07T06:00:00Z",
    lastFullScanEnded: "2026-12-07T06:04:00Z",
    allRead: true,
    alerts: "confirmed",
    defend: { state: "protecting", readAt: "2026-12-07T11:58:00Z" },
    ...over,
  };
}

const gap = (key: string, words: string): VerdictGap => ({
  key,
  words: [words],
  impact: words,
  href: "/f/0123456789",
  actionLabel: "See why and what to do",
});
const said = (over: Partial<VerdictFacts>) => {
  const v = verdictOf(healthyFacts(over));
  return { state: v.state, text: v.summary, act: v.primaryAction?.label ?? null };
};

describe("Warden's one state", () => {
  const CASES: Readonly<Record<WardenState, Partial<VerdictFacts>>> = {
    starting: { firstScanDone: false, firstScanStarted: "2026-12-07T11:57:00Z" },
    "not-watching": { lane: { state: "stalled", lastCycleAt: "2026-12-07T11:05:00Z" } },
    "alerts-reach-nobody": { alerts: "nobody" },
    "check-install": { installWindow: { kind: "expired_marker_unclosed" } },
    unknown: { storeReadFailed: true, unreadSince: "2026-12-07T11:05:00Z" },
    gaps: { found: [gap("kind", "Warden could not check whether this account's buckets are public.")] },
    working: {},
  };
  const KINDS: Readonly<Record<WardenState, string>> = {
    starting: "not_yet_watching",
    "not-watching": "action_needed",
    "alerts-reach-nobody": "action_needed",
    "check-install": "action_needed",
    unknown: "working_with_gaps",
    gaps: "working_with_gaps",
    working: "working",
  };
  const FOOT: Readonly<Record<WardenState, string>> = {
    starting: "Warden: starting",
    "not-watching": "Warden: not watching",
    "alerts-reach-nobody": "Warden: alerts reach nobody",
    "check-install": "Warden: check the install",
    unknown: "Warden: state unknown",
    gaps: "Warden: working, 1 gap",
    working: "Warden: working",
  };

  it.each(WARDEN_STATES)("%s follows from the facts, with one group of words for the menu", (state) => {
    const v = verdictOf(healthyFacts(CASES[state]));
    expect(v.state).toBe(state);
    expect(v.kind).toBe(KINDS[state]);
    expect(v.label).toBe(FOOT[state]);
    // Every state but the healthy one names what to press, and says it once.
    expect(v.primaryAction === null).toBe(state === "working");
    expect(v.summary).not.toMatch(/undefined|null|NaN/);
  });

  it("lets the first state in the list win", () => {
    const from = (states: readonly WardenState[]) =>
      verdictOf(healthyFacts(Object.assign({}, ...states.map((s) => CASES[s])))).state;
    WARDEN_STATES.forEach((state, i) => {
      expect(from(WARDEN_STATES.slice(i))).toBe(state);
    });
  });

  it("says what is lost, since when, and what to press", () => {
    expect(said({}).text).toBe(
      "Warden is working. Last full scan today, 06:00 UTC. Everything it should read was read.",
    );
    expect(verdictOf(healthyFacts()).event).toEqual({ at: "2026-12-07T11:59:20Z", ago: "40 seconds ago" });
    expect(said(CASES["not-watching"])).toEqual({
      state: "not-watching",
      text: "Warden stopped reading live events at 11:05 UTC. New events wait in a queue for 4 days, so none is lost. Until the reader is back, only scheduled scans watch your account.",
      act: "See what to do",
    });
    expect(said({ lane: { state: "stalled", lastCycleAt: "2026-12-02T11:05:00Z" } }).text).toContain(
      "at 2 December, 11:05 UTC. A queue keeps new events for 4 days, so the oldest ones are lost.",
    );
    // A reader that never finished a cycle gets a quarter of an hour after the first full scan.
    const never = { state: "unknown", lastCycleAt: null, never: true } as const;
    expect(said({ lane: never, lastFullScanEnded: "2026-12-07T11:50:00Z" }).state).toBe("working");
    expect(said({ lane: never }).text).toBe(
      "Warden is not reading live events. New events wait in a queue for 4 days, so none is lost. Until the reader is back, only scheduled scans watch your account.",
    );
    expect(said({ scan: { fault: "failed", at: "2026-12-05T06:00:00Z" } })).toEqual({
      state: "not-watching",
      text: "The last full scan did not finish (5 December, 06:00 UTC). Live watching goes on.",
      act: "See why",
    });
    expect(said({ forwarding: { receiving: 0, covered: 0, total: 16, unread: 0 } })).toEqual({
      state: "not-watching",
      text: "Warden gets no live events from any Region. Only scheduled scans watch your account.",
      act: "See how to repair it",
    });
    expect(said({ alerts: "nobody" })).toEqual({
      state: "alerts-reach-nobody",
      text: "Warden is watching, but its alerts reach nobody. No alarm address is confirmed.",
      act: "Confirm an address",
    });
    expect(said({ watchdogSilent: { since: "2026-12-07T11:25:00Z" } }).text).toBe(
      "Check your Warden install. The Watchdog has been silent since 11:25 UTC, so nothing outside the scanner checks Warden.",
    );
    expect(said(CASES.unknown)).toEqual({
      state: "unknown",
      text: "Warden cannot tell if it is working. This page could not read Warden's own records since 11:05 UTC.",
      act: "Try again",
    });
    expect(said({ firstScanDone: false }).text).toBe(
      "Warden is starting. The first full scan begins in a few minutes.",
    );
    expect(said(CASES.starting).text).toBe(
      "Warden is starting. The first full scan began at 11:57 UTC. Its results appear here when it ends.",
    );
    expect(said({ firstScanDone: false, firstScanLate: { due: "2026-12-07T11:30:00Z" } }).state).toBe("not-watching");
  });

  it("counts the gaps, names the biggest and leads to the rest", () => {
    const found = [gap("kind", "Warden could not check whether this account's buckets are public.")];
    expect(said({ found })).toEqual({
      state: "gaps",
      text: "Warden is working, with 1 gap. Warden could not check whether this account's buckets are public.",
      act: "See why and what to do",
    });
    const three = [...found, gap("regions", "Live events from eu-west-1 do not arrive."), gap("history", "x")];
    expect(said({ found: three })).toEqual({
      state: "gaps",
      text: "Warden is working, with 3 gaps. The biggest: Warden could not check whether this account's buckets are public.",
      act: "See all 3",
    });
    expect(verdictOf(healthyFacts({ found: three })).label).toBe("Warden: working, 3 gaps");
  });

  it("says that everything was read only when it was", () => {
    expect(said({ allRead: false }).text).toBe("Warden is working. Last full scan today, 06:00 UTC.");
  });
});

describe("what never changes the state", () => {
  it("ignores every alarm of Warden's own but three, while the facts are good", () => {
    const state = (name: string, since: string | null) => said({ alarms: [{ name, since }] }).state;
    for (const name of OWN_ALARMS) {
      const expected = name in STATE_ALARMS ? "check-install" : "working";
      expect(state(name, "2026-12-07T11:40:00Z"), name).toBe(expected);
      expect(state(name, "2026-12-07T11:10:00Z"), name).toBe(expected);
      // A time that is not on record is no excuse.
      expect(state(name, null), name).toBe(expected);
    }
    expect(Object.keys(STATE_ALARMS).every((name) => (OWN_ALARMS as readonly string[]).includes(name))).toBe(true);
  });

  it("shows an alarm that setup never rings, also when it began while setup ran", () => {
    const ring = (name: string, over: Partial<VerdictFacts> = {}) =>
      said({ alarms: [{ name, since: "2026-12-07T11:10:00Z" }], ...over });
    const write = {
      state: "check-install",
      text: "Check your Warden install. Warden's own access was used for a change that neither Warden nor its setup makes. Treat it as a break-in.",
      act: "See what to do",
    };
    const record = {
      state: "check-install",
      text: "Check your Warden install. Warden found a critical problem with the signed record, the list of everything you approved.",
      act: "See the problem",
    };
    // It comes first: on the first day no mail can say it, and the first full scan may still run.
    const days: readonly Partial<VerdictFacts>[] = [
      {},
      { firstScanDone: false, firstScanEnded: null, firstScanStarted: "2026-12-07T11:05:00Z" },
      { firstScanDone: false, firstScanEnded: null, firstScanLate: { due: "2026-12-07T11:30:00Z" } },
      { alerts: "nobody" },
      { lane: { state: "stalled", lastCycleAt: "2026-12-07T11:05:00Z" } },
    ];
    for (const day of days) {
      expect(ring("wardensec-unexpected-write", day)).toEqual(write);
      expect(ring("wardensec-authority-alarm", day)).toEqual(record);
    }
    const { quietAlarms } = verdictOf(
      healthyFacts({ alarms: [{ name: "wardensec-unexpected-write", since: "2026-12-07T11:10:00Z" }] }),
    );
    expect(quietAlarms).toBeNull();
  });

  it.each(Object.keys(STATE_ALARMS))("shows %s in red whatever else is true", (name) => {
    const stalled = { state: "stalled", lastCycleAt: "2026-12-07T11:05:00Z" } as const;
    const days: Readonly<Record<string, Partial<VerdictFacts>>> = {
      "all is well": {},
      "the first scan has not started": { firstScanDone: false, firstScanEnded: null },
      "the first scan runs": { firstScanDone: false, firstScanEnded: null, firstScanStarted: "2026-12-07T11:05:00Z" },
      "the first scan is late": {
        firstScanDone: false,
        firstScanEnded: null,
        firstScanLate: { due: "2026-12-07T11:30:00Z" },
      },
      "the reader stopped": { lane: stalled },
      "alerts reach nobody": { alerts: "nobody" },
      "the live record could not be read": { storeReadFailed: true, unreadSince: "2026-12-07T11:05:00Z" },
      "a check is missing": { found: [gap("kind", "One check could not be made.")] },
    };
    for (const [day, over] of Object.entries(days))
      for (const since of ["2026-12-07T11:10:00Z", "2026-12-07T11:55:00Z", null]) {
        const v = verdictOf(healthyFacts({ ...over, alarms: [{ name, since }] }));
        expect([v.state, v.tone, v.kind, v.quietAlarms], `${day}, since ${since}`).toEqual([
          "check-install",
          "bad",
          "action_needed",
          null,
        ]);
      }
  });

  it("keeps a critical problem with Warden itself in view after its alarm went quiet", () => {
    expect(said({ selfCritical: true })).toEqual({
      state: "check-install",
      text: "Check your Warden install. The last scan found a critical problem with Warden itself.",
      act: "See the problem",
    });
  });

  it("ignores Defend, whether it is absent, being installed, paused or unread", () => {
    for (const state of [
      "not_included",
      "licensed_not_deployed",
      "deploying",
      "ready_no_orders",
      "protecting",
      "read_failed",
    ] as const)
      expect(said({ defend: { state } }).state, state).toBe("working");
    expect(said({ defend: null }).state).toBe("working");
  });

  it("holds setup access against the install only after its deadline", () => {
    for (const kind of ["open", "closed", "unknown"] as const)
      expect(said({ installWindow: { kind } }).state, kind).toBe("working");
    expect(said({ installWindow: { kind: "read_failed" } }).state).toBe("unknown");
    expect(said({ installWindow: { kind: "expired_marker_unclosed", liveValue: "yes" } })).toEqual({
      state: "check-install",
      text: "Check your Warden install. The access that setup used is still switched on and its time is over.",
      act: "See what to do",
    });
  });
});

describe("the four parts Health lists", () => {
  const parts = (over: Partial<VerdictFacts> = {}) =>
    Object.fromEntries(
      verdictOf(healthyFacts({ alertsTo: 1, alertsReadAt: "2026-12-07T11:59:00Z", record: "ok", ...over })).parts.map(
        (p) => [p.key, [p.tone, p.words, p.when, p.act?.label ?? null]],
      ),
    );

  it("says what each part does, with a time", () => {
    expect(parts({ recordCheckedAt: "2026-12-07T06:00:00Z" })).toEqual({
      live: ["ok", "Arrive from all 16 Regions.", "Last read today, 11:58 UTC", null],
      scan: ["ok", "The last one finished.", "Ended today, 06:04 UTC", null],
      alerts: ["ok", "Go to one confirmed address.", "Read today, 11:59 UTC", null],
      record: ["ok", "In order.", "Checked today, 06:00 UTC", null],
    });
  });

  it("marks the part that is at fault, and gives it one thing to press", () => {
    const stopped = { state: "stalled", lastCycleAt: "2026-12-07T11:05:00Z" } as const;
    expect(parts({ lane: stopped }).live).toEqual([
      "bad",
      "The reader has stopped.",
      "Last read today, 11:05 UTC",
      "See what to do",
    ]);
    expect(parts({ forwarding: { receiving: 15, total: 16, unread: 0 } }).live?.slice(0, 2)).toEqual([
      "warn",
      "Arrive from 15 of 16 Regions.",
    ]);
    expect(parts({ scan: { fault: "failed", at: "2026-12-06T06:00:00Z" } }).scan).toEqual([
      "bad",
      "The last one did not finish.",
      "Stopped yesterday, 06:00 UTC",
      "See why",
    ]);
    expect(parts({ alerts: "nobody" }).alerts?.slice(0, 2)).toEqual([
      "bad",
      "Reach nobody. No alarm address is confirmed.",
    ]);
    expect(parts({ signedFault: "record" }).record?.[3]).toBe("See the problem");
    expect(parts({ record: "unsigned" }).record?.[3]).toBe("Make yourself the approver");
  });

  it("never calls a part good that was not read", () => {
    const unread = parts({ lane: null, alerts: "unread", record: "unread", lastFullScanEnded: null });
    expect(Object.values(unread).map((p) => p?.[0])).toEqual(["neutral", "neutral", "neutral", "neutral"]);
  });

  it("says once that the alarms of setup need nobody, and when they clear if that is known", () => {
    const alarms = [
      { name: "wardensec-deadman", since: "2026-12-07T10:45:00Z" },
      { name: "wardensec-notice-new", since: "2026-12-07T11:30:00Z" },
    ];
    expect(verdictOf(healthyFacts({ alarms })).quietAlarms).toBe(
      "Two alarms rang during setup. Nothing is wrong and you do not need to act.",
    );
    expect(verdictOf(healthyFacts({ alarms, alarmsClearAt: "2026-12-07T13:10:00Z" })).quietAlarms).toContain(
      "They should clear by 13:10 UTC.",
    );
    // An alarm after the first day is named as one, and red facts leave no room for "nothing is wrong".
    const later = [{ name: "wardensec-notice-new", since: "2026-12-07T11:55:00Z" }];
    expect(verdictOf(healthyFacts({ alarms: later })).quietAlarms).toMatch(/^One alarm of Warden's own rings now\./);
    expect(verdictOf(healthyFacts({ alarms, alerts: "nobody" })).quietAlarms).toBeNull();
    expect(verdictOf(healthyFacts()).quietAlarms).toBeNull();
  });
});

describe("the four detail lines", () => {
  it("keep their values for the live record and Defend", () => {
    const strip = (over: Partial<VerdictFacts> = {}) =>
      verdictOf(healthyFacts(over)).strip.map((s) => `${s.label}:${s.value}`);
    expect(strip()).toEqual([
      "Live events:Working",
      "Regions forwarding:16/16",
      "Defend:Protecting",
      "Install window:Closed",
    ]);
    expect(strip({ forwarding: { receiving: 1, covered: 15, total: 17 } })[1]).toBe("Regions forwarding:15/17");
    expect(strip({ defend: { state: "licensed_not_deployed" } })[2]).toBe("Defend:Licensed (not deployed)");
    expect(strip({ installWindow: { kind: "open" } })[3]).toBe("Install window:Open");
    expect(strip({ installWindow: { kind: "expired_marker_unclosed" } })[3]).toBe(
      "Install window:Expired · setting still on",
    );
  });
});

describe("what counts as a gap", () => {
  type Row = DashboardInput["findings"][number];
  const base = dashboardInput();
  const sample = base.findings[0] as Row;
  const row = (over: Partial<Row>): Row => ({ ...sample, parked: undefined, ...over });
  const board = (findings: Row[], receipts: DashboardInput["coverage"]["receipts"] = []): DashboardInput => ({
    ...base,
    run: { ...base.run, state: "COMPLETE" },
    findings,
    coverage: { ...base.coverage, receipts },
  });
  const words = (b: DashboardInput, opts?: Parameters<typeof uncheckedOf>[2]) => {
    const { gaps, choices } = uncheckedOf(b, null, opts);
    return { gaps: gaps.map((g) => sentenceText(g.words)), choices: choices.map((c) => c.why) };
  };

  it("counts a failed check once for each rule and title, and never the owner's choice", () => {
    const rows = (["failure", "failure", "config", "policy", "build", undefined] as const).map((cause, i) =>
      row({
        fid: `f/000000000${i}`,
        state: "UNOBSERVED",
        resources: [{ type: "AWS::IAM::Role", handle: `h${i}`, name: `app-${i}` }],
        ...(cause === undefined ? {} : { cause }),
      }),
    );
    const { gaps, choices } = words(board(rows));
    expect(gaps).toHaveLength(1);
    expect(gaps[0]).toContain("‹app-0› and ‹app-1›");
    expect(choices.sort()).toEqual(["build", "config", "policy", "unsaid"]);
    // An open finding is a problem in the account, and never a gap.
    expect(words(board([row({ state: "NEW" })]))).toEqual({ gaps: [], choices: [] });
  });

  it("counts the unread buckets whatever the cause, first in the list", () => {
    const buckets = (over: Partial<Row>) =>
      row({ rule_id: "V-015", title: "Bucket public exposure not observed", resources: [], ...over });
    for (const over of [{ state: "BASELINE" }, { state: "UNOBSERVED", cause: "config" }] as const) {
      const { gaps, choices } = words(board([row({ state: "UNOBSERVED", cause: "failure" }), buckets(over)]));
      expect(gaps[0]).toBe("Warden could not check whether this account's buckets are public.");
      expect(gaps).toHaveLength(2);
      expect(choices).toEqual([]);
    }
    expect(words(board([buckets({ state: "RESOLVED" })])).gaps).toEqual([]);
  });

  it("counts software that was not compared with known flaws, and forgets it once the console knows better", () => {
    const own = row({
      rule_id: OWN_HEALTH_RULE,
      title: ADVISORIES_STALE_CAUSES.first_signature.title,
      state: "BASELINE",
      severity: "info",
    });
    const [software] = uncheckedOf(board([own]), null).gaps;
    expect(sentenceText(software?.words ?? [])).toBe(
      "Your software has not been compared with known flaws yet, because the first scan ran before you signed.",
    );
    expect(software).toMatchObject({ key: "software", href: "/runs#run-now", actionLabel: "Run a scan now" });
    expect(uncheckedOf(board([own]), null, { signed: false }).gaps[0]?.href).toBe("/genesis");
    expect(words(board([own]), { settled: ["ADVISORIES_STALE"] }).gaps).toEqual([]);
  });

  it("names the Region and the day's events the scan could not read", () => {
    const events = (region: string, status: string) => ({
      collector: "cloudtrail-events",
      account: "111122223333",
      region,
      status,
      ...(status === "OK" ? {} : { reason: "Throttled" }),
    });
    expect(words(board([], [events("us-east-1", "OK"), events("eu-west-1", "PARTIAL")])).gaps).toEqual([
      "In eu-west-1 the last scan read only part of the past day's events.",
    ]);
    expect(words(board([], [events("us-east-1", "OK")])).gaps).toEqual([]);
  });

  it("names a watched Region that does not forward, but not one that AWS is still setting up", () => {
    const entry = (region: string, over: object = {}) => ({
      region,
      isHome: false,
      state: "not_deployed" as const,
      lastReceiptAt: null,
      cause: null,
      stackId: null,
      observedAt: "2026-12-07T11:50:00Z",
      label: "No forwarder",
      blindGap: null,
      action: null,
      ...over,
    });
    const audit = (entries: ReturnType<typeof entry>[]) =>
      ({
        now: NOW_MS,
        regionalSummary: { entries, receiving: [], deployed_quiet: [], opted_out: ["sa-east-1"] },
      }) as unknown as Parameters<typeof uncheckedOf>[1];
    const read = uncheckedOf(null, audit([entry("eu-west-1"), entry("us-west-2", { notDeployedKind: "submitted" })]));
    expect(read.gaps.map((g) => sentenceText(g.words))).toEqual(["Live events from eu-west-1 do not arrive."]);
    expect(read.choices.map((c) => c.why)).toEqual(["config"]);
    const late = entry("us-west-2", { notDeployedKind: "submitted", observedAt: "2026-12-07T09:00:00Z" });
    expect(uncheckedOf(null, audit([late])).gaps).toHaveLength(1);
  });
});
