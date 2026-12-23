import { describe, expect, it } from "vitest";
import { rollAggregates } from "../../diff/aggregates.js";
import { EVENT_FAMILIES, type EventFamilyCoverage, type EventRecord, familyOf } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, NOW, REGION, receipt } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V026, WARM_DAYS } from "./V-026.js";

// The producer → consumer contract V-026 rests on, through the real normaliser and the real aggregate roller: a
// RunInstances record lands in the compute family with its instance type as a request token; the roller counts it as
// `principal|type|region` and every call as `principal|event_name`, and marks the day's compute family drained per
// scope; the rule reads those keys, keyed exactly as the event's principal is, for the days before today. A launch
// the principal made every day is known; the same type from a principal that never launched one is the hijack.

const keyed = keyedHasher();
const DAY_MS = 86_400_000;
const NOW_MS = Date.parse(NOW);
const dayOf = (n: number): string => new Date(NOW_MS - n * DAY_MS).toISOString().slice(0, 10);

function eventCtx(handles: HandleTable): EventContext {
  return {
    keyed,
    handles,
    ipClass: new IpClassifier(["198.51.100.0/24"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [],
  };
}

const identity = (role: string) => ({
  type: "AssumedRole",
  principalId: `AROAEXAMPLE${role.toUpperCase().padEnd(9, "0").slice(0, 9)}:run`,
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}/run`,
  accountId: ACCOUNT,
  accessKeyId: "ASIAEXAMPLE000000026",
  sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/${role}`, accountId: ACCOUNT } },
});

let seq = 0;
function launch(role: string, day: string, type: string, source = "198.51.100.20"): Record<string, unknown> {
  seq += 1;
  return {
    eventVersion: "1.08",
    eventID: `26262626-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    eventTime: `${day}T05:00:00Z`,
    awsRegion: REGION,
    eventSource: "ec2.amazonaws.com",
    eventName: "RunInstances",
    sourceIPAddress: source,
    userAgent: "aws-cli/2.17.0",
    readOnly: false,
    recipientAccountId: ACCOUNT,
    userIdentity: identity(role),
    requestParameters: {
      instanceType: type,
      instancesSet: { items: [{ imageId: "ami-0123456789abcdef0", minCount: 8, maxCount: 8 }] },
      userData: "<sensitiveDataRemoved>",
    },
    responseElements: null,
  };
}

function ok<T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r as Extract<T, { ok: true }>;
}

const computeDrained = (): EventFamilyCoverage => ({
  family: "compute",
  status: "OK",
  names: EVENT_FAMILIES.compute.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
});

type Roll = ReturnType<typeof rollAggregates>;
function roll(previous: Roll | null, day: string, events: EventRecord[]): Roll {
  return rollAggregates({
    previous: previous?.aggregates ?? null,
    ...(previous?.scoped_history ? { previousHistory: previous.scoped_history } : {}),
    date: day,
    events,
    receipts: [receipt("cloudtrail-events")],
    fingerprintKeyId: "0123456789abcdef",
    scopes: [
      {
        account: ACCOUNT,
        region: REGION,
        from: `${day}T00:00:00.000Z`,
        to: `${day}T23:59:00.000Z`,
        families: [computeDrained()],
      },
    ],
  });
}

describe("V-026 on normaliser and aggregate output", () => {
  it("a type the trainer launched every day is known; the same type from a CI role that never launched is not", () => {
    const handles = new HandleTable({ rng: seededRng(26) });
    const ectx = eventCtx(handles);
    const norm = (r: Record<string, unknown>): EventRecord => ok(normaliseCloudTrailRecord(r, ectx)).record;

    let aggs: Roll | null = null;
    for (let n = WARM_DAYS + 1; n >= 1; n--)
      aggs = roll(aggs, dayOf(n), [norm(launch("ml-trainer", dayOf(n), "p4d.24xlarge"))]);
    const today = dayOf(0);
    const events = [
      norm(launch("ml-trainer", today, "p4d.24xlarge")),
      norm(launch("ci-runner", today, "p4d.24xlarge", "203.0.113.50")),
    ];
    for (const e of events) expect(familyOf(e.event_source, e.event_name)).toBe("compute");
    expect(events[0]?.request.instanceType).toBe("p4d.24xlarge");
    // The analyse step rolls today in before the rules run.
    aggs = roll(aggs, today, events);
    const trainer = keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/ml-trainer/run`);
    expect(events[0]?.principal.arn_h).toBe(trainer);
    expect(aggs.aggregates.daily[dayOf(1)]?.instance_types[`${trainer}|p4d.24xlarge|${REGION}`]).toBe(1);
    expect(aggs.aggregates.daily[dayOf(1)]?.drained[`${ACCOUNT}|${REGION}|compute`]).toBe(1);

    const out = runEngine(
      [V026],
      buildRuleCtx(
        RuleCtxInput.parse(baseInput({ events, aggregates: aggs.aggregates, scoped_history: aggs.scoped_history })),
      ),
      "detect",
    );
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      state: "NEW",
      mode: "behavioral",
      facts: {
        code: "GPU_LAUNCH_NEW",
        principal_h: keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/ci-runner/run`),
        baseline_days: WARM_DAYS + 1,
        learning: false,
        calls: 1,
      },
    });
    expect(out.findings[0]?.evidence.map((c) => c.ref)).toEqual([events[1]?.tid]);
    // Neither the instance type, the image, the role names nor an address reaches a finding.
    const serialised = JSON.stringify(out.findings);
    for (const leak of ["p4d", "ami-0123456789abcdef0", "ci-runner", "ml-trainer", "203.0.113.50"]) {
      expect(serialised, leak).not.toContain(leak);
    }
  });
});
