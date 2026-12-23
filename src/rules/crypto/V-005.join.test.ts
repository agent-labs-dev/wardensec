import { describe, expect, it } from "vitest";
import { rollAggregates } from "../../diff/aggregates.js";
import {
  type BehavioralAggregates,
  EVENT_FAMILIES,
  type EventFamilyCoverage,
  type EventRecord,
  familyOf,
} from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, NOW, REGION, receipt } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V005, WARM_DAYS } from "./V-005.js";

// The producer -> consumer contract V-005 rests on, through the real normaliser and the real aggregate roller: a KMS
// Sign record lands in the sign family with its key as a keyed resource; the roller counts (key, principal) pairs as
// `key_signer` and Sign calls as `principal|Sign`, and marks the day's sign family drained per scope; the rule reads
// those keys for the days before today. The signer that signed every day is known; the same key signed by a role
// that never did is the finding.

const keyed = keyedHasher();
const DAY_MS = 86_400_000;
const NOW_MS = Date.parse(NOW);
const dayOf = (n: number): string => new Date(NOW_MS - n * DAY_MS).toISOString().slice(0, 10);
const KEY_ARN = `arn:aws:kms:${REGION}:${ACCOUNT}:key/1111aaaa-0000-4000-8000-000000000001`;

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
  accessKeyId: "ASIAEXAMPLE000000005",
  sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/${role}`, accountId: ACCOUNT } },
});

let seq = 0;
function sign(role: string, time: string, ip = "198.51.100.20"): Record<string, unknown> {
  seq += 1;
  return {
    eventVersion: "1.08",
    eventID: `05050505-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    eventTime: time,
    awsRegion: REGION,
    eventSource: "kms.amazonaws.com",
    eventName: "Sign",
    sourceIPAddress: ip,
    userAgent: "aws-sdk-go/1.44",
    readOnly: true,
    recipientAccountId: ACCOUNT,
    userIdentity: identity(role),
    requestParameters: { keyId: KEY_ARN, signingAlgorithm: "ECDSA_SHA_256", messageType: "DIGEST", message: "AAAA" },
    responseElements: null,
    resources: [{ accountId: ACCOUNT, type: "AWS::KMS::Key", ARN: KEY_ARN }],
  };
}

function ok<T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r as Extract<T, { ok: true }>;
}

const signDrained = (): EventFamilyCoverage => ({
  family: "sign",
  status: "OK",
  names: EVENT_FAMILIES.sign.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
});

function roll(previous: BehavioralAggregates | null, day: string, events: EventRecord[]): BehavioralAggregates {
  return rollAggregates({
    previous,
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
        families: [signDrained()],
      },
    ],
  }).aggregates;
}

describe("V-005 on normaliser and aggregate output", () => {
  it("a key the hot signer signed with every day is known; the same key signed by a CI role that never did is not", () => {
    const handles = new HandleTable({ rng: seededRng(5) });
    const ectx = eventCtx(handles);
    const norm = (r: Record<string, unknown>): EventRecord => ok(normaliseCloudTrailRecord(r, ectx)).record;

    let aggs: BehavioralAggregates | null = null;
    for (let n = WARM_DAYS + 1; n >= 1; n--)
      aggs = roll(aggs, dayOf(n), [norm(sign("hot-signer", `${dayOf(n)}T05:00:00Z`))]);
    const today = dayOf(0);
    const events = [
      norm(sign("hot-signer", `${today}T05:00:00Z`)),
      norm(sign("ci-runner", `${today}T05:30:00Z`, "203.0.113.50")),
    ];
    for (const e of events) expect(familyOf(e.event_source, e.event_name)).toBe("sign");
    // The analyse step rolls today in before the rules run.
    aggs = roll(aggs, today, events);
    const signer = keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/hot-signer/run`);
    const key = events[0]?.resources[0]?.arn_h as string;
    expect(aggs.daily[dayOf(1)]?.key_signer[`${key}|${signer}:${ACCOUNT}:${REGION}`]).toBe(1);
    expect(aggs.daily[dayOf(1)]?.principal_event[`${signer}|Sign`]).toBe(1);
    expect(aggs.daily[dayOf(1)]?.drained[`${ACCOUNT}|${REGION}|sign`]).toBe(1);

    const out = runEngine([V005], buildRuleCtx(RuleCtxInput.parse(baseInput({ events, aggregates: aggs }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      state: "NEW",
      mode: "behavioral",
      severity: { floor: "high" },
      facts: {
        code: "SIGN_PAIR_NEW",
        principal_h: keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/ci-runner/run`),
        baseline_days: WARM_DAYS + 1,
        learning: false,
        calls: 1,
        keys: 1,
      },
    });
    expect(out.findings[0]?.evidence.map((c) => c.ref)).toEqual([events[1]?.tid]);
    // Neither the key, the role names, nor an address reaches a finding.
    const serialised = JSON.stringify(out.findings);
    for (const leak of ["1111aaaa", "ci-runner", "hot-signer", "203.0.113.50", "ECDSA"]) {
      expect(serialised, leak).not.toContain(leak);
    }
  });
});
