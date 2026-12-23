import { describe, expect, it } from "vitest";
import { rollAggregates } from "../../diff/aggregates.js";
import {
  EVENT_FAMILIES,
  type EventFamily,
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
import { V018, WARM_DAYS } from "./V-018.js";

// The producer -> consumer contract V-018 rests on, through the real normaliser and the real aggregate roller: a
// GetSecretValue record lands in the ember_probe family with the secret as a keyed resource; the roller counts the
// (principal, secret) pair and the family as drained per scope; a decrypting GetParametersByPath carries
// `withDecryption` as a boolean; the rule reads those keys for the days before today. The app that read its secret
// every day is known; a role that never did, reading five other secrets, is the sweep.

const keyed = keyedHasher();
const DAY_MS = 86_400_000;
const NOW_MS = Date.parse(NOW);
const dayOf = (n: number): string => new Date(NOW_MS - n * DAY_MS).toISOString().slice(0, 10);
const secretArn = (n: number): string => `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:service/${n}-AbCdEf`;

function eventCtx(handles: HandleTable): EventContext {
  return {
    keyed,
    handles,
    ipClass: new IpClassifier(["198.51.100.0/24"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [],
  };
}

const identity = (role: string) => {
  const id = role.replaceAll("-", "").toUpperCase().padEnd(16, "0");
  const roleId = `AROA${id}`;
  return {
    type: "AssumedRole",
    principalId: `${roleId}:run`,
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}/run`,
    accountId: ACCOUNT,
    accessKeyId: `ASIA${id}`,
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: roleId,
        arn: `arn:aws:iam::${ACCOUNT}:role/${role}`,
        accountId: ACCOUNT,
      },
    },
  };
};

let seq = 0;
function read(
  role: string,
  time: string,
  secret: number,
  extra: { source?: string; name?: string; params?: Record<string, unknown>; ip?: string } = {},
): Record<string, unknown> {
  seq += 1;
  const source = extra.source ?? "secretsmanager.amazonaws.com";
  return {
    eventVersion: "1.08",
    eventID: `18181818-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    eventTime: time,
    awsRegion: REGION,
    eventSource: source,
    eventName: extra.name ?? "GetSecretValue",
    sourceIPAddress: extra.ip ?? "198.51.100.20",
    userAgent: "aws-sdk-go/1.44",
    readOnly: true,
    recipientAccountId: ACCOUNT,
    userIdentity: identity(role),
    requestParameters: extra.params ?? { secretId: secretArn(secret) },
    responseElements: null,
    resources: [{ accountId: ACCOUNT, type: "AWS::SecretsManager::Secret", ARN: secretArn(secret) }],
  };
}

function ok<T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r as Extract<T, { ok: true }>;
}

const drained = (family: EventFamily): EventFamilyCoverage => ({
  family,
  status: "OK",
  names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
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
        families: [drained("ember_probe"), drained("secret_recon")],
      },
    ],
  });
}

describe("V-018 on normaliser and aggregate output", () => {
  it("a secret the app read every day is known; the same read by a role that never did, five times, is not", () => {
    const handles = new HandleTable({ rng: seededRng(18) });
    const ectx = eventCtx(handles);
    const norm = (r: Record<string, unknown>): EventRecord => ok(normaliseCloudTrailRecord(r, ectx)).record;

    let aggs: Roll | null = null;
    for (let n = WARM_DAYS + 1; n >= 1; n--)
      aggs = roll(aggs, dayOf(n), [norm(read("app-reader", `${dayOf(n)}T05:00:00Z`, 0))]);
    const today = dayOf(0);
    const events = [
      norm(read("app-reader", `${today}T05:00:00Z`, 0)),
      ...[1, 2, 3, 4, 5].map((n) => norm(read("ci-runner", `${today}T05:0${n}:00Z`, n, { ip: "203.0.113.50" }))),
      norm(
        read("ci-runner", `${today}T05:10:00Z`, 0, {
          source: "ssm.amazonaws.com",
          name: "GetParametersByPath",
          params: { path: "/prod", recursive: true, withDecryption: true },
        }),
      ),
    ];
    for (const e of events.slice(0, 6)) expect(familyOf(e.event_source, e.event_name)).toBe("ember_probe");
    const walk = events[6] as EventRecord;
    expect(familyOf(walk.event_source, walk.event_name)).toBe("ember_probe");
    expect(walk.request.withDecryption).toBe(true);
    // The analyse step rolls today in before the rules run.
    aggs = roll(aggs, today, events);
    const app = keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/app-reader/run`);
    const known = events[0]?.resources[0]?.arn_h as string;
    expect(aggs.aggregates.daily[dayOf(1)]?.principal_secret_pairs[`${app}|${known}`]).toBe(1);
    expect(aggs.aggregates.daily[dayOf(1)]?.drained[`${ACCOUNT}|${REGION}|ember_probe`]).toBe(1);

    const out = runEngine(
      [V018],
      buildRuleCtx(
        RuleCtxInput.parse(baseInput({ events, aggregates: aggs.aggregates, scoped_history: aggs.scoped_history })),
      ),
      "detect",
    );
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    const ci = keyed(`arn:aws:iam::${ACCOUNT}:role/ci-runner`);
    expect(out.findings.map((f) => f.facts.code).sort()).toEqual(["PARAMETER_PATH_DECRYPT", "SECRET_SWEEP_NEW"]);
    const sweep = out.findings.find((f) => f.facts.code === "SECRET_SWEEP_NEW");
    expect(sweep).toMatchObject({
      state: "NEW",
      mode: "behavioral",
      facts: { principal_h: ci, distinct: 5, baseline_days: WARM_DAYS + 1, learning: false },
    });
    expect(sweep?.evidence.map((c) => c.ref)).toEqual(events.slice(1, 6).map((e) => e.tid));
    // Neither a secret's ARN, a role name, a path nor an address reaches a finding.
    const serialised = JSON.stringify(out.findings);
    for (const leak of ["service/", "AbCdEf", "ci-runner", "app-reader", "203.0.113.50", "/prod"]) {
      expect(serialised, leak).not.toContain(leak);
    }
  });
});
