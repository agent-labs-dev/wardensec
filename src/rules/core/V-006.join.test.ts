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
import { USE_DAYS, V006 } from "./V-006.js";

// The producer -> consumer contract V-006 rests on, through the real normaliser and the real aggregate roller: a
// DisableKey record names its key as a keyed resource, a CreateGrant that lists Sign carries the boolean
// `operations.sign`, UpdateAlias lands in the key_control family; the roller counts (key, principal) uses as
// `key_signer` on the days the sign family drained; the rule reads those for the days before today. A key the signer used
// every day, disabled by a CI role, is the finding, and the alias name never reaches it.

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
  accessKeyId: "ASIAEXAMPLE000000006",
  sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/${role}`, accountId: ACCOUNT } },
});

let seq = 0;
function call(
  role: string,
  time: string,
  name: string,
  params: Record<string, unknown>,
  readOnly = false,
): Record<string, unknown> {
  seq += 1;
  return {
    eventVersion: "1.08",
    eventID: `06060606-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    eventTime: time,
    awsRegion: REGION,
    eventSource: "kms.amazonaws.com",
    eventName: name,
    sourceIPAddress: "198.51.100.20",
    userAgent: "aws-sdk-go/1.44",
    readOnly,
    recipientAccountId: ACCOUNT,
    userIdentity: identity(role),
    requestParameters: params,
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

describe("V-006 on normaliser and aggregate output", () => {
  it("a key the signer used every day, disabled by a CI role, and a grant that signs, are found from real records", () => {
    const handles = new HandleTable({ rng: seededRng(6) });
    const ectx = eventCtx(handles);
    const norm = (r: Record<string, unknown>): EventRecord => ok(normaliseCloudTrailRecord(r, ectx)).record;

    let aggs: BehavioralAggregates | null = null;
    for (let n = USE_DAYS + 1; n >= 1; n--)
      aggs = roll(aggs, dayOf(n), [
        norm(call("hot-signer", `${dayOf(n)}T05:00:00Z`, "Sign", { keyId: KEY_ARN }, true)),
      ]);
    const today = dayOf(0);
    const events = [
      norm(call("ci-runner", `${today}T05:00:00Z`, "DisableKey", { keyId: KEY_ARN })),
      norm(
        call("ci-runner", `${today}T05:01:00Z`, "CreateGrant", {
          keyId: KEY_ARN,
          granteePrincipal: `arn:aws:iam::${ACCOUNT}:role/outsider`,
          operations: ["Decrypt", "Sign"],
        }),
      ),
      norm(
        call("ci-runner", `${today}T05:02:00Z`, "UpdateAlias", { aliasName: "alias/payments", targetKeyId: KEY_ARN }),
      ),
    ];
    expect(familyOf(events[0]?.event_source ?? "", "DisableKey")).toBe("tamper");
    expect(familyOf(events[1]?.event_source ?? "", "CreateGrant")).toBe("exposure");
    expect(familyOf(events[2]?.event_source ?? "", "UpdateAlias")).toBe("key_control");
    expect(events[1]?.request["operations.sign"]).toBe(true);
    aggs = roll(aggs, today, events);

    const out = runEngine([V006], buildRuleCtx(RuleCtxInput.parse(baseInput({ events, aggregates: aggs }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    const ci = keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/ci-runner/run`);
    expect(out.findings.map((f) => f.facts.check).sort()).toEqual([
      "ALIAS_REPOINTED",
      "KEY_DISABLED_IN_USE",
      "SIGN_GRANT_CREATED",
    ]);
    expect(out.findings.find((f) => f.facts.check === "KEY_DISABLED_IN_USE")).toMatchObject({
      severity: { floor: "critical" },
      facts: { principal_h: ci, keys_in_use: 1, use_known: true, baseline_days: USE_DAYS + 1 },
    });
    const serialised = JSON.stringify(out.findings);
    for (const leak of ["1111aaaa", "alias/payments", "ci-runner", "hot-signer", "outsider"]) {
      expect(serialised, leak).not.toContain(leak);
    }
  });
});
