import { describe, expect, it } from "vitest";
import { type BehavioralAggregates, type EventRecord, emptyDailyAggregate, type IpClass } from "../../model/index.js";
import { roleRecord } from "../__fixtures__/deployment.js";
import { ACCOUNT, baseInput, NOW, REGION, receipt } from "../__fixtures__/estate.js";
import { call, secretH } from "../__fixtures__/V-018.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { recordSyncObservations, secretSyncContext } from "./secret-sync.js";

// A cluster's sync job reads the same three secrets every minute from one address, through the estate's own VPC
// endpoint. The same session replayed from another VPC can show that very address, client and set of secrets: only the
// endpoint's ownership tells the two apart.

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
const NOW_MS = Math.floor(Date.parse(NOW) / MIN) * MIN;
const iso = (ms: number) => new Date(ms).toISOString();
const ISSUER = secretH(1);
const ROLE_ID = secretH(2);
const SESSION = secretH(3);
const KEY = secretH(4);
const ADDRESS = secretH(5);
const NAMES = ["GetSecretValue", "BatchGetSecretValue", "AssumeRoleWithWebIdentity"];

interface From {
  readonly ip_class: IpClass;
  readonly network: number;
}
const OWN: From = { ip_class: "org_egress", network: 10 };
const COPIED: From = { ip_class: "unknown", network: 11 };

const minute = (at: number, from: From): EventRecord[] =>
  [20, 21, 22].map((n, i) => {
    const e = call("secretsmanager", "GetSecretValue", {
      time: iso(at + i * 1_000),
      principal_h: SESSION,
      access_key_h: KEY,
      session_issuer_h: ISSUER,
      resource_h: secretH(n),
      ip_h: ADDRESS,
      ip_class: from.ip_class,
      net_h: secretH(from.network),
      request: { sync_current_version: true, role_ua_h: secretH(6), role_instance_h: ROLE_ID },
    });
    const resources = e.resources.map((r) => ({ ...r, type: "AWS::SecretsManager::Secret" }));
    return { ...e, vpc_endpoint: true as const, resources };
  });
const minutes = (at: number, n: number, from: From) =>
  Array.from({ length: n }, (_, i) => minute(at + i * MIN, from)).flat();
const issued = (at: number) =>
  call("sts", "AssumeRoleWithWebIdentity", {
    time: iso(at),
    type: "WebIdentityUser",
    response_key_h: KEY,
    request: {
      workload_h: secretH(7),
      workload_role_instance_h: ROLE_ID,
      workload_role_h: ISSUER,
      workload_session_h: SESSION,
      workload_expires: iso(at + DAY),
      workload_endpoint: "regional",
    },
  });

const made = roleRecord(ISSUER, 40);
const role = { ...made, resource: { ...made.resource, stable_id_h: ROLE_ID } };
const receipts = [receipt("iam"), receipt("cloudtrail-events")];
const window = (from: number, to: number) => ({
  account: ACCOUNT,
  region: REGION,
  from: iso(from),
  to: iso(to),
  normalized_names: NAMES,
});

function observed(day: number, events: readonly EventRecord[], into: BehavioralAggregates): string[] {
  const date = iso(day).slice(0, 10);
  into.daily[date] ??= emptyDailyAggregate();
  const input = {
    events,
    windows: [window(day - 60 * MIN, day + 60 * MIN)],
    receipts,
    identityReceipts: receipts,
    roles: [role],
  };
  recordSyncObservations(input, into, date, day + 60 * MIN, () => false);
  return Object.keys(into.daily[date].role_secret_pairs);
}

function read(events: readonly EventRecord[], history: BehavioralAggregates, watching = NOW_MS - 30 * MIN) {
  const input = baseInput({ events: [...events], evidence: [role], receipts, sync_history: history });
  const run = {
    ...input.run,
    watching_since: iso(watching),
    event_windows: [window(NOW_MS - 3 * 60 * MIN, NOW_MS)],
  };
  return secretSyncContext(buildRuleCtx(RuleCtxInput.parse({ ...input, run })));
}
const empty = (): BehavioralAggregates => ({ fingerprint_key_id: "0123456789abcdef", warm_days: 0, daily: {} });
const tids = (events: readonly EventRecord[]) => new Set(events.map((e) => e.tid));

describe("a sync job's reads replayed behind someone else's VPC endpoint", () => {
  const learned = () => {
    const history = empty();
    for (const back of [2, 1]) {
      const at = NOW_MS - back * DAY;
      expect(observed(at, [issued(at - MIN), ...minutes(at, 4, OWN)], history)).toHaveLength(1);
    }
    return history;
  };

  it("never match the profile two committed days hold, and leave the job's own reads routine", () => {
    const at = NOW_MS - 20 * MIN;
    const job = minutes(at, 4, OWN);
    // In the minutes of the job, and in minutes of its own.
    const replay = [...minutes(at + MIN, 2, COPIED), ...minutes(at + 10 * MIN, 3, COPIED)];
    const { routine, differs } = read([issued(at - MIN), ...job, ...replay], learned());
    expect(routine).toEqual(tids(job));
    expect(differs).toEqual(tids(replay));
  });

  it("are not routine by the first day's own history either, whichever endpoint wrote it", () => {
    const start = NOW_MS - 120 * MIN;
    for (const [before, after, expected] of [
      [OWN, OWN, true],
      [OWN, COPIED, false],
      [COPIED, COPIED, false],
    ] as const) {
      const late = minutes(NOW_MS - 20 * MIN, 3, after);
      const { routine } = read([issued(start - MIN), ...minutes(start, 4, before), ...late], empty());
      expect(late.map((e) => routine.has(e.tid))).toEqual(late.map(() => expected));
    }
  });

  it("teach no profile, and do not stop the job's own from being learned", () => {
    const at = NOW_MS - DAY;
    expect(observed(at, [issued(at - MIN), ...minutes(at, 4, COPIED)], empty())).toEqual([]);
    const own = observed(at, [issued(at - MIN), ...minutes(at, 4, OWN)], empty());
    const both = [issued(at - MIN), ...minutes(at, 4, OWN), ...minutes(at + MIN, 3, COPIED)];
    expect(observed(at, both, empty())).toEqual(own);
  });
});
