import { describe, expect, it } from "vitest";
import { ACCOUNT, event, H32, H32B, KEY_ID, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { BehavioralAggregates, type EventRecord } from "../model/index.js";
import { entry } from "../rules/custom/__fixtures__/ctx.js";
import { keyed, rule } from "../rules/custom/__fixtures__/estate.js";
import { principalHash } from "../rules/custom/caller.js";
import { CustomWindow } from "../rules/custom/count-window.js";
import { baselinesFromAggregates, compileCustomEntry, evalEventRule } from "../rules/custom/event-eval.js";
import { rcpt } from "./__fixtures__/records.js";
import { baselinePrincipal, roleHistory, rollAggregates } from "./aggregates.js";

const TODAY = "2026-09-08";
const exhausted = rcpt({
  collector: "cloudtrail-events",
  region: "us-east-1",
  status: "OK",
  next_token_exhausted: true,
});
const capped = rcpt({
  collector: "cloudtrail-events",
  region: "us-west-2",
  status: "PARTIAL",
  reason: "PaginationIncomplete",
  next_token_exhausted: false,
});
const NEW_KEY = "89abcdef01234567";

function ev(over: Partial<EventRecord>): EventRecord {
  return { ...event(), ...over };
}

describe("rollAggregates", () => {
  it.each(["principal_event", "principal_regions", "principal_net"] as const)(
    "keeps a learned role's %s familiar across sessions, mark expiry and older daily records",
    (dimension) => {
      const issuer = keyed("role/operations");
      const observed = ev({
        principal: { ...event().principal, type: "AssumedRole", session_issuer_h: issuer },
        src: { ...event().src, net_h: keyed("office") },
      });
      const built = compileCustomEntry(
        entry(
          rule({
            over: "event",
            calls: ["iam.amazonaws.com|CreateAccessKey"],
            where: { eq: ["failed", false] },
            first_time: { dimension },
          }),
        ),
        { keyed },
      );
      if (built.kind !== "event") throw new Error("expected a compiled event rule");
      let history: BehavioralAggregates | null = null;
      for (let day = 2; day <= 8; day++) {
        const date = `2026-09-0${day}`;
        history = rollAggregates({
          previous: history,
          date,
          events: day === 8 ? [observed] : [],
          receipts: [exhausted],
          fingerprintKeyId: KEY_ID,
        }).aggregates;
      }
      const stored = BehavioralAggregates.parse(JSON.parse(JSON.stringify(history)));
      const window = new CustomWindow();
      const empty = baselinesFromAggregates({ daily: {} }, 0);
      expect(evalEventRule(built.rule, observed, { window, keyed, baselines: empty })).toBe("hit");
      window.prune(Date.parse(observed.time) + 86_400_000);
      expect(window.sizes.groups).toBe(0);
      const check = (record: EventRecord) =>
        evalEventRule(built.rule, record, { window, keyed, baselines: baselinesFromAggregates(stored) });
      const later = { ...observed, time: "2026-09-10T06:00:00Z" };
      const rotated = {
        ...later,
        principal: { ...observed.principal, arn_h: keyed("session/two"), access_key_h: keyed("second key") },
      };
      expect(check(rotated)).toBeNull();
      expect(check({ ...later, principal: { ...rotated.principal, session_issuer_h: keyed("role/other") } })).toBe(
        "hit",
      );
      const counter = stored.daily[TODAY]?.[dimension];
      if (!counter) throw new Error("missing day");
      const value =
        dimension === "principal_event"
          ? observed.event_name
          : dimension === "principal_regions"
            ? observed.region
            : observed.src.net_h;
      expect(counter).toEqual({ [`${issuer}|${value}`]: 1, [`${observed.principal.arn_h}|${value}`]: 1 });
      delete counter[`${issuer}|${value}`];
      expect(check(later)).toBeNull();
      expect(check(rotated)).toBe("hit");
    },
  );

  it.each(["AssumedRole", "FederatedUser"] as const)(
    "learns a role's sessions under the role in regional history, and under both in the unscoped one (%s)",
    (type) => {
      const issuer = keyed("issuer");
      const session = ev({
        principal: {
          ...event().principal,
          type,
          session_issuer_h: issuer,
          session_issuer_type: type === "AssumedRole" ? "Role" : "User",
        },
        src: { ...event().src, net_h: H32B },
      });
      const out = rollAggregates({
        previous: null,
        date: TODAY,
        events: [session],
        receipts: [exhausted],
        fingerprintKeyId: KEY_ID,
      });
      const broad = out.aggregates.daily[TODAY];
      const regional = out.scoped_history?.[`${session.account}|${session.region}`]?.daily[TODAY];
      if (!broad || !regional) throw new Error("missing daily counters");
      for (const dimension of ["principal_event", "principal_regions", "principal_net"] as const) {
        const owners = (counter: Record<string, number>) =>
          Object.keys(counter)
            .map((k) => k.split("|")[0])
            .sort();
        expect(owners(regional[dimension])).toEqual([type === "AssumedRole" ? issuer : session.principal.arn_h]);
        const expected = type === "AssumedRole" ? [session.principal.arn_h, issuer] : [session.principal.arn_h];
        expect(owners(broad[dimension])).toEqual(expected.sort());
      }
      expect(principalHash(session)).toBe(type === "AssumedRole" ? issuer : session.principal.arn_h);
    },
  );

  it("respects the teaching decision for role and session keys", () => {
    const issuer = keyed("role/operations");
    const role = ev({
      principal: { ...event().principal, type: "AssumedRole", session_issuer_h: issuer },
      src: { ...event().src, net_h: H32B },
    });
    const out = rollAggregates({
      previous: null,
      date: TODAY,
      events: [role],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
      teach: () => new Set(["network"] as const),
    });
    const day = out.aggregates.daily[TODAY];
    expect(day?.principal_net).toEqual({ [`${issuer}|${H32B}`]: 1, [`${role.principal.arn_h}|${H32B}`]: 1 });
    expect(day?.principal_event).toEqual({});
    expect(day?.principal_regions).toEqual({});
  });

  it("counts only events from exhausted scopes into every counter family and validates", () => {
    const signer = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789ab",
      event_source: "kms.amazonaws.com",
      event_name: "Sign",
      resources: [{ type: "AWS::KMS::Key", arn_h: H32B, handle: "res-9" }],
    });
    const denied = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789ac",
      event_name: "GetSecretValue",
      event_source: "secretsmanager.amazonaws.com",
      error_code: "AccessDenied",
      resources: [{ type: "AWS::SecretsManager::Secret", arn_h: H32B, handle: "res-3" }],
    });
    const pull = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789ad",
      event_source: "ecr.amazonaws.com",
      event_name: "GetDownloadUrlForLayer",
    });
    const bedrock = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789ae",
      event_source: "bedrock.amazonaws.com",
      event_name: "InvokeModel",
    });
    const runInstances = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789af",
      event_source: "ec2.amazonaws.com",
      event_name: "RunInstances",
      request: { instanceType: "p4d.24xlarge" },
    });
    const cappedScope = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789b0",
      region: "us-west-2",
      event_name: "ListSecrets",
    });
    const cappedWrite = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789b1",
      region: "us-west-2",
      event_name: "CreateUser",
      read_only: false,
    });
    const read = ev({ tid: "t/4b1d2f77-1234-4abc-8def-0123456789b2", event_name: "ListUsers", read_only: true });
    const fromNet = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789b3",
      event_name: "ListUsers",
      read_only: true,
      src: { ip_class: "unknown", ip_h: H32B, net_h: NEW_KEY.repeat(2) },
    });
    const failedLogin = ev({
      tid: "t/4b1d2f77-1234-4abc-8def-0123456789b4",
      event_source: "signin.amazonaws.com",
      event_name: "ConsoleLogin",
      read_only: false,
      src: { ip_class: "unknown", ip_h: H32B, net_h: NEW_KEY.repeat(2) },
      request: { ConsoleLogin: "Failure", LoginFailure: "no_such_user" },
    });
    const out = rollAggregates({
      previous: null,
      date: TODAY,
      events: [
        event(),
        signer,
        denied,
        pull,
        bedrock,
        runInstances,
        cappedScope,
        cappedWrite,
        read,
        fromNet,
        failedLogin,
      ],
      receipts: [exhausted, capped],
      fingerprintKeyId: KEY_ID,
    });
    expect(BehavioralAggregates.safeParse(out.aggregates).success).toBe(true);
    expect(out).toMatchObject({
      scopes_counted: 1,
      scopes_skipped: 1,
      events_counted: 9,
      events_skipped: 2,
      days_dropped: 0,
      rekeyed: 0,
    });
    expect(out.aggregates.warm_days).toBe(1);
    const day = out.aggregates.daily[TODAY];
    // Baselines learn only calls that succeeded: the denied GetSecretValue and the failed sign-in are counted by the
    // failure counters alone.
    expect(day?.principal_event).toEqual({
      [`${H32}|CreateAccessKey`]: 1,
      [`${H32}|Sign`]: 1,
      [`${H32}|GetDownloadUrlForLayer`]: 1,
      [`${H32}|InvokeModel`]: 1,
      [`${H32}|RunInstances`]: 1,
      [`${H32}|ListUsers`]: 2,
    });
    expect(day?.principal_regions).toEqual({ [`${H32}|us-east-1`]: 7 });
    // Writes per scope, from exhausted scopes only, reads excluded: the C1b baseline.
    expect(event().read_only).toBe(false);
    expect(day?.write_scope).toEqual({ [`${ACCOUNT}|us-east-1`]: 7 });
    expect(day?.key_signer).toEqual({ [`${H32B}|${H32}:${ACCOUNT}:us-east-1`]: 1 });
    expect(day?.principal_secret_pairs).toEqual({});
    expect(day?.denied).toEqual({ [`${H32}|GetSecretValue`]: 1 });
    expect(day?.ecr_puller).toEqual({ [H32]: 1 });
    expect(day?.bedrock_principals).toEqual({ [H32]: 1 });
    expect(day?.instance_types).toEqual({ [`${H32}|p4d.24xlarge|us-east-1`]: 1 });
    expect(day?.first_seen).toEqual({ [H32]: "2026-09-08T06:00:00Z" });
    // A network is learned from a successful call from an address; a sign-in failure is counted by (address, account).
    expect(day?.principal_net).toEqual({ [`${H32}|${NEW_KEY.repeat(2)}`]: 1 });
    expect(day?.login_failures).toEqual({ [`${H32B}|${ACCOUNT}`]: 1 });
  });

  it("rolls the 30-day window, replaces the same day, keeps first_seen from history", () => {
    const seed = rollAggregates({
      previous: null,
      date: "2026-08-01",
      events: [event()],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
    }).aggregates;
    const mid = rollAggregates({
      previous: seed,
      date: "2026-08-20",
      events: [event()],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
    }).aggregates;
    const stale = rollAggregates({
      previous: mid,
      date: TODAY,
      events: [event(), event()],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
    });
    expect(Object.keys(stale.aggregates.daily)).toEqual(["2026-08-20", TODAY]);
    expect(stale.days_dropped).toBe(1);
    expect(stale.aggregates.warm_days).toBe(2);
    // The principal was first seen on 08-20 (kept), so today records no first_seen for it.
    expect(stale.aggregates.daily[TODAY]?.first_seen).toEqual({});
    expect(stale.aggregates.daily[TODAY]?.principal_event[`${H32}|CreateAccessKey`]).toBe(2);
    // A re-run on the same day replaces the day's counters instead of adding to them.
    const rerun = rollAggregates({
      previous: stale.aggregates,
      date: TODAY,
      events: [event()],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
    });
    expect(rerun.aggregates.daily[TODAY]?.principal_event[`${H32}|CreateAccessKey`]).toBe(1);
    expect(rerun.aggregates.warm_days).toBe(2);
  });

  it("re-keys every mappable hash on fingerprint-key rotation and keeps unmapped ones", () => {
    const previous = rollAggregates({
      previous: null,
      date: "2026-09-07",
      events: [
        event(),
        ev({
          tid: "t/4b1d2f77-1234-4abc-8def-0123456789ab",
          principal: { ...event().principal, arn_h: H32B },
          account: OTHER_ACCOUNT,
        }),
      ],
      receipts: [exhausted, rcpt({ ...exhausted, account: OTHER_ACCOUNT })],
      fingerprintKeyId: KEY_ID,
    }).aggregates;
    const signingDay = previous.daily["2026-09-07"];
    if (!signingDay) throw Error("missing signing day");
    signingDay.key_signer = { [`${H32}|${H32}:${ACCOUNT}:us-east-1`]: 3, [`${H32B}|${H32}`]: 2 };
    const newH = "f".repeat(32);
    const out = rollAggregates({
      previous,
      date: TODAY,
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: NEW_KEY,
      rekey: new Map([[H32, newH]]),
    });
    expect(BehavioralAggregates.safeParse(out.aggregates).success).toBe(true);
    expect(out.aggregates.fingerprint_key_id).toBe(NEW_KEY);
    const day = out.aggregates.daily["2026-09-07"];
    expect(day?.principal_event).toEqual({ [`${newH}|CreateAccessKey`]: 1, [`${H32B}|CreateAccessKey`]: 1 });
    expect(day?.key_signer).toEqual({ [`${newH}|${newH}:${ACCOUNT}:us-east-1`]: 3, [`${H32B}|${newH}`]: 2 });
    // Scope keys carry no hash: the rotation leaves them as they were.
    expect(day?.write_scope).toEqual({ [`${ACCOUNT}|us-east-1`]: 1, [`${OTHER_ACCOUNT}|us-east-1`]: 1 });
    expect(day?.first_seen).toEqual({ [newH]: "2026-09-08T06:00:00Z", [H32B]: "2026-09-08T06:00:00Z" });
    expect(out.rekeyed).toBeGreaterThan(0);
    // Same key id: nothing is rewritten.
    const same = rollAggregates({
      previous,
      date: TODAY,
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
      rekey: new Map([[H32, newH]]),
    });
    expect(same.rekeyed).toBe(0);
    expect(same.aggregates.daily["2026-09-07"]).toEqual(previous.daily["2026-09-07"]);
  });

  it("an empty run still writes today's (empty) day so warm_days advances only with exhausted receipts", () => {
    const out = rollAggregates({
      previous: null,
      date: TODAY,
      events: [event()],
      receipts: [capped],
      fingerprintKeyId: KEY_ID,
    });
    expect(out.events_skipped).toBe(1);
    expect(out.aggregates.daily[TODAY]?.principal_event).toEqual({});
    expect(out.scopes_counted).toBe(0);
    expect(ACCOUNT).toBe(event().account);
  });
});

// every baseline counter rolls only authenticated calls that succeeded (no errorCode, an AWS-issued access key in
// userIdentity); failed and denied calls feed only the failure counters.
describe("learning rules and counters", () => {
  const OFFICE = "1".repeat(32);
  const ATTACKER = "2".repeat(32);
  let n = 100;
  function call(over: Partial<EventRecord>): EventRecord {
    n += 1;
    return { ...event(), tid: `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, ...over };
  }
  const noKey = (): EventRecord["principal"] => {
    const { access_key_h: _drop, ...rest } = event().principal;
    return rest;
  };
  const roll = (events: EventRecord[], date = TODAY, previous: BehavioralAggregates | null = null) =>
    rollAggregates({ previous, date, events, receipts: [exhausted], fingerprintKeyId: KEY_ID });

  it("teaches no baseline counter from a failed, denied or unauthenticated call, and counts the failures", () => {
    const denied = call({
      event_name: "GetSecretValue",
      event_source: "secretsmanager.amazonaws.com",
      read_only: true,
      error_code: "AccessDenied",
      src: { ip_class: "unknown", ip_h: H32B, net_h: ATTACKER },
      ua_class: "python_requests",
      resources: [{ type: "AWS::SecretsManager::Secret", arn_h: H32B, handle: "res-3" }],
    });
    const failedSignIn = call({
      event_source: "signin.amazonaws.com",
      event_name: "ConsoleLogin",
      src: { ip_class: "unknown", ip_h: H32B, net_h: ATTACKER },
      request: { ConsoleLogin: "Failure", LoginFailure: "bad_credentials" },
    });
    const keyless = call({
      event_name: "ListUsers",
      read_only: true,
      principal: noKey(),
      src: { ip_class: "unknown", ip_h: H32B, net_h: ATTACKER },
    });
    const out = roll([denied, failedSignIn, keyless]);
    expect(BehavioralAggregates.safeParse(out.aggregates).success).toBe(true);
    const day = out.aggregates.daily[TODAY];
    for (const counter of [
      "principal_event",
      "principal_regions",
      "principal_net",
      "principal_secret_pairs",
      "principal_family",
      "principal_ua",
      "principal_how",
      "principal_tier_use",
      "first_seen",
    ] as const) {
      expect(day?.[counter], counter).toEqual({});
    }
    expect(day?.denied).toEqual({ [`${H32}|GetSecretValue`]: 1 });
    expect(day?.login_failures).toEqual({ [`${H32B}|${ACCOUNT}`]: 1 });
    // Delivery is not behaviour: the scope's write count still sees every write that arrived.
    expect(day?.write_scope).toEqual({ [`${ACCOUNT}|us-east-1`]: 1 });
  });

  it("learns a role session's secret read for the session and for the role behind it", () => {
    const ROLE = "00112233445566778899aabbccddeeff";
    const secret = { type: "AWS::SecretsManager::Secret", arn_h: H32B, handle: "res-3" };
    const bySession = call({
      event_name: "GetSecretValue",
      event_source: "secretsmanager.amazonaws.com",
      read_only: true,
      principal: { ...event().principal, type: "AssumedRole", session_issuer_h: ROLE },
      resources: [secret],
    });
    const byUser = call({
      event_name: "GetSecretValue",
      event_source: "secretsmanager.amazonaws.com",
      read_only: true,
      resources: [secret],
    });
    const day = roll([bySession, byUser]).aggregates.daily[TODAY];
    expect(day?.principal_secret_pairs).toEqual({ [`${H32}|${H32B}`]: 2 });
    expect(day?.role_secret_pairs).toEqual({ [`${ROLE}|${H32B}`]: 1 });
  });

  it("rolls family, user agent, hour of week and tier from learned calls", () => {
    const events = [
      call({}), // iam CreateAccessKey: mint, privesc (the escalation combo)
      call({ event_name: "ListUsers", read_only: true }),
      call({ event_source: "sts.amazonaws.com", event_name: "AssumeRole", read_only: true }),
      call({ event_source: "sts.amazonaws.com", event_name: "GetSessionToken", read_only: true }),
      call({ event_source: "s3.amazonaws.com", event_name: "DeleteBucket" }),
      call({ event_source: "s3.amazonaws.com", event_name: "PutBucketPolicy" }),
      call({ event_source: "s3.amazonaws.com", event_name: "GetObject", read_only: true }),
      call({ event_name: "CreateUser" }),
      call({ event_name: "AttachUserPolicy" }),
      call({ event_source: "kms.amazonaws.com", event_name: "Sign", ua_class: "aws_sdk_js" }),
      call({ event_source: "ec2.amazonaws.com", event_name: "RunInstances", time: "2026-09-13T23:10:00Z" }),
    ];
    const day = roll(events).aggregates.daily[TODAY];
    expect(day?.principal_family).toEqual({
      [`${H32}|iam:mint`]: 1,
      [`${H32}|iam:read`]: 1,
      [`${H32}|sts:assume`]: 1,
      [`${H32}|sts:mint`]: 1,
      [`${H32}|s3:delete`]: 1,
      [`${H32}|s3:admin`]: 1,
      [`${H32}|s3:read`]: 1,
      [`${H32}|iam:admin`]: 2,
      [`${H32}|kms:write`]: 1,
      [`${H32}|ec2:write`]: 1,
    });
    expect(day?.principal_ua).toEqual({ [`${H32}|aws_cli`]: 10, [`${H32}|aws_sdk_js`]: 1 });
    // 2026-09-08 06:00Z is a Tuesday: hour 30 of a week that starts Monday 00:00 UTC; Sunday 23:10Z is hour 167.
    expect(day?.principal_how).toEqual({ [`${H32}|030`]: 10, [`${H32}|167`]: 1 });
    expect(day?.principal_tier_use).toEqual({
      [`${H32}|privesc`]: 2,
      [`${H32}|data`]: 2,
      [`${H32}|admin`]: 1,
      [`${H32}|funds`]: 1,
    });
  });

  it("rolls the cluster verb counter only from authenticated, allowed requests", () => {
    const out = rollAggregates({
      previous: null,
      date: TODAY,
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
      k8s: [
        { principal_h: H32, verb: "get", count: 5, authenticated: true, allowed: true },
        { principal_h: H32, verb: "list", count: 2, authenticated: true, allowed: true },
        { principal_h: H32, verb: "patch", count: 1, authenticated: true, allowed: true },
        { principal_h: H32, verb: "impersonate", count: 1, authenticated: true, allowed: true },
        { principal_h: H32, verb: "delete", count: 3, authenticated: true, allowed: false },
        { principal_h: H32B, verb: "get", count: 9, authenticated: false, allowed: true },
      ],
    });
    expect(BehavioralAggregates.safeParse(out.aggregates).success).toBe(true);
    expect(out.aggregates.daily[TODAY]?.k8s_principal_verb).toEqual({
      [`${H32}|read`]: 7,
      [`${H32}|write`]: 1,
      [`${H32}|escalate`]: 1,
    });
  });

  it("poisoning: failed calls from a network on the prior day do not teach it, so day D's use is still new", () => {
    const office = { ip_class: "unknown" as const, ip_h: H32B, net_h: OFFICE };
    const attacker = { ip_class: "unknown" as const, ip_h: H32B, net_h: ATTACKER };
    const dMinus1 = roll(
      [
        call({ event_name: "ListUsers", read_only: true, src: office, time: "2026-09-07T09:00:00Z" }),
        ...[1, 2, 3, 4, 5].map((i) =>
          call({
            event_name: "ListUsers",
            read_only: true,
            error_code: "AccessDenied",
            src: attacker,
            ua_class: "python_requests",
            time: `2026-09-07T1${i}:00:00Z`,
          }),
        ),
      ],
      "2026-09-07",
    );
    const learned = dMinus1.aggregates.daily["2026-09-07"];
    expect(learned?.principal_net).toEqual({ [`${H32}|${OFFICE}`]: 1 });
    expect(learned?.principal_ua).toEqual({ [`${H32}|aws_cli`]: 1 });
    expect(learned?.denied).toEqual({ [`${H32}|ListUsers`]: 5 });
    // Day D: the same principal succeeds from the attacker's network; nothing retained says it was seen there.
    const d = roll([call({ event_name: "ListUsers", read_only: true, src: attacker })], TODAY, dMinus1.aggregates);
    const before = Object.entries(d.aggregates.daily).filter(([day]) => day < TODAY);
    expect(before.some(([, agg]) => agg.principal_net[`${H32}|${ATTACKER}`] !== undefined)).toBe(false);
    expect(d.aggregates.daily[TODAY]?.principal_net).toEqual({ [`${H32}|${ATTACKER}`]: 1 });
  });

  it("re-keys the learned counters on rotation and parses days stored before them", () => {
    const previous = roll([call({})], "2026-09-07").aggregates;
    const newH = "f".repeat(32);
    const out = rollAggregates({
      previous,
      date: TODAY,
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: "89abcdef01234567",
      rekey: new Map([[H32, newH]]),
    });
    const day = out.aggregates.daily["2026-09-07"];
    expect(day?.principal_family).toEqual({ [`${newH}|iam:mint`]: 1 });
    expect(day?.principal_tier_use).toEqual({ [`${newH}|privesc`]: 1 });
    expect(day?.principal_ua).toEqual({ [`${newH}|aws_cli`]: 1 });
    expect(day?.principal_how).toEqual({ [`${newH}|030`]: 1 });
    // A day written before has none of the new counters and still parses, each as an empty map.
    const {
      principal_family: _f,
      principal_ua: _u,
      principal_how: _h,
      principal_tier_use: _t,
      k8s_principal_verb: _k,
      ...legacy
    } = previous.daily["2026-09-07"] as NonNullable<(typeof previous.daily)[string]>;
    const parsed = BehavioralAggregates.parse({ ...previous, daily: { "2026-09-07": legacy } });
    expect(parsed.daily["2026-09-07"]?.principal_family).toEqual({});
    expect(parsed.daily["2026-09-07"]?.k8s_principal_verb).toEqual({});
  });

  it("refuses a counter key outside the closed vocabularies", () => {
    const day = roll([]).aggregates.daily[TODAY];
    const bad = (field: string, key: string) =>
      BehavioralAggregates.safeParse({
        fingerprint_key_id: KEY_ID,
        warm_days: 1,
        daily: { [TODAY]: { ...day, [field]: { [key]: 1 } } },
      }).success;
    expect(bad("principal_family", `${H32}|iam:mint`)).toBe(true);
    expect(bad("principal_family", `${H32}|iam:Steal`)).toBe(false);
    expect(bad("principal_ua", `${H32}|curl/8.0`)).toBe(false);
    expect(bad("principal_how", `${H32}|168`)).toBe(false);
    expect(bad("principal_tier_use", `${H32}|root`)).toBe(false);
    expect(bad("k8s_principal_verb", `${H32}|get`)).toBe(false);
  });

  it("marks completeness per family: a family that did not drain is not complete when another is", () => {
    const fam = (family: "tamper" | "identity", ok: boolean) => ({
      family,
      status: ok ? ("OK" as const) : ("PARTIAL" as const),
      ...(ok ? {} : { reason: "PaginationIncomplete" as const }),
      names: [],
    });
    const scope = (from: string, to: string, identityOk: boolean) => ({
      account: ACCOUNT,
      region: "us-east-1",
      from,
      to,
      families: [fam("tamper", true), fam("identity", identityOk)],
    });
    const d1 = rollAggregates({
      previous: null,
      date: "2026-09-07",
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
      scopes: [scope("2026-09-06T04:45:00.000Z", "2026-09-07T05:45:00.000Z", false)],
    });
    const d2 = rollAggregates({
      previous: d1.aggregates,
      date: TODAY,
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
      scopes: [scope("2026-09-07T04:45:00.000Z", "2026-09-08T05:45:00.000Z", true)],
    });
    expect(d2.aggregates.daily["2026-09-07"]?.days_complete).toEqual({ [`${ACCOUNT}|us-east-1|tamper`]: 1 });
  });
});

describe("a role is one principal across its sessions", () => {
  const role = keyed("arn/role");
  const session = (name: string, over = {}): EventRecord =>
    ev({
      principal: {
        ...event().principal,
        type: "AssumedRole",
        arn_h: keyed(`arn/session/${name}`),
        session_issuer_h: role,
        ...over,
      },
    });

  it("names the role, except for an Identity Center session, which AWS names after the person", () => {
    expect(baselinePrincipal(session("a"))).toBe(role);
    expect(baselinePrincipal(session("b"))).toBe(role);
    expect(baselinePrincipal(session("ana", { sso: true }))).toBe(keyed("arn/session/ana"));
    expect(baselinePrincipal(session("a", { session_issuer_h: undefined }))).toBe(keyed("arn/session/a"));
    expect(baselinePrincipal(session("u", { type: "IAMUser" }))).toBe(keyed("arn/session/u"));
  });

  it("reads days stored under a session's name as the role's, never counting a call twice", () => {
    const a = keyed("arn/session/a");
    const b = keyed("arn/session/b");
    const other = keyed("arn/session/other");
    const { aggregates } = rollAggregates({
      previous: null,
      date: TODAY,
      events: [],
      receipts: [exhausted],
      fingerprintKeyId: KEY_ID,
    });
    const day = aggregates.daily[TODAY];
    if (day === undefined) throw new Error("missing day");
    day.principal_net = { [`${a}|${H32}`]: 2, [`${b}|${H32}`]: 3, [`${role}|${H32}`]: 5, [`${other}|${H32}`]: 7 };
    day.key_signer = { [`${H32B}|${a}:${ACCOUNT}:us-east-1`]: 4 };
    day.first_seen = { [a]: "2026-09-02T00:00:00.000Z", [b]: "2026-09-01T00:00:00.000Z" };
    const before = structuredClone(aggregates);
    const read = roleHistory(aggregates, [session("a"), session("b")])?.daily[TODAY];
    expect(read?.principal_net).toEqual({ [`${role}|${H32}`]: 5, [`${other}|${H32}`]: 7 });
    expect(read?.key_signer).toEqual({ [`${H32B}|${role}:${ACCOUNT}:us-east-1`]: 4 });
    expect(read?.first_seen).toEqual({ [role]: "2026-09-01T00:00:00.000Z" });
    expect(aggregates).toEqual(before);
    expect(roleHistory(null, [session("a")])).toBeNull();
  });
});
