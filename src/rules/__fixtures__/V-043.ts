// V-043 scenarios: a stolen key off its owner's routine, a volume spike, and a routine day — and the
// fixtures/rules/V-043/* files tools/gen-rule-fixtures.ts writes from V043_FIXTURES. The history is rolled by the real
// roll (diff/aggregates.ts), so the counters are what the learn step would have written. Ids are 123456789012-style.
import { rollAggregates } from "../../diff/aggregates.js";
import type { BehavioralAggregates, EventRecord, KeyedHash } from "../../model/index.js";
import { emptyDailyAggregate, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import {
  ACCOUNT,
  regionalInput as baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  REGION,
  REGION2,
  receipt,
} from "./estate.js";
import type { NamedFixture } from "./V-017a.js";

const h = (s: string): KeyedHash => sha256Hex(s).slice(0, 32);
export const ALICE_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/alice`);
export const ALICE_KEY: KeyedHash = h("AKIAEXAMPLEALICE0043");
export const BOB_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/bob`);
export const BOB_KEY: KeyedHash = h("AKIAEXAMPLEBOB000043");
export const CAROL_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/carol`);
export const CAROL_KEY: KeyedHash = h("AKIAEXAMPLECAROL0043");
const KEY_ID = "0123456789abcdef";
const DAY_MS = 86_400_000;
export const HISTORY_DAYS = 14;
const FAMILIES = ["write_sample"] as const;

const dayBefore = (n: number): string => new Date(Date.parse(NOW) - n * DAY_MS).toISOString().slice(0, 10);
const at = (day: string, hh: number, mm = 0): string =>
  `${day}T${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:00.000Z`;

const call = (o: EventOpts): EventRecord => event({ ua_class: "aws_cli", region: REGION, read_only: true, ...o });
const alice = (o: EventOpts): EventRecord =>
  call({ principal_h: ALICE_H, access_key_h: ALICE_KEY, name: "ListBuckets", source: "s3.amazonaws.com", ...o });
const bob = (o: EventOpts): EventRecord =>
  call({ principal_h: BOB_H, access_key_h: BOB_KEY, name: "ListBuckets", source: "s3.amazonaws.com", ...o });

// The regions this estate watches; each retained day is complete in both, as a second read would have found it.
export const REGIONS = [REGION, REGION2] as const;

// Two weeks of routine: alice lists buckets at 05:00 UTC from us-east-1 with the CLI; bob makes ten calls at 03:00.
// Carol appeared three days ago. Someone holding alice's key was refused every day from another client: refused calls
// teach nothing, so none of it is in the baseline.
export function historyAggregates(): BehavioralAggregates {
  let aggregates: BehavioralAggregates | null = null;
  for (let i = HISTORY_DAYS; i >= 1; i--) {
    const day = dayBefore(i);
    const events: EventRecord[] = [
      alice({ time: at(day, 5) }),
      alice({ time: at(day, 5, 30) }),
      ...Array.from({ length: 10 }, (_, k) => bob({ time: at(day, 3, k) })),
      alice({
        time: at(day, 4),
        name: "CreateAccessKey",
        source: "iam.amazonaws.com",
        read_only: false,
        ua_class: "python_requests",
        error_code: "AccessDenied",
      }),
      ...(i <= 3
        ? [
            call({
              principal_h: CAROL_H,
              access_key_h: CAROL_KEY,
              name: "ListUsers",
              source: "iam.amazonaws.com",
              time: at(day, 5),
            }),
          ]
        : []),
    ];
    aggregates = rollAggregates({
      previous: aggregates,
      date: day,
      events,
      receipts: REGIONS.map((region) => receipt("cloudtrail-events", { region })),
      fingerprintKeyId: KEY_ID,
    }).aggregates;
    const d = aggregates.daily[day];
    if (d === undefined) throw new Error("the roll wrote no day");
    for (const region of REGIONS) {
      for (const f of FAMILIES) {
        d.drained[`${ACCOUNT}|${region}|${f}`] = 1;
        d.days_complete[`${ACCOUNT}|${region}|${f}`] = 1;
      }
    }
  }
  if (aggregates === null) throw new Error("no history");
  return aggregates;
}

export function destinationHistory(history: BehavioralAggregates): BehavioralAggregates {
  const daily: BehavioralAggregates["daily"] = {};
  for (const [date, day] of Object.entries(history.daily)) {
    const quiet = emptyDailyAggregate();
    for (const field of ["days_complete", "drained"] as const) {
      for (const key of Object.keys(day[field])) if (key.startsWith(`${ACCOUNT}|${REGION2}|`)) quiet[field][key] = 1;
    }
    daily[date] = quiet;
  }
  return { ...history, daily };
}

function estate(events: EventRecord[], aggregates: BehavioralAggregates | null = historyAggregates()): RuleCtxInput {
  return baseInput({
    receipts: [...healthyReceipts(), receipt("cloudtrail-events", { region: REGION2 })],
    regions_by_account: { [ACCOUNT]: [...REGIONS] },
    aggregates,
    ...(aggregates ? { scoped_history: { [`${ACCOUNT}|${REGION2}`]: destinationHistory(aggregates) } } : {}),
    events,
  });
}

const today = NOW.slice(0, 10);

// Today, 04:00 to 04:40 UTC: alice's key mints a key with a Python client, then lists buckets in another region; bob
// makes eighty calls at his usual hour.
export function stolenKeyEvents(): EventRecord[] {
  return [
    alice({
      time: at(today, 4),
      name: "CreateAccessKey",
      source: "iam.amazonaws.com",
      read_only: false,
      ua_class: "python_requests",
    }),
    alice({ time: at(today, 4, 40), region: REGION2, ua_class: "python_requests" }),
    ...Array.from({ length: 80 }, (_, k) => bob({ time: at(today, 3, Math.floor(k / 2)) })),
  ];
}

// A routine day: alice at 05:00 with the CLI in us-east-1, bob's ten calls, and the stranger's refused call.
export function routineEvents(): EventRecord[] {
  return [
    alice({ time: at(today, 5) }),
    ...Array.from({ length: 10 }, (_, k) => bob({ time: at(today, 3, k) })),
    alice({
      time: at(today, 4),
      name: "CreateAccessKey",
      source: "iam.amazonaws.com",
      read_only: false,
      ua_class: "python_requests",
      error_code: "AccessDenied",
    }),
  ];
}

// Carol, first seen three days ago and so still learning by the calendar, tries something new.
export function learningEvents(): EventRecord[] {
  return [
    call({
      principal_h: CAROL_H,
      access_key_h: CAROL_KEY,
      name: "CreateUser",
      source: "iam.amazonaws.com",
      read_only: false,
      ua_class: "terraform",
      time: at(today, 1),
    }),
  ];
}

export function stolenKeyEstate(): RuleCtxInput {
  return estate(stolenKeyEvents());
}

// ---- the enumeration burst: an install with no history ----

export const DAVE_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/dave`);
export const DAVE_KEY: KeyedHash = h("AKIAEXAMPLEDAVE00043");
// The install's own read role, and one of its run sessions.
export const SELF_ROLE_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`);
export const SELF_SESSION_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Hub-ReadOnly/run`);

// Fifteen IAM listings an enumeration tool makes, in the order it makes them.
export const BURST_NAMES = [
  "GetAccountAuthorizationDetails",
  "ListUsers",
  "ListRoles",
  "ListPolicies",
  "ListGroups",
  "ListAttachedUserPolicies",
  "ListAttachedRolePolicies",
  "ListUserPolicies",
  "ListRolePolicies",
  "ListGroupsForUser",
  "ListAccessKeys",
  "ListMFADevices",
  "ListInstanceProfiles",
  "GetAccountSummary",
  "ListAccountAliases",
] as const;

// One call of each name, `gapSeconds` apart from 04:00 today, by dave with the CLI unless the options say otherwise.
export function burstEvents(names: readonly string[] = BURST_NAMES, gapSeconds = 20, o: EventOpts = {}): EventRecord[] {
  const start = Date.parse(at(today, 4));
  return names.map((name, i) =>
    call({
      principal_h: DAVE_H,
      access_key_h: DAVE_KEY,
      source: "iam.amazonaws.com",
      name,
      time: new Date(start + i * gapSeconds * 1000).toISOString(),
      ...o,
    }),
  );
}

// The same estate with no history at all, the install's own role named, and the given events.
export function dayZeroEstate(events: EventRecord[]): RuleCtxInput {
  return { ...estate(events, null), run: { ...baseInput().run, self_principals_h: [SELF_ROLE_H] } };
}

export function routineEstate(): RuleCtxInput {
  return estate(routineEvents());
}

export const V043_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-043/pos/stolen-key-off-routine.json",
    fixture: {
      name: "a key used off its owner's routine in four ways within an hour, and a volume spike",
      rule_id: "V-043",
      kind: "positive",
      input: stolenKeyEstate(),
      expect: {
        findings: 7,
        severities: {
          "check=NEW_API_FAMILY": "low",
          "check=NEW_REGION": "low",
          "check=NEW_UA_CLASS": "low",
          "check=NEW_HOUR": "low",
          "check=FIRST_PRIVILEGED_USE": "medium",
          "check=VOLUME_SPIKE": "low",
          "check=COMPOSITE": "high",
        },
        facts: [
          { check: "NEW_API_FAMILY", value: "iam:mint", principal_h: ALICE_H },
          { check: "NEW_REGION", value: REGION2 },
          { check: "NEW_UA_CLASS", value: "python_requests", events: 1 },
          { check: "NEW_HOUR", value: "028", events: 1 },
          { check: "FIRST_PRIVILEGED_USE", value: "privesc", young: false },
          { check: "VOLUME_SPIKE", calls: 80, principal_h: BOB_H },
          { check: "COMPOSITE", checks: 5, principal_h: ALICE_H },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-043/neg/routine-day.json",
    fixture: {
      name: "a routine day and a refused call raise nothing",
      rule_id: "V-043",
      kind: "negative",
      input: routineEstate(),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-043/empty/events-receipt-failed.json",
    fixture: {
      name: "the events collector failed: nothing is called routine",
      rule_id: "V-043",
      kind: "empty",
      input: baseInput({
        receipts: healthyReceipts().map((r) =>
          r.collector === "cloudtrail-events" ? receipt("cloudtrail-events", { status: "FAILED" }) : r,
        ),
        aggregates: historyAggregates(),
        events: stolenKeyEvents(),
      }),
      expect: { unobserved: true, findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-043/pos/iam-enumeration-burst.json",
    fixture: {
      name: "fifteen distinct IAM listings by one principal within five minutes, on an install with no history",
      rule_id: "V-043",
      kind: "positive",
      input: dayZeroEstate(burstEvents()),
      expect: {
        findings: 1,
        severities: { "check=ENUMERATION_BURST": "medium" },
        facts: [{ check: "ENUMERATION_BURST", principal_h: DAVE_H, distinct_names: 15, events: 15 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-043/neg/listings-by-console-own-role-and-one-call.json",
    fixture: {
      name: "a console session, the install's own role and a single ListRoles raise no burst",
      rule_id: "V-043",
      kind: "negative",
      input: dayZeroEstate([
        ...burstEvents(BURST_NAMES, 20, { ua_class: "console" }).map((e) => ({
          ...e,
          conn: { vpce: false, key: "temporary" as const, console: true },
        })),
        ...burstEvents(BURST_NAMES, 20, {
          principal_h: SELF_SESSION_H,
          type: "AssumedRole",
          session_issuer_h: SELF_ROLE_H,
        }),
        ...burstEvents(["ListRoles"], 20, { principal_h: CAROL_H, access_key_h: CAROL_KEY }),
      ]),
      expect: { findings: 0 },
    },
  },
];
