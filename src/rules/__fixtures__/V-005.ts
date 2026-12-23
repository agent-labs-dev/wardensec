import type { z } from "zod";
import type { BehavioralAggregates, EventRecord, KeyedHash } from "../../model/index.js";
import { emptyDailyAggregate } from "../../model/index.js";
import { TITLES } from "../crypto/V-005.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, baseInput, type EventOpts, event, healthyReceipts, NOW, REGION, receipt } from "./estate.js";
import { keyArn, SECP256K1, signingKeyRecord } from "./privilege.js";
import { h } from "./V-010.js";

// V-005 scenarios for src/rules/crypto/V-005.test.ts and the generated fixtures/rules/V-005/* files. Events are shaped
// as normalise/events.ts emits them (the key a KMS call names is a resource keyed by its ARN); the funds key's record
// is the collector's, so the rule joins it by the same keyed id; the baseline is a set of daily aggregates on which the
// sign family drained.
export const RULE_ID = "V-005";
export const FUNDS_KEY = "1111aaaa-0000-4000-8000-000000000001";
export const PLAIN_KEY = "2222bbbb-0000-4000-8000-000000000002";
export const FUNDS_KEY_H = h(keyArn(FUNDS_KEY));
export const PLAIN_KEY_H = h(keyArn(PLAIN_KEY));
export const SIGNER_H = h("arn:hot-signer");
export const STOLEN_H = h("arn:stolen-ci-key");
export const OUTSIDER_H = h("arn:outsider");
export const node = (n: number): KeyedHash => h(`arn:signer-node-${n}`);
const NOW_MS = Date.parse(NOW);
const DAY_MS = 86_400_000;
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();
const dayBefore = (n: number): string => new Date(NOW_MS - n * DAY_MS).toISOString().slice(0, 10);

export function kms(name: string, keyH: KeyedHash, opts: EventOpts = {}): EventRecord {
  const e = event({
    time: minutesAgo(30),
    source: "kms.amazonaws.com",
    name,
    principal_h: STOLEN_H,
    type: "AssumedRole",
    ip_class: "unknown",
    read_only: true,
    ...opts,
  });
  return { ...e, resources: [{ type: "AWS::KMS::Key", arn_h: keyH, handle: "res-9" }] };
}

// `n` calls a minute apart ending `endMinutes` before now.
export function burst(n: number, endMinutes: number, make: (i: number, time: string) => EventRecord): EventRecord[] {
  return Array.from({ length: n }, (_, i) => make(i, minutesAgo(endMinutes + n - 1 - i)));
}

// `days` retained days before today with the sign family drained; the hot signer signs with the funds key about ten
// times a day (nine to eleven, so the spread is not zero).
export function warmSigners(days: number): BehavioralAggregates {
  const daily: BehavioralAggregates["daily"] = {};
  for (let i = days; i >= 1; i--) {
    const day = emptyDailyAggregate();
    day.drained[`${ACCOUNT}|${REGION}|sign`] = 1;
    day.principal_event[`${SIGNER_H}|Sign`] = 9 + (i % 3);
    day.key_signer[`${FUNDS_KEY_H}|${SIGNER_H}:${ACCOUNT}:${REGION}`] = 9 + (i % 3);
    daily[dayBefore(i)] = day;
  }
  return { fingerprint_key_id: "0123456789abcdef", warm_days: days, daily };
}

const keys = () => [
  signingKeyRecord(FUNDS_KEY, { spec: SECP256K1 }),
  signingKeyRecord(PLAIN_KEY, { spec: "RSA_2048" }),
];

export function takeoverEstate() {
  return {
    aggregates: warmSigners(10),
    evidence: keys(),
    events: [
      // The signer's own volume, in its usual range: silent.
      ...burst(3, 200, (_, time) => kms("Sign", FUNDS_KEY_H, { time, principal_h: SIGNER_H })),
      // A CI key signs with the funds key for the first time.
      kms("Sign", FUNDS_KEY_H),
      // Three nodes take turns at the plain key within an hour, two of them new to it.
      ...burst(15, 90, (i, time) => kms("Sign", PLAIN_KEY_H, { time, principal_h: node(i % 3), type: "IAMUser" })),
      // The signer's own busiest hour, far past its ten a day.
      ...burst(40, 60, (_, time) => kms("Sign", FUNDS_KEY_H, { time, principal_h: SIGNER_H })),
    ],
  };
}

export function probeEstate() {
  return {
    aggregates: warmSigners(10),
    evidence: keys(),
    events: [
      // Twenty-one refused signs and decrypts by an outside principal.
      ...burst(21, 50, (i, time) =>
        kms(i % 2 === 0 ? "Sign" : "Decrypt", FUNDS_KEY_H, {
          time,
          principal_h: OUTSIDER_H,
          in_org: false,
          error_code: "AccessDenied",
        }),
      ),
      // Public keys of eleven different keys in an hour.
      ...burst(11, 20, (i, time) => kms("GetPublicKey", h(`key-${i}`), { time })),
    ],
  };
}

export function learningEstate() {
  return {
    // Two days of history: below WARM_DAYS, so the behavioural finding is LEARNING.
    aggregates: warmSigners(2),
    evidence: keys(),
    events: [kms("Sign", PLAIN_KEY_H, { principal_h: STOLEN_H })],
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v005Fixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-005/pos/new-signer-split-and-spike.json",
      fixture: {
        name: "a new signer on the funds key, an even split across three nodes, and the signer's own volume spike",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(takeoverEstate()),
        expect: {
          findings: 6,
          severities: {
            [`principal_h=${STOLEN_H}`]: "critical",
            "code=SIGN_SPLIT": "high",
            "code=SIGN_VOLUME_SPIKE": "critical",
          },
          titles: [TITLES.SIGN_PAIR_NEW, TITLES.SIGN_SPLIT, TITLES.SIGN_VOLUME_SPIKE],
          facts: [
            { code: "SIGN_PAIR_NEW", principal_h: STOLEN_H, calls: 1, keys: 1, funds_key: true },
            { code: "SIGN_SPLIT", calls: 15, principals: 3, new_principals: 3, funds_key: false },
            { code: "SIGN_VOLUME_SPIKE", principal_h: SIGNER_H, calls: 40, funds_key: true },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-005/pos/refusals-and-key-enumeration.json",
      fixture: {
        name: "twenty-one refused calls by an outside principal and public keys read across eleven keys",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(probeEstate()),
        expect: {
          findings: 2,
          severities: { "code=SIGN_REFUSED_BURST": "critical", "code=KEY_ENUMERATION": "high" },
          titles: [TITLES.SIGN_REFUSED_BURST, TITLES.KEY_ENUMERATION],
          facts: [
            { code: "SIGN_REFUSED_BURST", calls: 21, denied: 21, outside_org: true },
            { code: "KEY_ENUMERATION", calls: 11, keys: 11 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-005/pos/new-signer-learning.json",
      fixture: {
        name: "a first signature with a key by a new principal, on two days of history, is LEARNING",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(learningEstate()),
        expect: {
          findings: 1,
          titles: [TITLES.SIGN_PAIR_NEW],
          facts: [{ code: "SIGN_PAIR_NEW", baseline_days: 2, learning: true, funds_key: false }],
        },
      },
    },
    {
      path: "fixtures/rules/V-005/neg/known-signers-services-and-low-volume.json",
      fixture: {
        name: "the known signer in its usual range, a service's own calls and a few refusals are silent",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          aggregates: warmSigners(10),
          evidence: keys(),
          events: [
            ...burst(12, 120, (_, time) => kms("Sign", FUNDS_KEY_H, { time, principal_h: SIGNER_H })),
            ...burst(30, 60, (_, time) =>
              kms("Sign", PLAIN_KEY_H, { time, type: "AWSService", principal_h: h("svc") }),
            ),
            ...burst(30, 60, (_, time) =>
              kms("Sign", PLAIN_KEY_H, { time, principal_h: SIGNER_H, invoked_by: "lambda.amazonaws.com" }),
            ),
            ...burst(10, 30, (_, time) => kms("Sign", FUNDS_KEY_H, { time, error_code: "AccessDenied" })),
            ...burst(10, 20, (i, time) => kms("GetPublicKey", h(`key-${i}`), { time })),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-005/empty/events-receipt-failed.json",
      fixture: {
        name: "the events collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          ...takeoverEstate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
            receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
