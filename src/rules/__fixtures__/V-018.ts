import type { z } from "zod";
import type { BehavioralAggregates, EventRecord, KeyedHash } from "../../model/index.js";
import { emptyDailyAggregate, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-018.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  regionalInput as baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  REGION,
  receipt,
} from "./estate.js";

// V-018 scenarios for src/rules/core/V-018.test.ts and the generated fixtures/rules/V-018/* files. Events are shaped as
// normalise/events.ts emits them (a secret read names its secret as a resource, `withDecryption` a boolean); every
// principal and secret is a keyed hash derived from a label; the baseline is a set of daily aggregates on which the
// event families drained.
export const RULE_ID = "V-018";
const h = (label: string): KeyedHash => sha256Hex(label).slice(0, 32);
export const APP_H = h("arn:app-reader");
export const STOLEN_H = h("arn:stolen-ci-key");
export const OUTSIDER_H = h("arn:outsider");
export const LISTER_H = h("arn:inventory-job");
export const KNOWN_SECRET_H = h("secret:db-credentials");
export const secretH = (n: number): KeyedHash => h(`secret:${n}`);
const NOW_MS = Date.parse(NOW);
const DAY_MS = 86_400_000;
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();
const dayBefore = (n: number): string => new Date(NOW_MS - n * DAY_MS).toISOString().slice(0, 10);

export function call(source: string, name: string, opts: EventOpts = {}): EventRecord {
  return event({
    time: minutesAgo(60),
    source: `${source}.amazonaws.com`,
    name,
    principal_h: STOLEN_H,
    access_key_h: opts.principal_h ?? STOLEN_H,
    type: "AssumedRole",
    ip_class: "unknown",
    read_only: true,
    ...opts,
  });
}

// `n` calls a minute apart ending `endMinutes` before now, each built by `make(i)`.
export function burst(n: number, endMinutes: number, make: (i: number, time: string) => EventRecord): EventRecord[] {
  return Array.from({ length: n }, (_, i) => make(i, minutesAgo(endMinutes + n - 1 - i)));
}

// `days` retained days before today with the three families drained in the account; the app reads its one secret
// every day, the inventory job lists, and the app decrypts 30 times a day.
export function warmStores(days: number): BehavioralAggregates {
  const daily: BehavioralAggregates["daily"] = {};
  for (let i = days; i >= 1; i--) {
    const day = emptyDailyAggregate();
    for (const f of ["ember_probe", "secret_recon", "sign"]) day.drained[`${ACCOUNT}|${REGION}|${f}`] = 1;
    day.principal_event[`${APP_H}|GetSecretValue`] = 4;
    day.principal_event[`${APP_H}|Decrypt`] = 30;
    day.principal_event[`${LISTER_H}|ListSecrets`] = 3;
    day.principal_event[`${LISTER_H}|GetParametersByPath`] = 2;
    day.principal_secret_pairs[`${APP_H}|${KNOWN_SECRET_H}`] = 4;
    daily[dayBefore(i)] = day;
  }
  return { fingerprint_key_id: "0123456789abcdef", warm_days: days, daily };
}

export function sweepEstate(): { events: EventRecord[]; aggregates: BehavioralAggregates } {
  return {
    aggregates: warmStores(10),
    events: [
      // A CI key walks into the secret store and is refused twelve times in ten minutes.
      ...burst(12, 50, (_, time) =>
        call("secretsmanager", "GetSecretValue", { time, error_code: "AccessDenied", resource_h: secretH(99) }),
      ),
      // An outside principal reads six secrets it never read, all in an hour.
      ...burst(6, 30, (i, time) =>
        call("secretsmanager", "GetSecretValue", {
          time,
          principal_h: OUTSIDER_H,
          in_org: false,
          principal_account: "999988887777",
          resource_h: secretH(i),
        }),
      ),
      // The app's own secret, every day: known, and a handful of refusals is not a sweep.
      call("secretsmanager", "GetSecretValue", { principal_h: APP_H, resource_h: KNOWN_SECRET_H }),
      call("secretsmanager", "GetSecretValue", { principal_h: APP_H, error_code: "AccessDenied" }),
    ],
  };
}

export function harvestEstate(): { events: EventRecord[]; aggregates: BehavioralAggregates } {
  return {
    aggregates: warmStores(10),
    events: [
      // The stolen key lists the secret and parameter stores, walks a path with decryption, and reads instance data.
      ...burst(6, 40, (_, time) => call("secretsmanager", "ListSecrets", { time })),
      call("ssm", "GetParametersByPath", { request: { withDecryption: true } }),
      ...burst(5, 20, (_, time) => call("ec2", "GetPasswordData", { time })),
      // The inventory job has listed and walked paths for weeks.
      ...burst(6, 40, (_, time) => call("secretsmanager", "ListSecrets", { time, principal_h: LISTER_H })),
      call("ssm", "GetParametersByPath", { principal_h: LISTER_H, request: { withDecryption: true } }),
    ],
  };
}

export function learningEstate(): { events: EventRecord[]; aggregates: BehavioralAggregates } {
  return {
    // Two days of history: below WARM_DAYS, so the behavioural finding is LEARNING.
    aggregates: warmStores(2),
    events: [
      call("ssm", "GetParametersByPath", { request: { withDecryption: true } }),
      // Without decryption, a path read is the ordinary configuration load.
      call("ssm", "GetParametersByPath", { request: { withDecryption: false } }),
    ],
  };
}

// An install with no history: a principal reads twelve different secrets within four minutes, a rotation job reads one
// secret thirty times, and the install's own secret reader reads twelve.
export const INSTALL_READER_H = h("arn:wardensec-secrets-reader");
export function burstEstate(): Pick<RuleCtxInput, "events" | "run"> {
  const at = (i: number) => new Date(Date.parse(minutesAgo(10)) - i * 20_000).toISOString();
  return {
    run: { run_id: "01J9Q0AAAAAAAAAAAAAAAAAAAA", hub_account: ACCOUNT, self_secret_reader_h: INSTALL_READER_H },
    events: [
      ...Array.from({ length: 12 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", { time: at(i), resource_h: secretH(i) }),
      ),
      ...Array.from({ length: 30 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", { time: at(i), principal_h: APP_H, resource_h: KNOWN_SECRET_H }),
      ),
      ...Array.from({ length: 12 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", {
          time: at(i),
          principal_h: h("arn:wardensec-secrets-reader/session"),
          session_issuer_h: INSTALL_READER_H,
          resource_h: secretH(50 + i),
        }),
      ),
    ],
  };
}

// An upgraded install: alpha.2's aggregates keyed what a role's sessions read by the role's ARN only. A task role's
// new session (it now carries the immutable role ID) reads its twelve usual secrets at a deploy, inside four minutes.
export const TASK_ROLE_H = h("arn:task-execution-role");
export function upgradedRoleReaderEstate(): { events: EventRecord[]; aggregates: BehavioralAggregates } {
  const aggregates = warmStores(10);
  for (const day of Object.values(aggregates.daily))
    for (let i = 0; i < 12; i++) day.role_secret_pairs[`${TASK_ROLE_H}|${secretH(300 + i)}`] = 1;
  const at = (i: number) => new Date(Date.parse(minutesAgo(10)) - i * 20_000).toISOString();
  return {
    aggregates,
    events: Array.from({ length: 12 }, (_, i) =>
      call("secretsmanager", "GetSecretValue", {
        time: at(i),
        principal_h: h("arn:task-execution-role/deploy-session"),
        session_issuer_h: TASK_ROLE_H,
        resource_h: secretH(300 + i),
        request: { role_instance_h: h("role-id:task-execution-role") },
      }),
    ),
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v018Fixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-018/pos/refused-reads-and-secret-sweep.json",
      fixture: {
        name: "a key refused twelve times and an outside principal reading six new secrets in an hour",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(sweepEstate()),
        expect: {
          findings: 2,
          severities: { "code=SECRET_READS_REFUSED": "high", "code=SECRET_SWEEP_NEW": "critical" },
          titles: [TITLES.SECRET_READS_REFUSED, TITLES.SECRET_SWEEP_NEW],
          facts: [
            { code: "SECRET_READS_REFUSED", calls: 12, denied: 12 },
            { code: "SECRET_SWEEP_NEW", calls: 6, distinct: 6, outside_org: true, baseline_days: 10, learning: false },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-018/pos/listing-path-and-harvest.json",
      fixture: {
        name: "a principal that never listed lists the stores, walks a path with decryption and reads instance data",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(harvestEstate()),
        expect: {
          findings: 3,
          titles: [TITLES.STORE_LISTING_NEW, TITLES.PARAMETER_PATH_DECRYPT, TITLES.INSTANCE_SECRET_HARVEST],
          facts: [
            { code: "STORE_LISTING_NEW", calls: 6, baseline_days: 10 },
            { code: "PARAMETER_PATH_DECRYPT", calls: 1, learning: false },
            { code: "INSTANCE_SECRET_HARVEST", calls: 5 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-018/pos/path-decrypt-learning.json",
      fixture: {
        name: "a path read with decryption, on two days of history, is LEARNING",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(learningEstate()),
        expect: {
          findings: 1,
          titles: [TITLES.PARAMETER_PATH_DECRYPT],
          facts: [{ code: "PARAMETER_PATH_DECRYPT", calls: 1, baseline_days: 2, learning: true }],
        },
      },
    },
    {
      path: "fixtures/rules/V-018/neg/known-readers-services-and-low-volume.json",
      fixture: {
        name: "known readers, a service's own reads, a few refusals and a single listing are silent",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          aggregates: warmStores(10),
          events: [
            call("secretsmanager", "GetSecretValue", { principal_h: APP_H, resource_h: KNOWN_SECRET_H }),
            ...burst(6, 40, (_, time) => call("secretsmanager", "ListSecrets", { time, principal_h: LISTER_H })),
            call("ssm", "GetParametersByPath", { principal_h: LISTER_H, request: { withDecryption: true } }),
            ...burst(30, 120, (i, time) =>
              call("secretsmanager", "GetSecretValue", {
                time,
                type: "AWSService",
                principal_h: h("backup"),
                resource_h: secretH(i),
              }),
            ),
            ...burst(4, 30, (_, time) =>
              call("secretsmanager", "GetSecretValue", { time, error_code: "AccessDenied" }),
            ),
            call("secretsmanager", "ListSecrets"),
            call("ec2", "GetPasswordData"),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-018/empty/events-receipt-failed.json",
      fixture: {
        name: "the events collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          aggregates: warmStores(10),
          events: burst(12, 50, (_, time) =>
            call("secretsmanager", "GetSecretValue", { time, error_code: "AccessDenied", resource_h: secretH(99) }),
          ),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
            receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
    {
      path: "fixtures/rules/V-018/pos/day-zero-secret-burst.json",
      fixture: {
        name: "with no history, twelve secrets read in four minutes by one principal; a rotation job and the install are not",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(burstEstate()),
        expect: {
          findings: 2,
          titles: [TITLES.SECRET_SWEEP_NEW, TITLES.SECRET_BURST],
          facts: [
            { code: "SECRET_BURST", principal_h: STOLEN_H, calls: 12, distinct: 12, window_minutes: 5 },
            { code: "SECRET_SWEEP_NEW", principal_h: STOLEN_H, learning: true },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-018/neg/role-reads-its-usual-secrets.json",
      fixture: {
        name: "a task role's new session reads the twelve secrets its role read on earlier days: no burst, no sweep",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput(upgradedRoleReaderEstate()),
        expect: { findings: 0 },
      },
    },
  ];
}
