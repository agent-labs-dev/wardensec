import type { z } from "zod";
import type { EventRecord, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-044.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, type EventOpts, event, healthyReceipts, NOW, RUN_ID, receipt } from "./estate.js";

// V-044 scenario builders and the fixtures/rules/V-044/* files they generate (tools/gen-rule-fixtures.ts). The planted
// text itself never appears: the normaliser keeps only the field paths (EventRecord.bait) and the field policy only a
// fingerprint, and these builders hold exactly that.
export const RULE_ID = "V-044";
const h = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);

export const WRITER_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/ci-tagger`);
export const OUTSIDER_H: KeyedHash = h("arn:aws:iam::999999999999:user/visitor");
export const WRITER_KEY_H: KeyedHash = h("AKIAEXAMPLE0000000044");
export const ROLE_ID_H: KeyedHash = h("AROAEXAMPLE0000000044");
export const ROLE_HANDLE = "res-4401";
const BAIT_HMAC: KeyedHash = h("bait|fingerprint");

const minutes = (n: number): string => new Date(Date.parse(NOW) - n * 60_000).toISOString();
export const T_MINUS = minutes;

// A bait-carrying event: the field paths only, as normaliseCloudTrailRecord keeps them.
export function baitEvent(
  opts: EventOpts,
  bait: string[],
  resource?: { type: string; arn_h: KeyedHash; handle: string },
): EventRecord {
  const e = event(opts);
  return {
    ...e,
    bait: [...bait].sort(),
    ...(resource === undefined
      ? {}
      : { resources: [{ type: resource.type, arn_h: resource.arn_h, handle: resource.handle }] }),
  };
}

// A record whose field the field policy fingerprinted as instruction bait (the text is never kept).
export function baitRecord(o: {
  kind: "iam.role";
  stableId: string;
  idH: KeyedHash;
  handle: string;
  type: string;
  assetClass: EvidenceRecord["asset_class"];
  baitPath?: string;
}): EvidenceRecord {
  const material: Record<string, JsonValue> = { Arn_h: h(`arn|${o.stableId}`) };
  const fingerprints =
    o.baitPath === undefined ? {} : { [o.baitPath]: { detector: "instruction_bait" as const, hmac: BAIT_HMAC } };
  const region = "global";
  return {
    eid: eidFor(o.kind, ACCOUNT, region, o.stableId),
    ahash: ahashOf(material, fingerprints),
    vhash: sha256Hex(`v|${o.stableId}`),
    kind: o.kind,
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${o.stableId}`),
      request: {},
    },
    resource: { type: o.type, stable_id_h: o.idH, handle: o.handle },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints,
    asset_class: o.assetClass,
    collector_run_id: RUN_ID,
  };
}

const ROLE_RESOURCE = { type: "AWS::IAM::Role", arn_h: h("arn:aws:iam::role/app"), handle: ROLE_HANDLE };

// A principal of the estate, with its access key, writes planted text into a role's tags and a parameter's
// description; the role now carries the fingerprint and the write that put it there is in the window.
export function writtenEstate(): Pick<RuleCtxInput, "events" | "evidence"> {
  const by: EventOpts = { principal_h: WRITER_H, access_key_h: WRITER_KEY_H };
  return {
    events: [
      baitEvent({ ...by, name: "TagRole", time: T_MINUS(50) }, ["requestParameters.tags"], ROLE_RESOURCE),
      baitEvent({ ...by, name: "PutParameter", source: "ssm.amazonaws.com", time: T_MINUS(40) }, [
        "requestParameters.description",
      ]),
    ],
    evidence: [
      baitRecord({
        kind: "iam.role",
        stableId: "AROAEXAMPLE0000000044",
        idH: ROLE_ID_H,
        handle: ROLE_HANDLE,
        type: "AWS::IAM::Role",
        assetClass: "identity",
        baitPath: "material.Tags[0].Value",
      }),
    ],
  };
}

// Refused, outside and failed-sign-in calls that carried bait, on one day: one info row with a count.
export function attemptedEstate(): Pick<RuleCtxInput, "events"> {
  return {
    events: [
      baitEvent({ principal_h: WRITER_H, name: "TagRole", error_code: "AccessDenied", time: T_MINUS(30) }, [
        "requestParameters.tags",
      ]),
      baitEvent(
        {
          principal_h: OUTSIDER_H,
          name: "TagUser",
          in_org: false,
          principal_account: "999999999999",
          time: T_MINUS(20),
        },
        ["userAgent"],
      ),
      baitEvent(
        {
          principal_h: WRITER_H,
          name: "ConsoleLogin",
          source: "signin.amazonaws.com",
          request: { ConsoleLogin: "Failure" },
          time: T_MINUS(10),
        },
        ["userIdentity.userName"],
      ),
    ],
  };
}

// Everyday writes and records with nothing planted, and a successful read whose user agent carried bait: a read
// writes nothing a reviewer reads, and a caller of the estate making it is not an attempt either.
export function quietEstate(): Pick<RuleCtxInput, "events" | "evidence"> {
  return {
    events: [
      event({ principal_h: WRITER_H, access_key_h: WRITER_KEY_H, name: "TagRole", time: T_MINUS(50) }),
      baitEvent({ principal_h: WRITER_H, name: "GetRole", read_only: true, time: T_MINUS(45) }, ["userAgent"]),
    ],
    evidence: [
      baitRecord({
        kind: "iam.role",
        stableId: "AROAEXAMPLE0000000044",
        idH: ROLE_ID_H,
        handle: ROLE_HANDLE,
        type: "AWS::IAM::Role",
        assetClass: "identity",
      }),
    ],
  };
}

type FixtureInput = z.input<typeof RuleFixture>;

export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

export const V044_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-044/pos/bait-written-and-present.json",
    fixture: {
      name: "a principal of the environment plants text in a role's tags and a parameter: the writer HIGH, the role MEDIUM",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput(writtenEstate()),
      expect: {
        findings: 2,
        severities: { BAIT_WRITTEN: "high", BAIT_PRESENT: "medium" },
        titles: [TITLES.written, TITLES.present],
        facts: [
          { code: "BAIT_WRITTEN", events: 2, event_names: 2, bait_fields: 2, sensitive_target: true },
          { code: "BAIT_PRESENT", kind: "iam.role", bait_fields: 1, classed_asset: true, writer_seen: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-044/pos/bait-attempted.json",
    fixture: {
      name: "a refused write, an outside caller and a failed sign-in carried bait: one INFO row for the day",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput(attemptedEstate()),
      expect: {
        findings: 1,
        severities: { BAIT_ATTEMPTED: "info" },
        titles: [TITLES.attempted],
        facts: [{ code: "BAIT_ATTEMPTED", events: 3, refused: 1, outside: 1 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-044/neg/no-bait.json",
    fixture: {
      name: "writes and records with nothing planted, and a read whose user agent carried bait: nothing",
      rule_id: RULE_ID,
      kind: "negative",
      input: baseInput(quietEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-044/empty/events-receipt-failed.json",
    fixture: {
      name: "the events collector failed: the writes are unread, nothing is called quiet",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        ...attemptedEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-044/empty/records-receipt-failed.json",
    fixture: {
      name: "the role read failed: the carrier is unread, nothing is called fixed",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
