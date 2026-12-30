import type { z } from "zod";
import type { ChangeRecord, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-035.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, RUN_ID, receipt } from "./estate.js";

// V-035 scenario builders and the fixtures/rules/V-035/* files they generate (tools/gen-rule-fixtures.ts). A user and an
// access key are shaped as the normaliser leaves them (normalise/kinds.ts): the user's owner attribution is the volatile
// boolean OwnerTagged and nothing of the tag text; the key's use is its volatile AccessKeyLastUsed. Nothing here names a
// real estate.
export const RULE_ID = "V-035";

const h = (label: string): KeyedHash => sha256Hex(label).slice(0, 32);
const userH = (user: string): KeyedHash => h(`uid:${user}`);
const keyH = (key: string): KeyedHash => h(`akia:${key}`);
const daysAgo = (days: number): string => new Date(Date.parse(NOW) - days * 86_400_000).toISOString();

export interface OwnerUserOpts {
  // undefined: the record carries no tag answer (an older record).
  ownerTagged?: boolean;
}

export function ownerUser(user: string, o: OwnerUserOpts = { ownerTagged: true }): EvidenceRecord {
  const material = {
    Arn_h: h(`arn:${user}`),
    CreateDate: daysAgo(900),
    AttachedManagedPolicies: [],
    UserPolicyList: [],
  };
  return {
    eid: eidFor("iam.user", ACCOUNT, "global", `AIDA${user}`),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${user}|${String(o.ownerTagged)}`),
    kind: "iam.user",
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account: ACCOUNT,
      region: "global",
      page: 1,
      response_sha256: sha256Hex("page|users"),
      request: { Filter: "User" },
    },
    resource: { type: "AWS::IAM::User", stable_id_h: userH(user), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: o.ownerTagged === undefined ? {} : { OwnerTagged: o.ownerTagged },
    untrusted: { "material.UserName": "STR#3501" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface OwnedKeyOpts {
  user: string;
  status?: "Active" | "Inactive";
  createdDaysAgo: number;
  // Days since the key was last used; undefined: never used.
  usedDaysAgo?: number;
}

export function ownedKey(key: string, o: OwnedKeyOpts): EvidenceRecord {
  const material: Record<string, string> = {
    AccessKeyId_h: keyH(key),
    Status: o.status ?? "Active",
    CreateDate: daysAgo(o.createdDaysAgo),
    UserId_h: userH(o.user),
  };
  const used: Record<string, string> =
    o.usedDaysAgo === undefined
      ? { ServiceName: "N/A", Region: "N/A" }
      : { LastUsedDate: daysAgo(o.usedDaysAgo), ServiceName: "s3", Region: "us-east-1" };
  const volatile: Record<string, JsonValue> = { AccessKeyLastUsed: used };
  return {
    eid: eidFor("iam.access_key", ACCOUNT, "global", `AKIA${key}`),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${key}|${o.usedDaysAgo ?? "-"}`),
    kind: "iam.access_key",
    source: {
      api: "iam:ListAccessKeys",
      account: ACCOUNT,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`page|${key}`),
      request: { MaxItems: 100 },
    },
    resource: { type: "AWS::IAM::AccessKey", stable_id_h: keyH(key), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: { "material.UserName": "STR#3502" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export function changeNew(rec: EvidenceRecord): ChangeRecord {
  return { eid: rec.eid, kind: "NEW", changed_paths: [] };
}

export function v035Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: healthyReceipts(), ...over });
}

export function unmappedEstate(): { evidence: EvidenceRecord[]; changes: ChangeRecord[] } {
  const fresh = ownedKey("fresh", { user: "orphan-b", createdDaysAgo: 2, usedDaysAgo: 1 });
  return {
    evidence: [
      ownerUser("orphan-a", { ownerTagged: false }),
      ownedKey("old", { user: "orphan-a", createdDaysAgo: 600, usedDaysAgo: 40 }),
      ownerUser("orphan-b", { ownerTagged: false }),
      fresh,
    ],
    changes: [changeNew(fresh)],
  };
}

export function sharedEstate(): EvidenceRecord[] {
  return [
    ownerUser("pipeline"),
    ownedKey("first", { user: "pipeline", createdDaysAgo: 400, usedDaysAgo: 2 }),
    ownedKey("second", { user: "pipeline", createdDaysAgo: 120, usedDaysAgo: 1 }),
  ];
}

export function quietEstate(): EvidenceRecord[] {
  return [
    ownerUser("owned"),
    ownedKey("owned-key", { user: "owned", createdDaysAgo: 300, usedDaysAgo: 3 }),
    // A rotation overlap: two keys made days apart.
    ownerUser("rotating"),
    ownedKey("rot-old", { user: "rotating", createdDaysAgo: 40, usedDaysAgo: 1 }),
    ownedKey("rot-new", { user: "rotating", createdDaysAgo: 35, usedDaysAgo: 1 }),
    // The first day of a rotation: the old key still in use beside the one made to replace it.
    ownerUser("replacing"),
    ownedKey("repl-old", { user: "replacing", createdDaysAgo: 90, usedDaysAgo: 1 }),
    ownedKey("repl-new", { user: "replacing", createdDaysAgo: 1, usedDaysAgo: 0 }),
    // An Inactive key, an undated user answer and a key whose user was not returned: no verdict.
    ownerUser("retired", { ownerTagged: false }),
    ownedKey("retired-key", { user: "retired", status: "Inactive", createdDaysAgo: 900 }),
    ownerUser("undated", { ownerTagged: undefined }),
    ownedKey("undated-key", { user: "undated", createdDaysAgo: 100, usedDaysAgo: 1 }),
    ownedKey("unjoined-key", { user: "missing", createdDaysAgo: 100, usedDaysAgo: 1 }),
    // Two keys in use on one user, but one has not been used for a quarter: not shared.
    ownerUser("sleepy"),
    ownedKey("sleepy-a", { user: "sleepy", createdDaysAgo: 500, usedDaysAgo: 2 }),
    ownedKey("sleepy-b", { user: "sleepy", createdDaysAgo: 100, usedDaysAgo: 90 }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V035_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-035/pos/unmapped-and-new-keys.json",
    fixture: {
      name: "an old key and a new key on users with no owner tag",
      rule_id: RULE_ID,
      kind: "positive",
      input: v035Input(unmappedEstate().evidence, { changes: unmappedEstate().changes }),
      expect: {
        findings: 2,
        severities: { "new_key=false": "medium", "new_key=true": "high" },
        titles: [TITLES.KEY_UNMAPPED],
        facts: [
          { check: "key_unmapped", last_used: "recorded", new_key: false },
          { check: "key_unmapped", last_used: "recorded", new_key: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-035/pos/two-keys-in-use-on-one-user.json",
    fixture: {
      name: "two Active keys made over a year apart, both used this week, on one tagged user",
      rule_id: RULE_ID,
      kind: "positive",
      input: v035Input(sharedEstate()),
      expect: {
        findings: 1,
        severities: { "check=key_shared": "high" },
        titles: [TITLES.KEY_SHARED],
        facts: [{ check: "key_shared", keys_in_use: 2 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-035/neg/owned-rotating-inactive-and-unjoined.json",
    fixture: {
      name: "owned keys, two rotation overlaps, an Inactive key, undated and unjoined records, and a stale second key",
      rule_id: RULE_ID,
      kind: "negative",
      input: v035Input(quietEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-035/empty/iam-receipt-failed.json",
    fixture: {
      name: "the IAM receipt FAILED: UNOBSERVED, never clean, even with unmapped keys in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...unmappedEstate().evidence, ...sharedEstate()],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
