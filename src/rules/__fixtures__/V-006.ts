import type { z } from "zod";
import type { ChangeRecord, EventRecord, EvidenceRecord, KeyedHash } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-006.js";
import type { RuleFixture } from "../fixtures.js";
import { baseInput, type EventOpts, event, healthyReceipts, NOW, receipt } from "./estate.js";
import { SECP256K1, signingKeyRecord } from "./privilege.js";
import { FUNDS_KEY, FUNDS_KEY_H, minutesAgo, PLAIN_KEY, PLAIN_KEY_H, warmSigners } from "./V-005.js";
import { h } from "./V-010.js";

// V-006 scenarios for src/rules/core/V-006.test.ts and the generated fixtures/rules/V-006/* files. The events are shaped
// as normalise/events.ts emits them (the key a KMS call names is a resource keyed by its ARN, a grant's Sign is the
// boolean `operations.sign`); the keys are the collector's records; the baseline is V-005's: ten days of the sign family
// on which the hot signer used the funds key, and nobody used the plain key.
export const RULE_ID = "V-006";
export { FUNDS_KEY_H, NOW, PLAIN_KEY_H };
export const UNUSED_KEY = "3333cccc-0000-4000-8000-000000000003";
export const UNUSED_KEY_H = h(`arn:aws:kms:us-east-1:123456789012:key/${UNUSED_KEY}`);
export const NEW_KEY = "4444dddd-0000-4000-8000-000000000004";
export const STOLEN_H = h("arn:stolen-ci-key");
export const OUTSIDER_H = h("arn:outsider");
export const OPERATOR_H = h("arn:key-operator");

export function admin(name: string, keyH: KeyedHash | undefined, opts: EventOpts & { via?: string } = {}): EventRecord {
  const { via, ...rest } = opts;
  const e = event({
    time: minutesAgo(30),
    source: "kms.amazonaws.com",
    name,
    principal_h: STOLEN_H,
    type: "AssumedRole",
    ip_class: "unknown",
    read_only: false,
    ...rest,
  });
  return {
    ...e,
    ...(keyH === undefined ? {} : { resources: [{ type: "AWS::KMS::Key", arn_h: keyH, handle: "res-9" }] }),
    ...(via === undefined ? {} : { deployer_via: via as EventRecord["deployer_via"] }),
  };
}

export const keys = (): EvidenceRecord[] => [
  signingKeyRecord(FUNDS_KEY, { spec: SECP256K1 }),
  signingKeyRecord(PLAIN_KEY, { spec: "RSA_2048" }),
  signingKeyRecord(UNUSED_KEY, { spec: "RSA_2048" }),
];

export const changeOf = (rec: EvidenceRecord, kind: ChangeRecord["kind"], path = "material.Policy"): ChangeRecord => ({
  eid: rec.eid,
  kind,
  changed_paths: kind === "CHANGED" ? [{ path, from_hash: sha256Hex("before"), to_hash: sha256Hex("after") }] : [],
});

export function editsEstate() {
  return {
    aggregates: warmSigners(10),
    evidence: keys(),
    events: [
      // The funds key, used every day, disabled by a CI key; the unused key's scheduled deletion is no loss.
      admin("DisableKey", FUNDS_KEY_H),
      admin("ScheduleKeyDeletion", UNUSED_KEY_H),
      admin("UpdateAlias", undefined),
      admin("ReplicateKey", PLAIN_KEY_H, { principal_h: OUTSIDER_H, in_org: false }),
      admin("ImportKeyMaterial", PLAIN_KEY_H, { principal_h: OPERATOR_H }),
      admin("PutKeyPolicy", PLAIN_KEY_H, { principal_h: OPERATOR_H, type: "IAMUser" }),
      admin("CreateGrant", PLAIN_KEY_H, { request: { "operations.sign": true } }),
      // A grant that cannot sign, a failed call, and the pipeline's own call: none is judged.
      admin("CreateGrant", PLAIN_KEY_H, { request: { "operations.sign": false } }),
      admin("PutKeyPolicy", PLAIN_KEY_H, { error_code: "AccessDenied" }),
      admin("DisableKey", FUNDS_KEY_H, { principal_h: h("arn:cfn-deployer"), via: "iac" }),
    ],
  };
}

export function inventoryEstate() {
  const added = signingKeyRecord(NEW_KEY, { spec: "RSA_2048" });
  const funds = signingKeyRecord(FUNDS_KEY, { spec: SECP256K1 });
  const plain = signingKeyRecord(PLAIN_KEY, { spec: "RSA_2048" });
  const encrypt = signingKeyRecord("5555eeee-0000-4000-8000-000000000005", {
    usage: "ENCRYPT_DECRYPT",
    spec: "SYMMETRIC_DEFAULT",
  });
  return {
    aggregates: warmSigners(10),
    evidence: [added, funds, plain, encrypt],
    changes: [
      changeOf(added, "NEW"),
      changeOf(funds, "CHANGED", "material.Policy"),
      changeOf(plain, "CHANGED", "material.KeyState"),
      changeOf(encrypt, "CHANGED", "material.Policy"),
    ],
    events: [] as EventRecord[],
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v006Fixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-006/pos/disabled-in-use-and-key-edits.json",
      fixture: {
        name: "the funds key disabled while in use, an alias moved, a key replicated, imported into, re-policied and a signing grant",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(editsEstate()),
        expect: {
          findings: 6,
          severities: {
            "check=KEY_DISABLED_IN_USE": "critical",
            "check=ALIAS_REPOINTED": "high",
            "check=KEY_REPLICATED": "critical",
            "check=KEY_MATERIAL_IMPORTED": "high",
            "check=KEY_POLICY_REPLACED": "high",
            "check=SIGN_GRANT_CREATED": "high",
          },
          titles: [
            TITLES.KEY_DISABLED_IN_USE,
            TITLES.ALIAS_REPOINTED,
            TITLES.KEY_REPLICATED,
            TITLES.KEY_MATERIAL_IMPORTED,
            TITLES.KEY_POLICY_REPLACED,
            TITLES.SIGN_GRANT_CREATED,
          ],
          facts: [
            {
              check: "KEY_DISABLED_IN_USE",
              calls: 1,
              funds_key: true,
              keys_in_use: 1,
              use_known: true,
              baseline_days: 10,
            },
            { check: "KEY_REPLICATED", outside_org: true },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-006/pos/signing-key-added-and-changed.json",
      fixture: {
        name: "a signing key new since the last run, and the funds key's policy changed",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(inventoryEstate()),
        expect: {
          findings: 3,
          severities: {
            "check=SIGNING_KEY_ADDED": "high",
            "funds_key=true": "critical",
            "policy_changed=false": "high",
          },
          titles: [TITLES.SIGNING_KEY_ADDED, TITLES.SIGNING_KEY_CHANGED],
          facts: [
            { check: "SIGNING_KEY_ADDED", funds_key: false },
            { check: "SIGNING_KEY_CHANGED", funds_key: true, policy_changed: true, changed_paths: 1 },
            { check: "SIGNING_KEY_CHANGED", funds_key: false, policy_changed: false },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-006/neg/pipeline-calls-unused-keys-and-unchanged.json",
      fixture: {
        name: "the pipeline's own calls, a key nobody used, failed calls, a grant that cannot sign and unchanged keys are silent",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          aggregates: warmSigners(10),
          evidence: keys(),
          events: [
            admin("DisableKey", FUNDS_KEY_H, { principal_h: h("arn:cfn-deployer"), via: "iac" }),
            admin("ScheduleKeyDeletion", UNUSED_KEY_H),
            admin("ReplicateKey", PLAIN_KEY_H, { error_code: "AccessDenied" }),
            admin("CreateGrant", PLAIN_KEY_H, { request: { "operations.sign": false } }),
            admin("UpdateAlias", undefined, { type: "AWSService", principal_h: h("svc") }),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-006/empty/events-receipt-failed.json",
      fixture: {
        name: "the events and key collectors FAILED: every check is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          ...editsEstate(),
          changes: inventoryEstate().changes,
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events" && r.collector !== "kms"),
            receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
            receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
