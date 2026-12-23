// V-016 scenarios for src/rules/core/V-016.test.ts and the generated fixtures/rules/V-016/* files. Events are shaped
// as normalise/events.ts emits them (request.accessKeyId a keyed hash, response_ref.access_key_h the minted
// credential, resources[].arn_h a keyed ARN); every id is a keyed hash derived from a label. Nothing here names a
// real estate.
import type { z } from "zod";
import type { EventRecord, KeyedHash, RevocationKeyed } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { baseInput, type EventOpts, event, healthyReceipts, NOW, receipt } from "./estate.js";

export function h(label: string): KeyedHash {
  return sha256Hex(label).slice(0, 32);
}
export const ADMIN_H = h("arn:admin");
export const ALICE_H = h("arn:alice");
export const ALICE_KEY_H = h("akia:alice");
export const SESSION_KEY_H = h("asia:alice-session");
export const ROLE_SESSION_KEY_H = h("asia:role-session");
export const ROLE_H = h("arn:role/ops");
export const ROLE_SESSION_H = h("arn:assumed-role/ops/s1");
export const FEDERATED_H = h("arn:federated-user/alice");
export const KMS_KEY_H = h("arn:kms/key-1");
export const BOB_H = h("arn:bob");

const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();
export const daysAgo = (d: number): string => new Date(NOW_MS - d * 86_400_000).toISOString();

// The administrator deletes (or deactivates) alice's key.
export function revokeKey(at: string, status: "delete" | "inactive" = "delete", key = ALICE_KEY_H): EventRecord {
  return event({
    time: at,
    name: status === "delete" ? "DeleteAccessKey" : "UpdateAccessKey",
    principal_h: ADMIN_H,
    request: status === "delete" ? { accessKeyId: key } : { accessKeyId: key, status: "Inactive" },
  });
}

export function reactivateKey(at: string, key = ALICE_KEY_H): EventRecord {
  return event({
    time: at,
    name: "UpdateAccessKey",
    principal_h: ADMIN_H,
    request: { accessKeyId: key, status: "Active" },
  });
}

// A call made with alice's long-lived key.
export function aliceCall(at: string, opts: EventOpts = {}): EventRecord {
  return event({
    time: at,
    source: "s3.amazonaws.com",
    name: "ListBuckets",
    read_only: true,
    principal_h: ALICE_H,
    access_key_h: ALICE_KEY_H,
    ...opts,
  });
}

// alice's key turned into a federation session, or a role session.
export function mintSession(at: string, minted: KeyedHash = SESSION_KEY_H): EventRecord {
  return aliceCall(at, {
    source: "sts.amazonaws.com",
    name: "GetFederationToken",
    read_only: false,
    response_key_h: minted,
  });
}

export function federatedCall(at: string, key: KeyedHash = SESSION_KEY_H, opts: EventOpts = {}): EventRecord {
  return event({
    time: at,
    source: "secretsmanager.amazonaws.com",
    name: "GetSecretValue",
    read_only: true,
    type: "FederatedUser",
    principal_h: FEDERATED_H,
    access_key_h: key,
    session_issuer_h: ALICE_H,
    ...opts,
  });
}

export function scheduleKeyDeletion(at: string): EventRecord {
  const e = event({ time: at, source: "kms.amazonaws.com", name: "ScheduleKeyDeletion", principal_h: ADMIN_H });
  return { ...e, resources: [{ type: "AWS::KMS::Key", arn_h: KMS_KEY_H, handle: "res-21" }] };
}

export function kmsUse(at: string, name = "Decrypt", principal = BOB_H): EventRecord {
  const e = event({ time: at, source: "kms.amazonaws.com", name, read_only: true, principal_h: principal });
  return { ...e, resources: [{ type: "AWS::KMS::Key", arn_h: KMS_KEY_H, handle: "res-21" }] };
}

export function roleSessionCall(at: string): EventRecord {
  return event({
    time: at,
    source: "ec2.amazonaws.com",
    name: "DescribeInstances",
    read_only: true,
    type: "AssumedRole",
    principal_h: ROLE_SESSION_H,
    access_key_h: ROLE_SESSION_KEY_H,
    session_issuer_h: ROLE_H,
  });
}

export const CWLOGS = { ...baseInput().run, cloudtrail_source: "cwlogs" as const };

export function input(events: EventRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ events, run: CWLOGS, ...over });
}

export function policyRevocation(kind: RevocationKeyed["kind"], h0: KeyedHash, at: string): RevocationKeyed {
  return { h: h0, kind, revoked_at: at };
}

export function keyUsedAfterDeletion(): EventRecord[] {
  return [
    revokeKey(minutesAgo(120)),
    aliceCall(minutesAgo(90)),
    aliceCall(minutesAgo(60), { source: "iam.amazonaws.com", name: "CreateAccessKey", response_key_h: h("akia:new") }),
  ];
}

export function sessionOutlivesKey(): EventRecord[] {
  return [
    mintSession(minutesAgo(300)),
    revokeKey(minutesAgo(200), "inactive"),
    federatedCall(minutesAgo(100)),
    federatedCall(minutesAgo(50)),
  ];
}

export function policyAndHistory(): Pick<RuleCtxInput, "events" | "policy" | "history"> {
  return {
    events: [roleSessionCall(minutesAgo(30)), kmsUse(minutesAgo(20)), aliceCall(minutesAgo(10))],
    policy: {
      revocations_h: [policyRevocation("role", ROLE_H, daysAgo(2)), policyRevocation("kms_key", KMS_KEY_H, daysAgo(1))],
    } as RuleCtxInput["policy"],
    history: {
      baseline: [],
      resolved: [{ fingerprint: "0".repeat(64), resolved_at: daysAgo(3), principal_h: ALICE_KEY_H }],
    },
  };
}

export function quietEvents(): EventRecord[] {
  return [
    // Used before its revocation, then denied after it: nothing succeeded after the point.
    aliceCall(minutesAgo(300)),
    revokeKey(minutesAgo(200)),
    aliceCall(minutesAgo(100), { error_code: "InvalidClientTokenId" }),
    // A revocation that itself failed revokes nothing.
    revokeKey(minutesAgo(150), "delete", h("akia:other")),
    aliceCall(minutesAgo(90), { access_key_h: h("akia:other"), principal_h: BOB_H }),
  ].map((e, i) => (i === 3 ? { ...e, error_code: "NoSuchEntity" } : e));
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V016_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-016/pos/key-used-after-deletion.json",
    fixture: {
      name: "a deleted key keeps working and mints a new key",
      rule_id: "V-016",
      kind: "positive",
      input: input(keyUsedAfterDeletion()),
      expect: {
        findings: 1,
        codes: ["POST_REVOCATION_MINT"],
        severities: { POST_REVOCATION_MINT: "critical" },
        facts: [{ code: "POST_REVOCATION_MINT", successes: 2, minted: 1, revocation_kind: "access_key" }],
        titles: ["Revoked credential or identity minted a new credential after its revocation"],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-016/pos/session-outlives-deleted-key.json",
    fixture: {
      name: "a federation session minted before the key was deactivated is used after it",
      rule_id: "V-016",
      kind: "positive",
      input: input(sessionOutlivesKey()),
      expect: {
        findings: 1,
        codes: ["POST_REVOCATION_LINEAGE"],
        severities: { POST_REVOCATION_LINEAGE: "critical" },
        facts: [{ code: "POST_REVOCATION_LINEAGE", successes: 2, lineage_depth: 1, revocation_origin: "event" }],
        titles: ["Session minted by a revoked credential used after the revocation"],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-016/pos/policy-and-history-revocations.json",
    fixture: {
      name: "a role and a KMS key revoked in policy, and a key from a resolved finding, all used again",
      rule_id: "V-016",
      kind: "positive",
      input: input([], policyAndHistory()),
      expect: {
        findings: 3,
        codes: ["POST_REVOCATION_USE"],
        severities: { POST_REVOCATION_USE: "critical" },
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-016/neg/denied-and-earlier-use.json",
    fixture: {
      name: "use before the revocation, a denied attempt after it, and a revocation that failed",
      rule_id: "V-016",
      kind: "negative",
      input: input(quietEvents()),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-016/empty/events-receipt-failed.json",
    fixture: {
      name: "the cloudtrail-events receipt failed",
      rule_id: "V-016",
      kind: "empty",
      input: input(keyUsedAfterDeletion(), {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
