// V-004 scenarios for src/rules/core/V-004.test.ts and the generated fixtures/rules/V-004/* files. Records are
// shaped as normalise/kinds.ts emits them (iam.access_key: AccessKeyId_h/Status/CreateDate/UserId_h + volatile
// AccessKeyLastUsed; iam.user: Arn_h + attached/inline policies); every id is a keyed hash derived from a label.
// Nothing here names a real estate.
import type { z } from "zod";
import type { EventRecord, EvidenceRecord, Finding, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { V004 } from "../core/V-004.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  RUN_ID,
  receipt,
} from "./estate.js";

export const ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess";

// Deterministic 32-hex "keyed hash" of a label.
export function h(label: string): KeyedHash {
  return sha256Hex(label).slice(0, 32);
}
export const userH = (user: string): KeyedHash => h(`uid:${user}`);
export const arnH = (principal: string): KeyedHash => h(`arn:${principal}`);
export const keyH = (key: string): KeyedHash => h(`akia:${key}`);

const NOW_MS = Date.parse(NOW);
export function daysAgo(days: number): string {
  return new Date(NOW_MS - days * 24 * 3600 * 1000).toISOString();
}
export function secondsAgo(seconds: number): string {
  return new Date(NOW_MS - seconds * 1000).toISOString();
}
export const hoursAgo = (hours: number): string => secondsAgo(hours * 3600);

export interface UserOpts {
  admin?: boolean;
  // Another attached AWS-managed policy, by its ARN.
  attached?: string;
  inline_admin?: boolean;
  account?: string;
}

export function userRecord(user: string, opts: UserOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material = {
    Arn_h: arnH(user),
    CreateDate: daysAgo(400),
    AttachedManagedPolicies: [
      ...(opts.admin === true ? [{ PolicyArn: ADMIN_POLICY_ARN }] : [{ PolicyArn_h: h(`pol:${user}`) }]),
      ...(opts.attached === undefined ? [] : [{ PolicyArn: opts.attached }]),
    ] as Record<string, string>[],
    UserPolicyList:
      opts.inline_admin === true
        ? [
            {
              PolicyDocument: {
                Version: "2012-10-17",
                Statement: [{ Effect: "Allow", Action: ["*"], Resource: ["*"] }],
              },
            },
          ]
        : [],
    GroupList_h: [],
    MFADevices: [],
  };
  return {
    eid: eidFor("iam.user", account, "global", `AIDA${user}`),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${user}`),
    kind: "iam.user",
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`page|users`),
      request: { Filter: "User" },
    },
    resource: { type: "AWS::IAM::User", stable_id_h: userH(user), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { PasswordLastUsed: daysAgo(3) },
    untrusted: { "material.UserName": "STR#0101", "material.Path": "STR#0102" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface KeyOpts {
  // Owner label; null = owner unresolved (no UserId merged).
  user: string | null;
  status?: "Active" | "Inactive";
  created: string;
  // ISO last-used, or null for never used.
  last_used?: string | null;
  account?: string;
}

export function keyRecord(key: string, opts: KeyOpts): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material: Record<string, string> = {
    AccessKeyId_h: keyH(key),
    Status: opts.status ?? "Active",
    CreateDate: opts.created,
  };
  if (opts.user !== null) material.UserId_h = userH(opts.user);
  const lastUsed = opts.last_used ?? null;
  // GetAccessKeyLastUsed reports N/A with no date for a key never used.
  const lastUsedFields: Record<string, string> =
    lastUsed === null
      ? { ServiceName: "N/A", Region: "N/A" }
      : { LastUsedDate: lastUsed, ServiceName: "sts", Region: "us-east-1" };
  const volatile: Record<string, JsonValue> = { AccessKeyLastUsed: lastUsedFields };
  return {
    eid: eidFor("iam.access_key", account, "global", `AKIA${key}`),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${key}|${lastUsed ?? "-"}`),
    kind: "iam.access_key",
    source: {
      api: "iam:ListAccessKeys",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`page|${key}`),
      request: { MaxItems: 100 },
    },
    resource: { type: "AWS::IAM::AccessKey", stable_id_h: keyH(key), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: { "material.UserName": "STR#0103" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface ActorOpts {
  // Principal label: a user label joins to that user's Arn_h; anything else is a role session.
  by: string;
  time: string;
  type?: EventRecord["principal"]["type"];
  is_deployer?: boolean;
  session_issuer_h?: KeyedHash;
  in_org?: boolean;
  // The credential the caller signed with.
  signed_with?: string;
  error_code?: string;
  account?: string;
}

function actor(opts: ActorOpts, over: EventOpts): EventRecord {
  const e = event({
    principal_h: arnH(opts.by),
    time: opts.time,
    type: opts.type ?? "IAMUser",
    is_deployer: opts.is_deployer ?? false,
    ...(opts.session_issuer_h !== undefined ? { session_issuer_h: opts.session_issuer_h } : {}),
    ...(opts.signed_with !== undefined ? { access_key_h: keyH(opts.signed_with) } : {}),
    ...(opts.error_code !== undefined ? { error_code: opts.error_code } : {}),
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...over,
  });
  if (opts.in_org === false) e.principal.in_org = false;
  return e;
}

// CreateAccessKey whose response names the minted key.
export function mintEvent(opts: ActorOpts & { key: string }): EventRecord {
  return actor(opts, { name: "CreateAccessKey", response_key_h: keyH(opts.key) });
}

// DeleteAccessKey, or UpdateAccessKey(Inactive|Active), naming the key in the request.
export function revokeEvent(opts: ActorOpts & { key: string; kind: "delete" | "inactive" | "active" }): EventRecord {
  const e = actor(opts, { name: opts.kind === "delete" ? "DeleteAccessKey" : "UpdateAccessKey" });
  e.request = {
    accessKeyId: keyH(opts.key),
    ...(opts.kind === "delete" ? {} : { status: opts.kind === "inactive" ? "Inactive" : "Active" }),
  };
  return e;
}

// Any call signed with `key`.
export function useEvent(opts: ActorOpts & { key: string; name?: string; source?: string }): EventRecord {
  return actor(
    { ...opts, signed_with: opts.key },
    { name: opts.name ?? "ListSecrets", source: opts.source ?? "secretsmanager.amazonaws.com" },
  );
}

// An IaC-shaped deployer session (I7): AssumedRole + is_deployer + session issuer.
export const DEPLOYER = "role:iac-deploy";
export function deployer(time: string): ActorOpts {
  return {
    by: DEPLOYER,
    time,
    type: "AssumedRole",
    is_deployer: true,
    session_issuer_h: arnH("role:iac-deploy:issuer"),
  };
}
export const CI_RUNNER = "role:ci-runner";
export function runner(time: string): ActorOpts {
  return { by: CI_RUNNER, time, type: "AssumedRole" };
}

type Estate = Pick<RuleCtxInput, "evidence" | "events" | "changes" | "history">;

// The board's row for a user, from the day the run still held the mint of their newest key.
export function boardRow(evidence: EvidenceRecord[], mint: EventRecord): Finding {
  const input = RuleCtxInput.parse(baseInput({ evidence, events: [mint] }));
  const row = runEngine([V004], buildRuleCtx(input), "detect").findings.find((f) => f.facts.code === "multi_active");
  if (row === undefined) throw new Error("board row: the estate holds no user with two Active keys");
  return { ...row, state: "PERSISTING", first_seen: daysAgo(2), last_seen: daysAgo(1), age_days: 1 };
}

// Three mints on three users in 8 s by one role session; every target already held an Active key.
export function burstEstate(): Estate {
  const t0 = hoursAgo(3);
  return {
    evidence: [
      userRecord("alice"),
      userRecord("bob"),
      userRecord("carol"),
      keyRecord("alice-1", { user: "alice", created: daysAgo(300), last_used: daysAgo(2) }),
      keyRecord("bob-1", { user: "bob", created: daysAgo(300), last_used: daysAgo(2) }),
      keyRecord("carol-1", { user: "carol", created: daysAgo(300), last_used: daysAgo(2) }),
      keyRecord("alice-2", { user: "alice", created: t0 }),
      keyRecord("bob-2", { user: "bob", created: secondsAgo(3 * 3600 - 3) }),
      keyRecord("carol-2", { user: "carol", created: secondsAgo(3 * 3600 - 8) }),
    ],
    events: [
      mintEvent({ ...runner(t0), key: "alice-2" }),
      mintEvent({ ...runner(secondsAgo(3 * 3600 - 3)), key: "bob-2" }),
      mintEvent({ ...runner(secondsAgo(3 * 3600 - 8)), key: "carol-2" }),
    ],
  };
}

// A deployer mint on bob (cross-user, rotation-shaped), alice's self-mint beside an aged idle key, and a key
// NEW in the diff on carol with no mint in the window.
export function mintEstate(): Estate {
  const carolNew = keyRecord("carol-2", { user: "carol", created: daysAgo(1) });
  return {
    evidence: [
      userRecord("alice"),
      userRecord("bob"),
      userRecord("carol"),
      keyRecord("alice-1", { user: "alice", created: daysAgo(200), last_used: daysAgo(45) }),
      keyRecord("alice-2", { user: "alice", created: hoursAgo(1) }),
      keyRecord("bob-1", { user: "bob", created: daysAgo(20), last_used: daysAgo(1) }),
      keyRecord("bob-2", { user: "bob", created: hoursAgo(2) }),
      keyRecord("carol-1", { user: "carol", created: daysAgo(400), last_used: daysAgo(3) }),
      carolNew,
    ],
    events: [
      mintEvent({ ...deployer(hoursAgo(2)), key: "bob-2" }),
      mintEvent({ by: "alice", time: hoursAgo(1), key: "alice-2" }),
    ],
    changes: [{ eid: carolNew.eid, kind: "NEW", changed_paths: [] }],
  };
}

// bob's key deactivated then used (one success, one denial); carol's key deleted then tried; dave's key
// deactivated, re-activated, then used (not a finding); uses before a revocation (not a finding).
export function revocationEstate(): Estate {
  return {
    evidence: [
      userRecord("alice", { admin: true }),
      userRecord("bob"),
      userRecord("carol"),
      userRecord("dave"),
      keyRecord("alice-1", { user: "alice", created: daysAgo(30), last_used: hoursAgo(5) }),
      keyRecord("bob-1", { user: "bob", status: "Inactive", created: daysAgo(90), last_used: hoursAgo(3) }),
      keyRecord("bob-2", { user: "bob", created: daysAgo(9), last_used: hoursAgo(1) }),
      keyRecord("carol-1", { user: "carol", created: daysAgo(60), last_used: hoursAgo(9) }),
      keyRecord("dave-1", { user: "dave", created: daysAgo(60), last_used: hoursAgo(6) }),
    ],
    events: [
      useEvent({ by: "bob", time: hoursAgo(9), key: "bob-1" }),
      revokeEvent({ by: "alice", time: hoursAgo(5), key: "bob-1", kind: "inactive", signed_with: "alice-1" }),
      useEvent({ by: "bob", time: hoursAgo(4), key: "bob-1" }),
      useEvent({ by: "bob", time: hoursAgo(3), key: "bob-1", error_code: "AccessDenied" }),
      revokeEvent({ by: "alice", time: hoursAgo(6), key: "carol-2", kind: "delete", signed_with: "alice-1" }),
      useEvent({ by: "carol", time: hoursAgo(5), key: "carol-2", error_code: "InvalidClientTokenId" }),
      revokeEvent({ by: "alice", time: hoursAgo(8), key: "dave-1", kind: "inactive", signed_with: "alice-1" }),
      revokeEvent({ by: "alice", time: hoursAgo(7), key: "dave-1", kind: "active", signed_with: "alice-1" }),
      useEvent({ by: "dave", time: hoursAgo(6), key: "dave-1" }),
    ],
  };
}

// alice: rotation-shaped (self-mint an hour ago, non-admin); bob: old key still Active 10 d after a self-mint the board
// recorded; carol: old key used after a new one the board saw somebody else mint; dave: admin user with a fresh
// self-mint; erin: two keys kept for years, whose mints nobody recorded.
export function rotationEstate(): Estate {
  const bob = [
    userRecord("bob"),
    keyRecord("bob-1", { user: "bob", created: daysAgo(100), last_used: daysAgo(20) }),
    keyRecord("bob-2", { user: "bob", created: daysAgo(10), last_used: daysAgo(1) }),
  ];
  const carol = [
    userRecord("carol"),
    keyRecord("carol-1", { user: "carol", created: daysAgo(50), last_used: daysAgo(1) }),
    keyRecord("carol-2", { user: "carol", created: daysAgo(2), last_used: daysAgo(1) }),
  ];
  return {
    evidence: [
      userRecord("alice"),
      userRecord("dave", { admin: true }),
      userRecord("erin"),
      keyRecord("alice-1", { user: "alice", created: daysAgo(60), last_used: daysAgo(2) }),
      keyRecord("alice-2", { user: "alice", created: hoursAgo(1) }),
      ...bob,
      ...carol,
      keyRecord("dave-1", { user: "dave", created: daysAgo(30), last_used: daysAgo(1) }),
      keyRecord("dave-2", { user: "dave", created: hoursAgo(2) }),
      keyRecord("erin-1", { user: "erin", created: daysAgo(700), last_used: daysAgo(1) }),
      keyRecord("erin-2", { user: "erin", created: daysAgo(400), last_used: daysAgo(1) }),
    ],
    events: [
      mintEvent({ by: "alice", time: hoursAgo(1), key: "alice-2" }),
      mintEvent({ by: "dave", time: hoursAgo(2), key: "dave-2" }),
    ],
    history: {
      baseline: [
        boardRow(bob, mintEvent({ by: "bob", time: daysAgo(10), key: "bob-2" })),
        boardRow(carol, mintEvent({ ...runner(daysAgo(2)), key: "carol-2" })),
      ],
    },
  };
}

// One Active key per user, a first key self-minted, revocations with no later use, a denied mint, and two
// self-mints deleted before the read: nothing to report.
export function routineEstate(): Estate {
  return {
    evidence: [
      userRecord("alice"),
      userRecord("bob"),
      userRecord("carol"),
      keyRecord("alice-1", { user: "alice", created: daysAgo(30), last_used: daysAgo(1) }),
      keyRecord("alice-0", { user: "alice", status: "Inactive", created: daysAgo(200), last_used: daysAgo(40) }),
      keyRecord("bob-1", { user: "bob", created: hoursAgo(1) }),
      keyRecord("carol-1", { user: "carol", created: daysAgo(10), last_used: daysAgo(1) }),
    ],
    events: [
      mintEvent({ by: "bob", time: hoursAgo(1), key: "bob-1" }),
      useEvent({ by: "alice", time: hoursAgo(4), key: "alice-0" }),
      revokeEvent({ by: "alice", time: hoursAgo(3), key: "alice-0", kind: "inactive", signed_with: "alice-1" }),
      revokeEvent({ by: "alice", time: hoursAgo(2), key: "alice-9", kind: "delete", signed_with: "alice-1" }),
      mintEvent({ ...runner(hoursAgo(2)), key: "eve-1", error_code: "AccessDenied" }),
      mintEvent({ by: "carol", time: secondsAgo(1800), key: "carol-8" }),
      mintEvent({ by: "carol", time: secondsAgo(1790), key: "carol-9" }),
      revokeEvent({ by: "carol", time: secondsAgo(1200), key: "carol-8", kind: "delete", signed_with: "carol-1" }),
      revokeEvent({ by: "carol", time: secondsAgo(1199), key: "carol-9", kind: "delete", signed_with: "carol-1" }),
    ],
  };
}

export function eventsFailedReceipts() {
  return [
    ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
    receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
  ];
}

export function iamFailedReceipts() {
  return [
    ...healthyReceipts().filter((r) => r.collector !== "iam"),
    receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
  ];
}

type FixtureInput = z.input<typeof RuleFixture>;

export interface FixtureSpec {
  path: string;
  fixture: FixtureInput;
}

export const QUARANTINE_ARN = "arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV2";

// AWS quarantined both users: one still holds an Active key beside an Inactive one, the other has turned its key off.
export function quarantineEstate(): Pick<z.input<typeof RuleCtxInput>, "evidence"> {
  return {
    evidence: [
      userRecord("mallory", { attached: QUARANTINE_ARN }),
      keyRecord("mallory-1", { user: "mallory", created: daysAgo(90), last_used: daysAgo(1) }),
      keyRecord("mallory-2", { user: "mallory", status: "Inactive", created: daysAgo(300) }),
      userRecord("niaj", { attached: QUARANTINE_ARN }),
      keyRecord("niaj-1", { user: "niaj", status: "Inactive", created: daysAgo(90) }),
    ],
  };
}

// fixtures/rules/V-004/* as tools/gen-rule-fixtures.ts writes them.
export const FIXTURES: readonly FixtureSpec[] = [
  {
    path: "fixtures/rules/V-004/pos/burst-across-users.json",
    fixture: {
      name: "three keys minted on three users in 8 s by one session; each target now holds two Active keys",
      rule_id: "V-004",
      kind: "positive",
      input: baseInput(burstEstate()),
      expect: {
        findings: 4,
        severities: { burst: "critical", multi_active: "high" },
        facts: [
          { code: "burst", keys_created: 3, users: 3, keys_unresolved: 0, window_seconds: 8, cross_user_mints: 3 },
          { code: "multi_active", keys_active: 2, minted_by: "other", rotation_shaped: false },
        ],
        titles: [
          "Three or more access keys minted across two or more users within 60 s",
          "More than one Active access key on a user",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-004/pos/cross-user-and-dormant-mints.json",
    fixture: {
      name: "a deployer mint on another user, a self-mint beside an aged idle key, and a diff-only new key",
      rule_id: "V-004",
      kind: "positive",
      input: baseInput(mintEstate()),
      expect: {
        findings: 6,
        severities: { mint: "critical", multi_active: "high" },
        facts: [
          { code: "mint", cross_user: true, minted_by: "deployer", rotation_shaped: true, dormant_target: false },
          { code: "mint", cross_user: false, minted_by: "self", target_aged: true, target_idle: true, via: "event" },
          { code: "mint", via: "diff", minted_by: "unknown", target_aged: true },
          { code: "multi_active", minted_by: "deployer", rotation_shaped: true },
          { code: "multi_active", minted_by: "self", rotation_shaped: true },
          { code: "multi_active", minted_by: "unknown", rotation_shaped: false, new_key_in_diff: true },
        ],
        titles: [
          "Access key minted on another user",
          "New access key on a user whose existing key is aged (180 d) or idle (30 d)",
          "Rotation-shaped second Active access key; old key must go Inactive within 7 d",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-004/pos/use-after-revocation.json",
    fixture: {
      name: "a deactivated key used with one success, a deleted key tried; a re-activated key is not reported",
      rule_id: "V-004",
      kind: "positive",
      input: baseInput(revocationEstate()),
      expect: {
        findings: 3,
        severities: { post_revocation: "critical", post_revocation_unobserved: "high" },
        facts: [
          { code: "post_revocation", revocation: "inactive", uses: 2, successes: 1, denied: 1, key_status: "Inactive" },
          { code: "post_revocation", revocation: "delete", uses: 1, successes: 0, denied: 1, key_status: "gone" },
          // No cloudtrail.source in the fixture run: read-only use after the revocations is unobserved (I9).
          { code: "post_revocation_unobserved", source: "unknown" },
        ],
        titles: [
          "Access key used after its own deactivation or deletion",
          "Read-only use after an access-key revocation unobserved (lookup source)",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-004/pos/rotation-shaped-and-overdue.json",
    fixture: {
      name: "a self rotation, an overdue one, an old key used after another's mint, an admin's mint, two keys kept for years",
      rule_id: "V-004",
      kind: "positive",
      input: baseInput(rotationEstate()),
      expect: {
        findings: 5,
        severities: {
          "phase=rotation": "high",
          "phase=standing": "high",
          "phase=overdue": "critical",
          "phase=used": "critical",
        },
        facts: [
          { code: "multi_active", rotation_shaped: true, minted_by: "self", grace_days_left: 7, phase: "rotation" },
          { code: "multi_active", overdue: true, old_keys_over_90d: 1, old_keys_used_after_new: 0, phase: "overdue" },
          { code: "multi_active", old_keys_used_after_new: 1, minted_by: "other", phase: "used" },
          { code: "multi_active", admin_direct: true, rotation_shaped: false, minted_by: "self", phase: "standing" },
          { code: "multi_active", overdue: true, minted_by: "unknown", phase: "standing" },
        ],
        titles: [
          "Rotation-shaped second Active access key; old key must go Inactive within 7 d",
          "Old access key still Active 7 d after a new key was minted",
          "Old access key used after a new key was minted",
          "More than one Active access key on a user",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-004/neg/routine-keys-and-self-mint.json",
    fixture: {
      name: "one Active key per user, a first self-mint, revocations without later use, a denied mint",
      rule_id: "V-004",
      kind: "negative",
      // A volume source reads the revoked keys' read-only calls too: nothing is left undecided.
      input: baseInput({ ...routineEstate(), run: { ...baseInput().run, cloudtrail_source: "cwlogs" } }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-004/empty/events-receipt-failed.json",
    fixture: {
      name: "cloudtrail-events FAILED: the key family is unread, the rule is UNOBSERVED, never clean",
      rule_id: "V-004",
      kind: "empty",
      input: baseInput({ ...burstEstate(), receipts: eventsFailedReceipts() }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-004/pos/quarantined-by-aws.json",
    fixture: {
      name: "a user AWS quarantined who still holds an Active key; one whose keys are all Inactive is not reported",
      rule_id: "V-004",
      kind: "positive",
      input: baseInput(quarantineEstate()),
      expect: {
        findings: 1,
        severities: { quarantined: "critical" },
        facts: [{ code: "quarantined", keys_active: 1, admin_direct: false }],
        titles: ["AWS reported an exposed access key on this user and a key is still Active"],
      },
    },
  },
];
