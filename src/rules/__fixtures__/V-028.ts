import type { z } from "zod";
import type { EvidenceKind, EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { LONG_SESSION_SECONDS, TITLES } from "../core/V-028.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";
import { h } from "./V-010.js";

// V-028 scenario builders and the fixtures/rules/V-028/* files they generate (tools/gen-rule-fixtures.ts). Records are
// shaped as the normaliser leaves them (collectors/aws/identity-center.ts through normalise/kinds.ts): ARNs keyed,
// the AWS-owned managed policy ARN literal, a principal only as a keyed id and a type. Nothing here names a real
// estate or a person.
export const RULE_ID = "V-028";
export const ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess";
export const READ_POLICY = "arn:aws:iam::aws:policy/ReadOnlyAccess";
export const INSTANCE_ARN = "arn:aws:sso:::instance/ssoins-0000000000000000";
export const psArn = (name: string): string => `arn:aws:sso:::permissionSet/ssoins-0000000000000000/ps-${name}`;

const API = {
  instance: "sso:ListInstances",
  permission_set: "sso:DescribePermissionSet",
  permission_policies: "sso:GetInlinePolicyForPermissionSet",
  assignment: "sso:ListAccountAssignments",
} as const;
const TYPE = {
  instance: "AWS::SSO::Instance",
  permission_set: "AWS::SSO::PermissionSet",
  permission_policies: "AWS::SSO::PermissionSetPolicies",
  assignment: "AWS::SSO::Assignment",
} as const;

function record(
  kind: "instance" | "permission_set" | "permission_policies" | "assignment",
  id: string,
  material: Record<string, JsonValue>,
): EvidenceRecord {
  const full = `identitycenter.${kind}` as EvidenceKind;
  return {
    eid: eidFor(full, ACCOUNT, REGION, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind: full,
    source: {
      api: API[kind],
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: {},
    },
    resource: { type: TYPE[kind], stable_id_h: h(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: kind === "permission_set" ? { "material.name": "STR#4401" } : {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function instanceRecord(owner: string = ACCOUNT): EvidenceRecord {
  return record("instance", INSTANCE_ARN, { ownerAccountId: owner, status: "ACTIVE" });
}

export interface SetOpts {
  managed?: string[];
  inlineAdmin?: boolean;
  seconds?: number;
}

// A permission set's page and its policy page. `policies: false` leaves the policy page out, as a refused read does.
export function permissionSet(name: string, o: SetOpts = {}, policies = true): EvidenceRecord[] {
  const arn = psArn(name);
  const out = [
    record("permission_set", arn, {
      permissionSetArn_h: h(arn),
      instanceArn_h: h(INSTANCE_ARN),
      sessionDurationSeconds: o.seconds ?? 3600,
      relayState: false,
    }),
  ];
  if (policies)
    out.push(
      record("permission_policies", `${arn}#policies`, {
        permissionSetArn_h: h(arn),
        managedPolicies: o.managed ?? [],
        customerManagedCount: 0,
        inlinePresent: o.inlineAdmin === true,
        inlineAdmin: o.inlineAdmin ?? false,
        inlineWildcardAction: o.inlineAdmin ?? false,
      }),
    );
  return out;
}

export function assignment(
  set: string,
  principal: "USER" | "GROUP",
  id: string,
  account: string = ACCOUNT,
): EvidenceRecord {
  return record("assignment", `${account}/${psArn(set)}/${principal}/${id}`, {
    accountId: account,
    permissionSetArn_h: h(psArn(set)),
    principalType: principal,
    principalId_h: h(id),
  });
}

export function v028Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: [...healthyReceipts(), receipt("identity-center")], ...over });
}

export function adminEstate(): EvidenceRecord[] {
  return [
    instanceRecord(ACCOUNT),
    ...permissionSet("admin", { managed: [ADMIN_POLICY] }),
    ...permissionSet("read", { managed: [READ_POLICY] }),
    // A person in the management account: both the person and the account are findings.
    assignment("admin", "USER", "user-a"),
    // A group in the management account: the account alone.
    assignment("admin", "GROUP", "group-a"),
    // A person in a member account: the person alone.
    assignment("admin", "USER", "user-b", OTHER_ACCOUNT),
    assignment("read", "USER", "user-c"),
  ];
}

export function sessionEstate(): EvidenceRecord[] {
  return [
    instanceRecord(ACCOUNT),
    ...permissionSet("break-glass", { inlineAdmin: true, seconds: 12 * 3600 }),
    assignment("break-glass", "GROUP", "group-b", OTHER_ACCOUNT),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V028_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-028/pos/admin-to-user-in-management-account.json",
    fixture: {
      name: "administrator access assigned to a person and in the management account, beside a read-only grant",
      rule_id: RULE_ID,
      kind: "positive",
      input: v028Input(adminEstate()),
      expect: {
        findings: 4,
        severities: { "check=admin_to_user": "high", "check=admin_in_management": "high" },
        titles: [TITLES.ADMIN_TO_USER, TITLES.ADMIN_IN_MANAGEMENT],
        facts: [
          { check: "admin_to_user", account_id: ACCOUNT },
          { check: "admin_to_user", account_id: OTHER_ACCOUNT },
          { check: "admin_in_management", principal_type: "USER" },
          { check: "admin_in_management", principal_type: "GROUP" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-028/pos/inline-admin-long-session.json",
    fixture: {
      name: "a permission set whose inline policy allows everything keeps sessions open for twelve hours",
      rule_id: RULE_ID,
      kind: "positive",
      input: v028Input(sessionEstate()),
      expect: {
        findings: 1,
        severities: { "check=long_admin_session": "medium" },
        titles: [TITLES.LONG_ADMIN_SESSION],
        facts: [{ check: "long_admin_session", session_hours: 12 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-028/neg/groups-scoped-sets-and-short-sessions.json",
    fixture: {
      name: "administrator by group in a member account, an eight-hour session, scoped sets for people, unread policies",
      rule_id: RULE_ID,
      kind: "negative",
      input: v028Input([
        instanceRecord(ACCOUNT),
        ...permissionSet("admin", { managed: [ADMIN_POLICY], seconds: LONG_SESSION_SECONDS }),
        ...permissionSet("read", { managed: [READ_POLICY], seconds: 12 * 3600 }),
        // Policies not read: neither administrator nor scoped is known, so no verdict.
        ...permissionSet("unread", {}, false),
        assignment("admin", "GROUP", "group-a", OTHER_ACCOUNT),
        assignment("read", "USER", "user-a"),
        assignment("unread", "USER", "user-b"),
      ]),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-028/empty/identity-center-receipt-failed.json",
    fixture: {
      name: "the Identity Center receipt FAILED: the rule is UNOBSERVED, never clean, with an administrator assignment in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...adminEstate(), ...sessionEstate()],
        receipts: [...healthyReceipts(), receipt("identity-center", { status: "FAILED", reason: "AccessDenied" })],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
